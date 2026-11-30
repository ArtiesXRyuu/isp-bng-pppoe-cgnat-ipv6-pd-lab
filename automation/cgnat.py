"""Manage Stage 06 in an ownership-verified deployment."""

import hashlib
import json
import os
import re
import shutil
import subprocess
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
from time import monotonic, time
from uuid import uuid4

import yaml

from automation.aaa import database_storage
from automation.ipam.validate import load_inventory
from automation.ipv4_routes import ROUTE_PROTOCOL, Route, validate_active_route
from automation.lab_namespace import namespace_run
from automation.nat_allocator.allocator import VERSION
from automation.nat_events import atomic_json
from automation.pppoe import device_group, poll, require
from automation.render_cgnat import EVIDENCE_DIR, LEASE_SECONDS, MARK_MASK, TABLE, render
from automation.runtime import LabError
from automation.stage02 import ROOT
from automation.subscriber_manager.dynamic import live_target, open_record

CGN = "cgn-01"
INTERNET = "internet-01"
QUARANTINE_SECONDS = 120
LIB = "/usr/local/lib/isp-cgnat"
EMPTY_DELETE = re.compile(r": 0 flow entries have been deleted\.?\s*$")


def evidence_storage(profile, instance):
    return database_storage(profile, instance) / "nat"


def link_group(value):
    return 0 if value in (None, "default") else int(value)


def open_grant(fixture, username, aaa, mapping):
    target = live_target(fixture, username)
    if target is None:
        return None
    address = str(IPv4Address(target["address"]))
    block = mapping.forward(address, "tcp")
    require(
        block and block.bng == target["node"], "live address is outside the active NAS CGN pool"
    )
    require(re.fullmatch(r"ppp[0-9]+", target["interface"]), "unexpected BNG PPP interface")
    links = json.loads(
        fixture.exec(
            target["node"], "ip", "-j", "-d", "link", "show", "dev", target["interface"]
        ).stdout
    )
    require(
        len(links) == 1
        and links[0]["ifname"] == target["interface"]
        and "UP" in links[0]["flags"]
        and links[0]["ifindex"] > 0,
        "BNG PPP link is down",
    )
    pair = fixture.address(target["node"], target["interface"])
    require(
        pair == (fixture.book["bngs"][target["node"]]["peer"], address),
        "live BNG IPCP tuple changed",
    )
    if open_record(aaa, target) != target["class"]:
        return None
    return {
        **target,
        "inside": address,
        "ifindex": links[0]["ifindex"],
        "link_group": link_group(links[0].get("group")),
        "block_id": block.block_id,
        "ingress": block.ingress,
    }


def same_generation(first, second):
    return all(
        first[key] == second.get(key)
        for key in (
            "subscriber",
            "node",
            "sid",
            "class",
            "ifindex",
            "inside",
        )
    )


def scoped_delete(execute, filters, *, family="ipv4"):
    command = ("env", "LC_ALL=C", "conntrack")
    deleted = execute(*command, "-D", "-f", family, *filters, check=False)
    require(
        deleted.returncode == 0 or deleted.returncode == 1 and EMPTY_DELETE.search(deleted.stderr),
        "scoped conntrack deletion failed",
    )
    remaining = execute(*command, "-L", "-f", family, *filters)
    require(not remaining.stdout.strip(), "scoped conntrack entries remain")


def validate_kernel_grants(document, groups, active):
    interfaces = {row["interface"]: row["ifindex"] for row in active}
    actual, expiration = {}, []
    for item in document["nftables"]:
        kind = next((kind for kind in ("set", "map") if kind in item), None)
        if kind is None or item[kind]["name"] not in groups:
            continue
        data = item[kind]
        name = data["name"]
        dtype = (
            ["iface_index", "ipv4_addr", "devgroup"]
            if name == "cgnat_ppp"
            else ["ipv4_addr", "mark"]
            if name.startswith("cgnat_live_")
            else "ipv4_addr"
        )
        require(
            name not in actual
            and kind == groups[name][0]
            and data["family"] == "inet"
            and data["table"] == "isp_bng_baseline"
            and data["type"] == dtype
            and (kind != "map" or data.get("map") == "mark")
            and data["flags"] == ["timeout"],
            "unexpected CGNAT nft object or lease flags",
        )
        actual[name] = []
        for item in data.get("elem", []):
            # nft 1.0.9 wraps timed keys in an elem expression, including map keys.
            value, mark = item if kind == "map" else (item, None)
            expires = value["elem"]["expires"]
            require(
                type(expires) is int and 0 < expires <= LEASE_SECONDS,
                "expired or unbounded CGNAT kernel grant",
            )
            expiration.append(expires)
            value = value["elem"]["val"]
            if isinstance(value, dict):
                value = tuple(value["concat"])
                if name == "cgnat_ppp":
                    index, address, group = value
                    value = (interfaces.get(index, index), address, link_group(group))
            actual[name].append((value, mark))
    wanted = {
        name: [(key, row["mark"] if kind == "map" else None) for key, row in items]
        for name, (kind, items) in groups.items()
    }
    require(
        actual.keys() == wanted.keys()
        and all(
            len(actual[name]) == len(items) and set(actual[name]) == set(items)
            for name, items in wanted.items()
        ),
        "CGNAT journal and kernel grants disagree",
    )
    return min(expiration, default=None)


def firewall_signature(document, rendered):
    """Validate baseline hooks and declared Stage 06 chains before pinning their JSON."""
    expected = {}
    for line in rendered.splitlines():
        prefix = f"add rule {TABLE} "
        if line.startswith(prefix):
            chain = line.removeprefix(prefix).split()[0]
            expected[chain] = expected.get(chain, 0) + 1
    specs = {
        "forward": ("filter", "forward", 0, "drop"),
        "cgnat_fragments": ("filter", "prerouting", -450, "accept"),
        "cgnat_snat": ("nat", "postrouting", 100, "accept"),
        "cgnat_egress": ("filter", "postrouting", 110, "accept"),
        "cgnat_simulator": ("filter", "input", -10, "accept"),
        "cgnat_forward": (None, None, None, None),
    }
    chains, rules = {}, {name: [] for name in expected}
    for item in document["nftables"]:
        if "chain" in item and item["chain"]["name"] in expected:
            chain = item["chain"]
            name = chain["name"]
            require(
                (chain["family"], chain["table"]) == ("inet", "isp_bng_baseline")
                and tuple(chain.get(key) for key in ("type", "hook", "prio", "policy"))
                == specs[name],
                f"unexpected CGNAT {name} hook or policy",
            )
            chains[name] = specs[name]
        if "rule" in item and item["rule"]["chain"] in expected:
            rule = item["rule"]
            require(
                (rule["family"], rule["table"]) == ("inet", "isp_bng_baseline"),
                "unexpected CGNAT rule table",
            )
            rules[rule["chain"]].append(rule["expr"])
    if rules.get("forward"):
        from automation.render_ipv6 import V6_JUMP

        if rules["forward"][0] == V6_JUMP:
            rules["forward"] = rules["forward"][1:]
    require(
        chains.keys() == expected.keys()
        and all(len(rules[name]) == count for name, count in expected.items()),
        "CGNAT rule count differs from generated policy",
    )
    if "forward" in rules:
        require(
            rules["forward"] == [[{"jump": {"target": "cgnat_forward"}}]]
            and rules["cgnat_forward"][-1][-1] == {"drop": None},
            "CGNAT forwarding jump or final deny is absent",
        )

    def stable(node):
        if isinstance(node, list):
            return [stable(value) for value in node]
        if isinstance(node, dict):
            return {
                key: stable(value) for key, value in node.items() if key not in {"bytes", "packets"}
            }
        return node

    return hashlib.sha256(json.dumps(stable(rules), sort_keys=True).encode()).hexdigest()


class CGNAT:
    def __init__(self, path, profile, instance, rows, execute, docker, aaa):
        self.path, self.profile, self.instance = path, profile, instance
        self.rows, self.execute, self.docker, self.aaa = rows, execute, docker, aaa
        self.storage = evidence_storage(profile, instance)
        self.state = path / "cgnat.json"
        self.generation = None
        self.policy = {}
        self.mapping, self.plan, self.files = render(
            profile, load_inventory(path / "inventory.json")
        )
        self.bngs = sorted({entry.bng for entry in self.mapping.entries})
        self.nodes = sorted(
            set(self.bngs)
            | {
                CGN,
                "edge-01",
                "upstream-01",
            }
        )
        self.options = yaml.safe_load((ROOT / "configs/cgnat/event-collector.yml").read_text())

    def exec(self, node, *args, **options):
        return self.execute(self.rows[node], *args, **options)

    def nft(self, node, script, check=False):
        flags = ("-c",) if check else ()
        self.exec(node, "nft", *flags, "-f", "-", input_text=script, timeout=8)

    def detached(self, node, user, *cmd):
        self.docker("exec", "-d", "--user", user, self.rows[node]["Id"], *cmd)

    @property
    def evidence_dir(self):
        require(self.generation is not None, "no CGNAT deployment generation selected")
        return self.storage / "generations" / self.generation

    @property
    def grants(self):
        return self.evidence_dir / "grants.json"

    def collector(self):
        try:
            data = json.loads((self.evidence_dir / "collector.json").read_text())
        except (OSError, ValueError):
            return False
        if (
            data.get("deployment") != self.instance
            or data.get("deployment_generation") != self.generation
            or data.get("mapping_sha256") != self.mapping.digest
            or not 0 <= time() - datetime.fromisoformat(data["utc"]).timestamp() <= 6
        ):
            return False
        result = self.exec(CGN, "cat", f"/proc/{int(data['pid'])}/cmdline", check=False)
        return data if result.returncode == 0 and f"{LIB}/nat_events.py" in result.stdout else False

    def start_collector(self):
        self.detached(
            CGN,
            "0:0",
            "flock",
            "-n",
            f"{EVIDENCE_DIR}/generations/{self.generation}/collector.lock",
            "python3",
            f"{LIB}/nat_events.py",
            f"{EVIDENCE_DIR}/generations/{self.generation}",
            self.instance,
            self.generation,
            str(VERSION),
            self.mapping.digest,
            *(
                str(self.options[key])
                for key in (
                    "segment_bytes",
                    "segments",
                    "snapshot_interval_seconds",
                    "clock_tolerance_seconds",
                )
            ),
        )

    def ensure_collector(self):
        if self.collector():
            return
        directory = f"{EVIDENCE_DIR}/generations/{self.generation}"
        lock = self.exec(
            CGN, "flock", "-n", f"{directory}/collector.lock", "true", check=False, timeout=4
        )
        if lock.returncode == 0:
            self.start_collector()

    def endpoint_ready(self, *, iperf=False):
        ports = self.plan["services"]
        address = self.plan["simulation"]
        tcp = self.exec(INTERNET, "ss", "-H", "-lnt4").stdout.split()
        udp = self.exec(INTERNET, "ss", "-H", "-lnu4").stdout.split()
        return (
            f"{address}:{ports['http']}" in tcp
            and f"{address}:{ports['udp']}" in udp
            and (not iperf or f"{address}:{ports['iperf3']}" in tcp)
        )

    def verify_routes(self):
        from automation.bgp import persistent_routes, state_uses_bgp

        bgp = state_uses_bgp(self.path)
        for node in (*self.nodes, INTERNET):
            routes = [Route(**row) for row in persistent_routes(self.plan["routes"], node, bgp)]
            active = json.loads(
                self.exec(
                    node,
                    "ip",
                    "-4",
                    "-j",
                    "route",
                    "show",
                    "table",
                    "main",
                    "proto",
                    ROUTE_PROTOCOL,
                ).stdout
            )
            require(
                len(routes) == len(active)
                and all(validate_active_route(active, route) for route in routes),
                f"{node}: Stage 06 routes differ from inventory",
            )
            defaults = json.loads(
                self.exec(node, "ip", "-4", "-j", "route", "show", "table", "all", "default").stdout
            )
            expected = [route for route in routes if route.destination == "0.0.0.0/0"]
            require(
                len(defaults) == len(expected)
                and all(
                    route.device != "eth0" and validate_active_route(defaults, route)
                    for route in expected
                ),
                f"{node}: unexpected IPv4 default route",
            )

    def runtime_identity(self):
        """Detect namespace replacement before using saved connection grants."""
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        nodes = {}
        for node in (*self.nodes, INTERNET):
            row = self.rows[node]
            pid = row["State"]["Pid"]
            scope = os.stat(f"/proc/{pid}/ns/net")
            nodes[node] = [row["Id"], pid, scope.st_dev, scope.st_ino]
        return {"boot": boot, "nodes": nodes}

    def configure(self):
        require(not self.state.exists(), "CGNAT already configured or requires owned destroy")
        require(not (self.path / "pppoe.json").exists(), "configure CGNAT before PPPoE")
        require(self.aaa.state.is_file() and self.aaa.status()["ready"], "AAA is not ready")
        require(
            self.storage.is_dir()
            and shutil.disk_usage(self.storage).free
            >= self.options["segment_bytes"] * (self.options["segments"] + 2),
            "CGNAT evidence storage is missing or has insufficient free space",
        )
        for node in (*self.nodes, INTERNET):
            self.exec(node, "ip", "-4", "-j", "route", "show")
            self.nft(node, self.files[f"{node}.nft"], check=True)
        self.exec(CGN, "conntrack", "-V")
        self.exec(CGN, "conntrack", "-f", "ipv4", "-o", "extended,id,ktimestamp", "-L")
        self.exec(CGN, "tcpdump", "--version")
        tcp_options = self.exec(INTERNET, "iperf3", "--help").stdout
        require(
            "--server-bitrate-limit" in tcp_options and "--one-off" in tcp_options,
            "verified iperf3 does not support bounded server mode",
        )
        for node in (CGN, INTERNET):
            observed = float(self.exec(node, "date", "+%s.%N").stdout)
            require(
                abs(time() - observed) <= self.options["clock_tolerance_seconds"],
                "namespace clock exceeds attribution tolerance",
            )
        database_clock = float(
            self.aaa.db.psql("SELECT extract(epoch FROM clock_timestamp());", "isp_report")
        )
        require(
            abs(time() - database_clock) <= self.options["clock_tolerance_seconds"],
            "PostgreSQL clock exceeds attribution tolerance",
        )
        identity = self.runtime_identity()
        self.generation = uuid4().hex
        self.evidence_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
        atomic_json(self.state, {"phase": "pending", "generation": self.generation})
        try:
            for node in (*self.nodes, INTERNET):
                self.nft(node, self.files[f"{node}.nft"])
            for address in self.plan["external"]:
                self.exec(CGN, "ip", "-4", "addr", "add", address, "dev", "lo")
            for row in self.plan["routes"]:
                route = Route(**row)
                self.exec(route.node, *route.argv(verb="add"))
            self.verify_routes()
            self.policy = {
                node: self.firewall_digest(node, self.kernel_table(node))
                for node in (*self.nodes, INTERNET)
            }
            self.verify_grants([])
            atomic_json(self.evidence_dir / "mapping.json", json.loads(self.files["mapping.json"]))
            atomic_json(
                self.evidence_dir / "generation.json",
                {
                    "deployment": self.instance,
                    "generation": self.generation,
                    "mapping_sha256": self.mapping.digest,
                    "profile": self.profile,
                    "mapping_version": VERSION,
                },
            )
            atomic_json(
                self.grants,
                {
                    "generation": self.generation,
                    "serial": 0,
                    "current": {},
                    "history": {},
                    "pending": False,
                },
            )
            timestamp = self.exec(
                CGN, "sysctl", "-n", "net.netfilter.nf_conntrack_timestamp", check=False
            )
            if timestamp.returncode == 0:
                namespace_run(
                    self.rows[CGN], "sysctl", "-w", "net.netfilter.nf_conntrack_timestamp=1"
                )
            self.start_collector()
            poll(
                lambda: (collector := self.collector()) and collector.get("clean_since"),
                "CGN conntrack event stream and snapshot",
                40,
            )
            ports, address = self.plan["services"], self.plan["simulation"]
            self.detached(
                INTERNET,
                "65534:65534",
                "python3",
                f"{LIB}/internet_service.py",
                address,
                str(ports["http"]),
                str(ports["udp"]),
                str(ports["iperf3"]),
                *(
                    ("--performance",)
                    if json.loads((self.path / "instance.json").read_text()).get("bgp")
                    else ()
                ),
            )
            poll(lambda: self.endpoint_ready(iperf=True), "simulated Internet sockets", 10)
            for node in self.nodes:
                namespace_run(self.rows[node], "sysctl", "-w", "net.ipv4.ip_forward=1")
            atomic_json(
                self.state,
                {
                    "phase": "configured",
                    "mapping_sha256": self.mapping.digest,
                    "runtime": identity,
                    "generation": self.generation,
                    "policy": self.policy,
                },
            )
        except (Exception, KeyboardInterrupt):
            for node in self.nodes:
                namespace_run(self.rows[node], "sysctl", "-w", "net.ipv4.ip_forward=0", check=False)
            raise

    def configured(self):
        require(self.state.is_file(), "CGNAT is not configured for this deployment")
        state = json.loads(self.state.read_text())
        generation = state.get("generation", "")
        require(re.fullmatch(r"[0-9a-f]{32}", generation), "invalid CGNAT deployment generation")
        require(
            state["phase"] == "configured"
            and state["mapping_sha256"] == self.mapping.digest
            and state["runtime"] == self.runtime_identity(),
            "CGNAT mapping or namespace changed; existing leases will expire",
        )
        self.generation = generation
        self.policy = state["policy"]
        require(self.evidence_dir.is_dir(), "CGNAT generation storage is absent")
        return self

    def load_grants(self):
        journal = json.loads(self.grants.read_text())
        require(
            journal["generation"] == self.generation
            and type(journal["pending"]) is bool
            and type(journal["serial"]) is int
            and 0 <= journal["serial"] < (1 << (32 - MARK_MASK.bit_length())),
            "invalid CGNAT journal generation or header",
        )
        for mark, row in journal["history"].items():
            block = self.mapping.forward(row["inside"], "tcp")
            require(
                block
                and block.bng == row["node"]
                and block.ingress == row["ingress"]
                and row["block_id"] == block.block_id
                and type(row["mark"]) is int
                and str(row["mark"]) == mark
                and 0 < row["mark"] >> 9 <= journal["serial"]
                and row["mark"] & MARK_MASK == block.block_id
                and type(row["ifindex"]) is int
                and 0 < row["ifindex"] < 2**31
                and re.fullmatch(r"ppp[0-9]+", row["interface"]),
                "invalid CGNAT journal grant",
            )
        for address, row in journal["current"].items():
            saved = journal["history"][str(row["mark"])]
            require(
                address == row["inside"]
                and same_generation(row, saved)
                and row["ingress"] == saved["ingress"]
                and row["interface"] == saved["interface"]
                and type(row["enabled"]) is bool
                and (
                    not row["enabled"]
                    or type(row["lease_mono"]) in (int, float)
                    and row["lease_mono"] > 0
                    and row["retired_at"] is None
                ),
                "inconsistent current CGNAT journal grant",
            )
        return journal

    def groups(self, node, active):
        if node != CGN:
            return {
                "cgnat_ppp": (
                    "set",
                    [
                        ((row["ifindex"], row["inside"], row.get("group", row["mark"])), row)
                        for row in active
                        if row["node"] == node
                    ],
                )
            }
        groups = {}
        for ingress in sorted({entry.ingress for entry in self.mapping.entries}):
            relevant = [row for row in active if row["ingress"] == ingress]
            groups[f"cgnat_src_{ingress}"] = ("set", [(row["inside"], row) for row in relevant])
            groups[f"cgnat_live_{ingress}"] = (
                "set",
                [((row["inside"], row["mark"]), row) for row in relevant],
            )
            groups[f"cgnat_{ingress}"] = ("map", [(row["inside"], row) for row in relevant])
        return groups

    def install(self, node, active):
        lines = []
        for name, (kind, items) in self.groups(node, active).items():
            lines.append(f"flush {kind} {TABLE} {name}")
            elements = []
            for value, row in items:
                remaining = int((row["lease_mono"] - monotonic()) * 1000)
                if remaining <= 0:
                    continue
                literal = " . ".join(map(str, value)) if isinstance(value, tuple) else str(value)
                suffix = f" : {row['mark']}" if kind == "map" else ""
                elements.append(f"{literal} timeout {remaining}ms{suffix}")
            if elements:
                lines.append(f"add element {TABLE} {name} {{ {', '.join(elements)} }}")
        self.nft(node, "\n".join(lines) + "\n")

    def kernel_table(self, node):
        return json.loads(
            self.exec(
                node, "nft", "-j", "-n", "-y", "list", "table", *TABLE.split(), timeout=4
            ).stdout
        )

    def firewall_digest(self, node, document):
        return firewall_signature(document, self.files[f"{node}.nft"])

    def verify_grants(self, active):
        for node in [*self.bngs, CGN]:
            document = self.kernel_table(node)
            require(
                self.firewall_digest(node, document) == self.policy[node],
                f"{node}: CGNAT firewall changed",
            )
            validate_kernel_grants(document, self.groups(node, active), active)

    def block(self):
        errors = []
        for node in [*self.bngs, CGN]:
            try:
                self.install(node, [])
            except (OSError, LabError, subprocess.SubprocessError) as exc:
                errors.append(type(exc).__name__)
        require(not errors, "CGNAT local revocation failed; unrenewed leases will expire")
        for node in [*self.bngs, CGN]:
            validate_kernel_grants(self.kernel_table(node), self.groups(node, []), [])

    def publish(self, journal, desired, *, closing=False, renew=False):
        # Reserve the journal before touching either kernel. A pending journal is never resumed.
        journal["pending"] = True
        atomic_json(self.grants, journal)
        now_mono, now_wall = monotonic(), time()
        previous_expiry = min(
            (row["lease_mono"] for row in desired if row["enabled"]), default=float("inf")
        )
        if renew:
            for row in desired:
                row["lease_mono"] = now_mono + LEASE_SECONDS
        try:
            order = [*self.bngs, CGN] if closing else [CGN, *self.bngs]
            for node in order:
                self.install(node, desired)
            self.verify_grants(desired)
            if renew:
                require(monotonic() < previous_expiry, "lease continuity lost during update")
            activated = time()
            for row in desired:
                if renew:
                    row["lease_until"] = now_wall + LEASE_SECONDS - 1
                    if row["granted_at"] is None:
                        row["granted_at"] = activated
                row["verified_through"] = activated
                row["enabled"] = True
                journal["history"][str(row["mark"])] = dict(row)
            journal["pending"] = False
            atomic_json(self.grants, journal)
        except (Exception, KeyboardInterrupt):
            self.block()
            raise

    def delete_generation(self, row):
        scoped_delete(
            lambda *args, **kw: self.exec(CGN, *args, **kw),
            ("--orig-src", row["inside"], "--mark", str(row["mark"])),
        )
        scoped_delete(
            lambda *args, **kw: self.exec(row["node"], *args, **kw),
            ("--orig-src", row["inside"], "--orig-dst", self.plan["simulation"]),
        )

    def retire(self, journal, rows):
        for row in rows:
            self.delete_generation(row)
            row["retired_monotonic"] = monotonic()
            journal["history"][str(row["mark"])] = dict(row)
            atomic_json(self.grants, journal)

    def close(self, journal, rows, *, recovering=False):
        cutoff = time()
        for row in rows:
            row["enabled"] = False
            if row["retired_at"] is None:
                row["retired_at"] = cutoff
            journal["history"][str(row["mark"])] = dict(row)
        survivors = [row for row in journal["current"].values() if row["enabled"]]
        try:
            self.publish(journal, survivors, closing=True)
        except (OSError, LabError, ValueError, subprocess.SubprocessError):
            self.block()
            raise
        if recovering:
            require(not survivors, "uncertain grants survived recovery")
        self.retire(journal, rows)

    def recover(self):
        self.configured()
        try:
            journal = self.load_grants()
        except (KeyError, TypeError, ValueError, OSError, LabError):
            self.block()
            raise
        current = journal["current"]
        active = [row for row in current.values() if row["enabled"]]
        uncertain = journal["pending"]
        if not uncertain:
            try:
                require(all(row["lease_mono"] > monotonic() for row in active), "grant expired")
                self.verify_grants(active)
            except (LabError, TypeError, ValueError, KeyError):
                uncertain = True
        if uncertain:
            self.block()
            self.close(
                journal,
                [row for row in current.values() if row.get("retired_monotonic") is None],
                recovering=True,
            )
        return journal

    def revoke_subscriber(self, username):
        journal = self.recover()
        revoked = [
            row
            for row in journal["current"].values()
            if row["subscriber"] == username and row.get("retired_monotonic") is None
        ]
        if revoked:
            self.close(journal, revoked)

    def wanted(self, fixture):
        collector = self.collector()
        verified = collector.get("last_verified") if collector else None
        require(
            verified
            and 0
            <= time() - datetime.fromisoformat(verified).timestamp()
            <= self.options["snapshot_interval_seconds"] * 3
            and self.endpoint_ready()
            and self.aaa.status()["ready"],
            "CGNAT collector, simulator or accounting is unavailable",
        )
        wanted = {}
        for username in fixture.book["subscribers"]:
            if self.aaa.db.subscriber_state(username) == "active":
                row = open_grant(fixture, username, self.aaa, self.mapping)
                if row:
                    from automation.qos import admits

                    if not admits(fixture, self.instance, row):
                        continue
                    require(row["inside"] not in wanted, "duplicate active CGN allocation")
                    wanted[row["inside"]] = row
        return wanted

    def prepare(self, fixture, journal, row, prior):
        require(
            not any(
                old["node"] == row["node"]
                and old["inside"] == row["inside"]
                and old["ifindex"] == row["ifindex"]
                and not same_generation(old, row)
                for old in journal["history"].values()
            ),
            "repeated BNG interface index for a different allocation",
        )
        require(
            journal["serial"] < (1 << (32 - MARK_MASK.bit_length())) - 1,
            "CGN conntrack generation space exhausted",
        )
        if prior:
            self.delete_generation(prior)
        journal["serial"] += 1
        mark = (journal["serial"] << MARK_MASK.bit_length()) | row["block_id"]
        group = (
            device_group(self.instance, row)
            if (self.state.parent / "ipv6.json").is_file()
            else mark
        )
        row.update(mark=mark, group=group, enabled=False, granted_at=None, retired_at=None)
        journal["current"][row["inside"]] = row
        journal["history"][str(mark)] = dict(row)
        # Persist the reserved mark before labeling the live device.
        journal["pending"] = True
        atomic_json(self.grants, journal)
        require(
            same_generation(
                row, open_grant(fixture, row["subscriber"], self.aaa, self.mapping) or {}
            ),
            "BNG generation changed before interface labeling",
        )
        self.exec(
            row["node"],
            "ip",
            "link",
            "set",
            "dev",
            row["interface"],
            "group",
            str(group),
            timeout=4,
        )
        return row

    def sync(self, fixture):
        journal = self.recover()
        current = journal["current"]
        try:
            wanted = self.wanted(fixture)
            revoked = [
                row
                for address, row in current.items()
                if row.get("retired_monotonic") is None
                and (
                    not row["enabled"]
                    or not same_generation(row, wanted.get(address, {}))
                    or wanted[address]["link_group"] != row.get("group", row["mark"])
                )
            ]
            if revoked:
                self.close(journal, revoked)
            desired, quarantined = [], []
            for address, row in wanted.items():
                prior = current.get(address)
                if prior and prior["enabled"]:
                    desired.append(prior)
                elif prior and monotonic() - prior["retired_monotonic"] < QUARANTINE_SECONDS:
                    quarantined.append(row["subscriber"])
                else:
                    desired.append(self.prepare(fixture, journal, row, prior))
            for row in desired:
                observed = open_grant(fixture, row["subscriber"], self.aaa, self.mapping) or {}
                require(
                    same_generation(row, observed)
                    and observed["link_group"] == row.get("group", row["mark"]),
                    "BNG generation changed before lease installation",
                )
            if desired:
                self.publish(journal, desired, renew=True)
            return {"enabled": [row["subscriber"] for row in desired], "quarantined": quarantined}
        except (LabError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            # An unconfirmed change is always recovered through scoped retirement.
            self.block()
            raise

    def status(self):
        from automation.cgnat_reconcile import active as reconciler_active

        journal = self.load_grants()
        self.verify_routes()
        for node in ("edge-01", "upstream-01", INTERNET):
            require(
                self.firewall_digest(node, self.kernel_table(node)) == self.policy[node],
                f"{node}: CGNAT firewall changed",
            )
        active = [row for row in journal["current"].values() if row["enabled"]]
        collector = self.collector()
        verified = not journal["pending"] and all(row["lease_mono"] > monotonic() for row in active)
        if verified:
            try:
                self.verify_grants(active)
                if active:
                    from automation.pppoe import Fixture

                    fixture = Fixture(
                        self.path,
                        self.profile,
                        self.rows,
                        self.execute,
                        self.docker,
                        aaa=self.aaa,
                        cgnat=self,
                    )
                    for row in active:
                        observed = (
                            open_grant(fixture, row["subscriber"], self.aaa, self.mapping) or {}
                        )
                        require(
                            same_generation(row, observed)
                            and observed["link_group"] == row.get("group", row["mark"]),
                            "CGNAT lease no longer identifies the live PPP session",
                        )
            except (LabError, ValueError, KeyError, TypeError):
                verified = False
        return {
            "mapping_sha256": self.mapping.digest,
            "generation": self.generation,
            "collector": bool(collector),
            "evidence_integrity": bool(collector and collector.get("clean_since")),
            "simulator": self.endpoint_ready(),
            "reconciler": reconciler_active(self.instance),
            "leases_verified": verified,
            "enabled": [row["subscriber"] for row in active] if verified else [],
        }
