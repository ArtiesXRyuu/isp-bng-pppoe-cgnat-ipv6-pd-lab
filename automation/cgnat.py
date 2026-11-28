"""Manage Stage 06 in an ownership-verified deployment."""

import json
import os
import re
import shutil
from datetime import datetime
from ipaddress import IPv4Address
from pathlib import Path
from time import monotonic, time

import yaml

from automation.aaa import database_storage
from automation.ipam.validate import load_inventory
from automation.ipv4_routes import ROUTE_PROTOCOL, Route, validate_active_route
from automation.lab_namespace import namespace_run
from automation.nat_allocator.allocator import VERSION
from automation.nat_events import atomic_json
from automation.pppoe import poll, require
from automation.render_cgnat import EVIDENCE_DIR, MARK_MASK, TABLE, render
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


def open_grant(fixture, username, aaa, mapping):
    target = live_target(fixture, username)
    if target is None:
        return None
    address = str(IPv4Address(target["address"]))
    block = mapping.forward(address, "tcp")
    require(block and block.bng == target["node"], "live address is outside the home CGN pool")
    require(re.fullmatch(r"ppp[0-9]+", target["interface"]), "unexpected BNG PPP interface")
    links = json.loads(
        fixture.exec(target["node"], "ip", "-j", "link", "show", "dev", target["interface"]).stdout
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


def scoped_delete(execute, filters):
    command = ("env", "LC_ALL=C", "conntrack")
    deleted = execute(*command, "-D", "-f", "ipv4", *filters, check=False)
    require(
        deleted.returncode == 0 or deleted.returncode == 1 and EMPTY_DELETE.search(deleted.stderr),
        "scoped conntrack deletion failed",
    )
    remaining = execute(*command, "-L", "-f", "ipv4", *filters)
    require(not remaining.stdout.strip(), "scoped conntrack entries remain")


class CGNAT:
    def __init__(self, path, profile, instance, rows, execute, docker, aaa):
        self.path, self.profile, self.instance = path, profile, instance
        self.rows, self.execute, self.docker, self.aaa = rows, execute, docker, aaa
        self.storage = evidence_storage(profile, instance)
        self.state = path / "cgnat.json"
        self.grants = self.storage / "grants.json"
        self.mapping, self.plan, self.files = render(
            profile, load_inventory(path / "inventory.json")
        )
        self.nodes = sorted(
            {entry.bng for entry in self.mapping.entries}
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
        self.exec(node, "nft", *flags, "-f", "-", input_text=script)

    def detached(self, node, user, *cmd):
        self.docker("exec", "-d", "--user", user, self.rows[node]["Id"], *cmd)

    def collector(self):
        try:
            data = json.loads((self.storage / "collector.json").read_text())
        except (OSError, ValueError):
            return False
        if (
            data.get("deployment") != self.instance
            or data.get("mapping_sha256") != self.mapping.digest
            or not 0
            <= time() - datetime.fromisoformat(data["utc"]).timestamp()
            <= self.options["snapshot_interval_seconds"] * 3
        ):
            return False
        result = self.exec(CGN, "cat", f"/proc/{int(data['pid'])}/cmdline", check=False)
        return data if result.returncode == 0 and f"{LIB}/nat_events.py" in result.stdout else False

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
        for node in (*self.nodes, INTERNET):
            routes = [Route(**row) for row in self.plan["routes"] if row["node"] == node]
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
        atomic_json(self.state, {"phase": "pending"})
        try:
            for node in (*self.nodes, INTERNET):
                self.nft(node, self.files[f"{node}.nft"])
            for address in self.plan["external"]:
                self.exec(CGN, "ip", "-4", "addr", "add", address, "dev", "lo")
            for row in self.plan["routes"]:
                route = Route(**row)
                self.exec(route.node, *route.argv(verb="add"))
            self.verify_routes()
            atomic_json(self.storage / "mapping.json", json.loads(self.files["mapping.json"]))
            atomic_json(self.grants, {"serial": 0, "current": {}, "history": {}})
            timestamp = self.exec(
                CGN, "sysctl", "-n", "net.netfilter.nf_conntrack_timestamp", check=False
            )
            if timestamp.returncode == 0:
                namespace_run(
                    self.rows[CGN], "sysctl", "-w", "net.netfilter.nf_conntrack_timestamp=1"
                )
            self.detached(
                CGN,
                "0:0",
                "flock",
                "-n",
                f"{EVIDENCE_DIR}/collector.lock",
                "python3",
                f"{LIB}/nat_events.py",
                EVIDENCE_DIR,
                self.instance,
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
            poll(self.collector, "CGN conntrack event stream and snapshot", 40)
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
            )
            poll(lambda: self.endpoint_ready(iperf=True), "simulated Internet sockets", 10)
            for node in self.nodes:
                namespace_run(self.rows[node], "sysctl", "-w", "net.ipv4.ip_forward=1")
            atomic_json(
                self.state,
                {"phase": "configured", "mapping_sha256": self.mapping.digest, "runtime": identity},
            )
        except (Exception, KeyboardInterrupt):
            for node in self.nodes:
                namespace_run(self.rows[node], "sysctl", "-w", "net.ipv4.ip_forward=0", check=False)
            raise

    def configured(self):
        require(self.state.is_file(), "CGNAT is not configured for this deployment")
        expected = {
            "phase": "configured",
            "mapping_sha256": self.mapping.digest,
            "runtime": self.runtime_identity(),
        }
        require(
            json.loads(self.state.read_text()) == expected,
            "CGNAT is not configured for this deployment mapping",
        )
        return self

    def load_grants(self):
        self.configured()
        return json.loads(self.grants.read_text())

    def install(self, node, active):
        groups = {}
        if node == CGN:
            groups["cgnat_marks"] = [str(row["mark"]) for row in active]
            for ingress in sorted({entry.ingress for entry in self.mapping.entries}):
                relevant = [row for row in active if row["ingress"] == ingress]
                groups[f"cgnat_src_{ingress}"] = [row["inside"] for row in relevant]
                groups[f"cgnat_{ingress}"] = [
                    f"{row['inside']} : {row['mark']}" for row in relevant
                ]
        else:
            groups["cgnat_ppp"] = [
                f"{row['ifindex']} . {row['inside']}" for row in active if row["node"] == node
            ]
        lines = []
        for name, items in groups.items():
            kind = (
                "map"
                if name.startswith("cgnat_")
                and name.removeprefix("cgnat_") in {entry.ingress for entry in self.mapping.entries}
                else "set"
            )
            lines.append(f"flush {kind} {TABLE} {name}")
            if items:
                lines.append(f"add element {TABLE} {name} {{ {', '.join(items)} }}")
        self.nft(node, "\n".join(lines) + "\n")

    def delete_generation(self, row):
        scoped_delete(
            lambda *args, **kw: self.exec(CGN, *args, **kw),
            ("--orig-src", row["inside"], "--mark", str(row["mark"])),
        )
        scoped_delete(
            lambda *args, **kw: self.exec(row["node"], *args, **kw),
            ("--orig-src", row["inside"], "--orig-dst", self.plan["simulation"]),
        )

    def close(self, journal, row):
        current = journal["current"]
        row["enabled"] = False
        atomic_json(self.grants, journal)
        active = [other for other in current.values() if other["enabled"]]
        try:
            self.install(row["node"], active)
            self.install(CGN, active)
        except (LabError, KeyboardInterrupt):
            # A failed nft transaction cannot leave the old BNG path forwarding.
            namespace_run(self.rows[row["node"]], "sysctl", "-w", "net.ipv4.ip_forward=0")
            raise
        if row.get("retired_at") is None:
            self.delete_generation(row)
            retired = time()
            row.update(retired_at=retired, retired_monotonic=monotonic())
            journal["history"][str(row["mark"])]["retired_at"] = retired
            atomic_json(self.grants, journal)

    def revoke_subscriber(self, username):
        journal = self.load_grants()
        for row in journal["current"].values():
            if row["subscriber"] == username and row.get("retired_at") is None:
                self.close(journal, row)

    def sync(self, fixture):
        journal = self.load_grants()
        current, history = journal["current"], journal["history"]
        try:
            can_admit = self.collector() and self.endpoint_ready() and self.aaa.status()["ready"]
            wanted = {}
            if can_admit:
                for username in fixture.book["subscribers"]:
                    if self.aaa.db.subscriber_state(username) == "active":
                        row = open_grant(fixture, username, self.aaa, self.mapping)
                        if row:
                            require(row["inside"] not in wanted, "duplicate active CGN allocation")
                            wanted[row["inside"]] = row
        except (LabError, ValueError, OSError):
            for row in current.values():
                if row["enabled"]:
                    self.close(journal, row)
            raise
        for address, row in current.items():
            if row.get("retired_at") is None and (
                not row["enabled"]
                or address not in wanted
                or not same_generation(row, wanted[address])
            ):
                self.close(journal, row)
        result = {"enabled": [], "quarantined": []}
        for address, row in wanted.items():
            prior = current.get(address)
            if prior and prior["enabled"]:
                result["enabled"].append(row["subscriber"])
                continue
            if prior and monotonic() - prior["retired_monotonic"] < QUARANTINE_SECONDS:
                result["quarantined"].append(row["subscriber"])
                continue
            require(
                not any(
                    old["node"] == row["node"]
                    and old["inside"] == address
                    and old["ifindex"] == row["ifindex"]
                    for old in history.values()
                ),
                "repeated BNG interface index for this address; refusing to reauthorize",
            )
            require(
                journal["serial"] < (1 << (32 - MARK_MASK.bit_length())) - 1,
                "CGN conntrack generation space exhausted",
            )
            if prior:
                self.delete_generation(prior)
            journal["serial"] += 1
            mark = (journal["serial"] << MARK_MASK.bit_length()) | row["block_id"]
            row.update(mark=mark, enabled=False, granted_at=time(), retired_at=None)
            history[str(mark)] = dict(row)
            current[address] = row
            atomic_json(self.grants, journal)
            try:
                require(
                    same_generation(
                        row, open_grant(fixture, row["subscriber"], self.aaa, self.mapping) or {}
                    ),
                    "BNG generation changed before CGN admission",
                )
                active = [other for other in current.values() if other["enabled"]]
                self.install(CGN, [*active, row])
                self.install(row["node"], [*active, row])
                row["enabled"] = True
                atomic_json(self.grants, journal)
                result["enabled"].append(row["subscriber"])
            except (Exception, KeyboardInterrupt):
                self.close(journal, row)
                raise
        require(can_admit, "CGNAT collector, simulator or accounting is unavailable")
        return result

    def status(self):
        journal = self.load_grants()
        self.verify_routes()
        return {
            "mapping_sha256": self.mapping.digest,
            "collector": bool(self.collector()),
            "simulator": self.endpoint_ready(),
            "enabled": [row["subscriber"] for row in journal["current"].values() if row["enabled"]],
        }
