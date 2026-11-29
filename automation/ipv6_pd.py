"""Own native IPv6 routes, independent subscriber grants and CPE lease lifecycle."""

import json
import re
import subprocess
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path
from time import monotonic, time
from uuid import uuid4

from automation.aaa import database_storage
from automation.cgnat import scoped_delete
from automation.ipam.prefix import belongs, lan_subnet
from automation.ipam.validate import load_inventory
from automation.ipv6_accounting import observe, retire
from automation.ipv6_routes import PROTO, Route
from automation.lab_namespace import namespace_run
from automation.nat_events import atomic_json
from automation.pd_parser import LIVE_EVENTS, ra_lifetimes
from automation.pppoe import device_group, poll, private_file, require
from automation.render_ipv6 import TABLE, V6_JUMP, host_policy, lease_key, render
from automation.render_pppoe import IPV6_MODULES, MODULE_DIR, PPP_DEVICE, pppoe_plan, template
from automation.runtime import LabError
from automation.subscriber_manager.dynamic import live_target, open_record

RUN = "/run/isp-ipv6"
LIB = "/usr/local/lib/isp-ipv6"
PORTS = (8080, 9000, 5201)
GRANT_SECONDS = 30
ERRORS = (LabError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError)


def linklocal(devices):
    return [
        IPv6Address(addr["local"])
        for interface in devices
        for addr in interface["addr_info"]
        if addr["family"] == "inet6"
        and addr.get("scope") == "link"
        and not (addr.get("tentative") or addr.get("dadfailed"))
    ]


def read_link(devices, device):
    if len(devices) != 1 or devices[0]["ifname"] != device or "UP" not in devices[0]["flags"]:
        return None
    group = devices[0].get("group", "default")
    return devices[0]["ifindex"], 0 if group == "default" else int(group)


def grant_seconds(deadline, now):
    # Keep room for owned namespace dispatch and processing. The local CPE
    # additionally verifies the remaining lifetime under the event lock.
    return max(0, min(GRANT_SECONDS, int(deadline - now) - 6))


def prefix_key(value):
    """Normalize nft JSON's prefix or inclusive range notation."""
    if isinstance(value, str):
        return IPv6Network(value)
    if "prefix" in value:
        spec = value["prefix"]
        return IPv6Network((spec["addr"], spec["len"]))
    if "range" in value:
        from ipaddress import summarize_address_range

        first, last = map(IPv6Address, value["range"])
        (item,) = summarize_address_range(first, last)
        return item
    raise ValueError("unrecognized nft IPv6 prefix key")


def ruleset(prefix=None, device=None, seconds=0, key="lan"):
    net, dev = f"pd_net_{key}", f"pd_dev_{key}"
    lines = [f"flush set {TABLE} {name}" for name in (net, dev)]
    if prefix is not None and seconds > 0:
        index, group = device
        require(
            type(index) is int
            and 0 < index < 2**31
            and type(group) is int
            and 0x40000000 <= group <= 0x4FFFFFFF,
            "invalid PD kernel identity",
        )
        require(type(seconds) is int and seconds <= GRANT_SECONDS, "invalid PD lease deadline")
        network = IPv6Network(prefix, strict=True)
        lines += [
            f"add element {TABLE} {dev} {{ {index} . {group} timeout {seconds}s }}",
            f"add element {TABLE} {net} {{ {network} timeout {seconds}s }}",
        ]
    return "\n".join(lines) + "\n"


def valid_lease(event, intent, now):
    if not event or event["token"] != intent["token"] or event["event"] not in LIVE_EVENTS:
        return False
    if (
        event["server"] != intent["server_duid"]
        or event["duid"] != intent["client_duid"]
        or event["iaid"] != 1
    ):
        return False
    if not 0 <= event["observed"] <= now < event["valid_until"] <= event["observed"] + 240:
        return False
    if not event["observed"] <= event["preferred_until"] <= event["valid_until"]:
        return False
    prefix = belongs(event["prefix"], intent["pool"])
    lan, gateway = lan_subnet(prefix)
    return (event["lan"], event["gateway"]) == (str(lan), str(gateway))


def policy_rules(document):
    chains = {}
    for obj in document["nftables"]:
        rule = obj.get("rule")
        if rule and rule["chain"] in {"ipv6_forward", "ipv6_fragments", "pd_input", "pd_output"}:
            chains.setdefault(rule["chain"], []).append(
                [expr for expr in rule["expr"] if "counter" not in expr]
            )
    return chains


def sealed_coverage(prior, now, wall):
    if not prior:
        return None
    elapsed = now - prior["monotonic"]
    if (
        not 0 < elapsed < prior["deadline"] - prior["monotonic"]
        or not 0 < wall - prior["wall"] < prior["grant_until"] - prior["wall"]
        or abs(wall - prior["wall"] - elapsed) > 0.25
    ):
        return None
    return {
        "segment": prior["segment"],
        "starts_at": prior["wall"],
        "stops_at": wall,
        "grant_until": prior["grant_until"],
    }


class IPv6PD:
    def __init__(self, path, plan, info, rows, execute, docker, aaa):
        self.path, self.rows, self.execute, self.docker, self.aaa = path, rows, execute, docker, aaa
        self.instance, self.profile = info["instance"], plan["profile"]
        inventory = load_inventory(path / "inventory.json")
        self.book = pppoe_plan(self.profile, inventory)
        self.plan, self.files = render(self.profile, inventory)
        self.meta = path / "ipv6.json"
        self.persist = database_storage(self.profile, self.instance) / "ipv6"
        self.providers = [*self.book["bngs"], "edge-01", "upstream-01"]
        self.forwarders = set(self.providers) | {
            r["cpe"] for r in self.book["subscribers"].values()
        }

    def exec(self, node, *args, **options):
        return self.execute(self.rows[node], *args, **options)

    def json(self, node, *args):
        return json.loads(self.exec(node, *args, timeout=4).stdout)

    def nft(self, node, script, check=False):
        args = ["-c"] if check else []
        self.exec(node, "nft", *args, "-f", "-", input_text=script, timeout=5)

    def file(self, node, path, content):
        private_file(self.execute, self.rows[node], f"{RUN}/{path}", content)

    def remote(self, node, file):
        result = self.exec(node, "cat", f"{RUN}/{file}", check=False, timeout=4)
        return json.loads(result.stdout) if result.returncode == 0 else None

    def identity(self):
        result = {}
        for node in (*self.forwarders, "internet-01"):
            row = self.rows[node]
            scope = Path(f"/proc/{row['State']['Pid']}/ns/net").stat()
            result[node] = [row["Id"], scope.st_dev, scope.st_ino]
        return {
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "nodes": result,
        }

    def launch(self, node, user, *args):
        self.docker("exec", "-d", "--user", user, self.rows[node]["Id"], *args, timeout=4)

    def command(self, node, role, deadline, *command, extra=()):
        self.launch(
            node,
            "0:0",
            "env",
            f"PYTHONPATH={LIB}",
            *extra,
            "python3",
            "-m",
            "automation.pd_client",
            "run",
            role,
            str(deadline),
            *command,
        )

    def worker(self, node, role, executable):
        state = self.remote(node, f"{role}.json")
        if not state or type(state.get("pid")) is not int or state["pid"] <= 1:
            return None
        pid = state["pid"]
        stat = self.exec(node, "cat", f"/proc/{pid}/stat", check=False, timeout=3)
        args = self.exec(node, "cat", f"/proc/{pid}/cmdline", check=False, timeout=3)
        if stat.returncode or args.returncode:
            return None
        fields = stat.stdout.rsplit(") ", 1)[1].split()
        return (
            pid
            if (
                fields[19] == state["start"]
                and int(fields[1]) == state.get("parent")
                and args.stdout.split("\0")[0] == executable
            )
            else None
        )

    def stop(self, node, role, executable):
        pid = self.worker(node, role, executable)
        if pid is not None:
            self.exec(node, "kill", "-TERM", str(pid), check=False, timeout=3)
        self.exec(node, "flock", "-w", "4", f"{RUN}/{role}.lock", "true", timeout=5)

    def addr(self, node, device):
        return self.json(node, "ip", "-6", "-j", "addr", "show", "dev", device)

    def links(self, node, device):
        command = self.exec(
            node, "ip", "-j", "-details", "link", "show", "dev", device, check=False, timeout=4
        )
        return read_link(json.loads(command.stdout), device) if command.returncode == 0 else None

    def cfg(self):
        state = json.loads(self.meta.read_text())
        require(
            state["phase"] == "configured"
            and state["identity"] == self.identity()
            and re.fullmatch(r"[0-9a-f]{32}", state["generation"]),
            "IPv6 runtime namespace changed; existing leases expire",
        )
        self.policy = state["policy"].copy()
        cpe_policy = self.path / "ipv6-cpe-policy.json"
        if cpe_policy.is_file():
            self.policy.update(json.loads(cpe_policy.read_text()))
        return state

    def journal(self, state):
        return self.persist / state["generation"] / "sessions.json"

    def process_ready(self, node, role):
        binaries = {
            "odhcp6c": "/usr/local/sbin/odhcp6c",
            "radvd": "/usr/sbin/radvd",
            "dnsmasq": "/usr/sbin/dnsmasq",
        }
        return self.worker(node, role, binaries[role])

    def configure(self):
        require(
            not self.meta.exists() and not (self.path / "pppoe.json").exists(),
            "configure IPv6 once, after CGNAT and before PPPoE",
        )
        for node in (*self.providers, "internet-01"):
            self.exec(node, "conntrack", "-V")
            if node in self.book["bngs"]:
                for name in IPV6_MODULES:
                    self.exec(node, "test", "-r", f"{MODULE_DIR}/lib{name}.so")
                for dictionary in (
                    "dictionary.rfc3162",
                    "dictionary.rfc4818",
                    "dictionary.rfc6911",
                ):
                    self.exec(
                        node, "test", "-r", f"/opt/accel-ppp/share/accel-ppp/radius/{dictionary}"
                    )
        extra = {}
        for circuit in self.book["subscribers"].values():
            cpe, host, lan = circuit["cpe"], circuit["host"], circuit["lan"]
            for binary in (
                "/usr/local/sbin/odhcp6c",
                "/usr/sbin/radvd",
                "/usr/sbin/dnsmasq",
                f"{LIB}/pd-event.sh",
            ):
                self.exec(cpe, "test", "-x", binary)
            addresses = poll(
                lambda cpe=cpe, lan=lan: linklocal(self.addr(cpe, lan)), f"{cpe} LAN link-local", 5
            )
            require(len(addresses) == 1, "unexpected LAN link-local addresses")
            extra[host] = host_policy(circuit, self.host_interface(host), addresses[0])
            self.nft(cpe, self.files[f"{cpe}.nft"], check=True)
            self.exec(cpe, "install", "-d", "-m", "0700", RUN)
        policies = {
            **extra,
            **{node: self.files[f"{node}.nft"] for node in (*self.providers, "internet-01")},
        }
        for node, policy in policies.items():
            self.nft(node, policy, check=True)
        state = {"phase": "pending", "generation": uuid4().hex, "identity": self.identity()}
        directory = self.journal(state).parent
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        atomic_json(
            directory / "duids.json",
            {sub: "0004" + uuid4().hex for sub in self.book["subscribers"]},
        )
        atomic_json(self.journal(state), {"pending": False, "rows": {}, "retired": []})
        atomic_json(self.meta, state)
        for node, policy in policies.items():
            self.nft(node, policy)
        for row in self.plan["routes"]:
            route = Route(**row)
            self.exec(route.node, *route.argv())
        self.verify_routes()
        self.policy = {
            node: policy_rules(self.kernel_policy(node, forward=node in self.forwarders))
            for node in policies
        }
        state["policy"] = self.policy
        self.launch(
            "internet-01",
            "65534:65534",
            "python3",
            "/usr/local/lib/isp-cgnat/internet_service.py",
            self.plan["simulation"],
            *map(str, PORTS),
            *(
                ("--performance",)
                if json.loads((self.path / "instance.json").read_text()).get("bgp")
                else ()
            ),
        )
        self.launch(
            "internet-01",
            "0:0",
            "python3",
            "/usr/local/lib/isp-cgnat/ipv6_dns.py",
            self.plan["simulation"],
        )
        poll(self.simulator, "IPv6 simulator and lab DNS listeners", 10)
        for node in self.providers:
            namespace_run(self.rows[node], "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
        for circuit in self.book["subscribers"].values():
            host = circuit["host"]
            host_lan = self.host_interface(host)
            namespace_run(
                self.rows[host],
                "sysctl",
                "-w",
                f"net.ipv6.conf.{host_lan}.accept_ra=2",
                f"net.ipv6.conf.{host_lan}.autoconf=1",
            )
            self.resolver(host)
        state["phase"] = "configured"
        atomic_json(self.meta, state)

    def resolver(self, host, gateway="::1"):
        """Replace only the owned HOST resolver, with no public fallback."""
        address = IPv6Address(gateway)
        self.exec(
            host,
            "tee",
            "/etc/resolv.conf",
            timeout=3,
            input_text=f"nameserver {address}\noptions timeout:1 attempts:1\n",
        )

    def host_interface(self, node):
        return next(
            end["interface"]
            for link in self.plan["links"].values()
            if link["kind"] == "subscriber-lan"
            for end in link["endpoints"]
            if end["node"].lower() == node
        )

    def kernel_policy(self, node, *, forward):
        document = self.json(node, "nft", "-j", "-n", "-y", "list", "table", *TABLE.split())
        rules = [entry["rule"] for entry in document["nftables"] if "rule" in entry]
        chains = {
            entry["chain"]["name"]: entry["chain"]
            for entry in document["nftables"]
            if "chain" in entry
        }
        require(
            not any(chain.get("type") == "nat" for chain in chains.values()),
            f"{node}: unexpected NAT chain in the native IPv6 policy table",
        )
        frag = chains["ipv6_fragments"]
        require(
            (
                frag["family"],
                frag["table"],
                frag["type"],
                frag["hook"],
                frag["prio"],
                frag["policy"],
            )
            == ("inet", TABLE.split()[1], "filter", "prerouting", -460, "accept"),
            f"{node}: unexpected IPv6 fragment hook",
        )
        for direction, priority in (("input", 0), ("output", -150)):
            target = f"pd_{direction}"
            if target in chains:
                jump = [V6_JUMP[0], {"jump": {"target": target}}]
                first = next(row["expr"] for row in rules if row["chain"] == direction)
                base = chains[direction]
                require(
                    (base["type"], base["hook"], base["prio"]) == ("filter", direction, priority)
                    and first == jump,
                    f"{node}: IPv6 {direction} dispatch changed",
                )
        if forward:
            first = next(row["expr"] for row in rules if row["chain"] == "forward")
            deny = [row["expr"] for row in rules if row["chain"] == "ipv6_forward"][-1][-1]
            require(
                tuple(chains["forward"][key] for key in ("type", "hook", "prio", "policy"))
                == ("filter", "forward", 0, "drop")
                and first == V6_JUMP
                and deny == {"drop": None},
                f"{node}: invalid IPv6 default deny",
            )
        current = policy_rules(document)
        for chain, expected in getattr(self, "policy", {}).get(node, {}).items():
            live = iter(current.get(chain, []))
            for rule in expected:
                for actual in live:
                    if actual == rule:
                        break
                    # A fixture can insert an additional deny. A changed allow
                    # or control transfer invalidates the reviewed chain.
                    require(actual[-1] == {"drop": None}, f"{node}: unexpected IPv6 rule")
                else:
                    raise LabError(f"{node}: missing IPv6 rule")
            require(all(rule[-1] == {"drop": None} for rule in live), f"{node}: extra IPv6 rule")
        return document

    def verify_lease(self, row):
        circuit = self.book["subscribers"][row["subscriber"]]
        deadlines = []
        for node, key in ((row["node"], lease_key(row["subscriber"])), (circuit["cpe"], "lan")):
            sampled = monotonic()
            require(node in self.policy, f"{node}: IPv6 policy baseline is missing")
            doc = self.kernel_policy(node, forward=True)
            required = {f"pd_dev_{key}", f"pd_net_{key}"}
            sets = {obj["set"]["name"]: obj["set"] for obj in doc["nftables"] if "set" in obj}
            for name in required:
                item = sets[name]
                require(
                    "timeout" in item["flags"] and len(item.get("elem", [])) == 1,
                    f"{node}: empty or untimed IPv6 grant",
                )
                expires = item["elem"][0]["elem"]["expires"]
                require(
                    item["family"] == "inet"
                    and item["table"] == TABLE.split()[1]
                    and item["type"]
                    == ("ipv6_addr" if name.startswith("pd_net_") else ["iface_index", "devgroup"])
                    and ("interval" in item["flags"]) == name.startswith("pd_net_")
                    and type(expires) in (float, int)
                    and 0 < expires <= GRANT_SECONDS,
                    f"{node}: invalid lease type or timeout",
                )
                deadlines.append(sampled + expires - 1)
            key_value = sets[f"pd_net_{key}"]["elem"][0]["elem"]["val"]
            require(
                prefix_key(key_value) == IPv6Network(row["lan" if key == "lan" else "prefix"]),
                f"{node}: PD network grant differs from the live delegation",
            )
            # Numeric nft JSON can still print an interface name in an iface_index atom.
            dev = sets[f"pd_dev_{key}"]["elem"]
            value = dev[0]["elem"]["val"]["concat"]
            index = row["cpe_index"] if key == "lan" else row["ifindex"]
            name = PPP_DEVICE if key == "lan" else row["interface"]
            require(
                len(dev) == 1
                and value[0] in {index, str(index), name}
                and int(value[1]) == row["group"],
                "PD device grant differs from the session",
            )
        return min(deadlines)

    def guard_defaults(self, name, defaults):
        if not defaults:
            return
        if name in self.book["bngs"]:
            expected = next(
                row
                for row in self.plan["routes"]
                if row["node"] == name and row["prefix"] == "::/0"
            )
            require(
                len(defaults) == 1
                and (defaults[0].get("gateway"), defaults[0].get("dev"))
                == (expected["gateway"], expected["device"]),
                "unexpected BNG default",
            )
            return
        for circuit in self.book["subscribers"].values():
            if name == circuit["cpe"]:
                expected = ("fe80::1", PPP_DEVICE)
            elif name == circuit["host"]:
                router = linklocal(self.addr(circuit["cpe"], circuit["lan"]))
                require(
                    len(router) == 1 and defaults[0].get("protocol") == "ra",
                    "HOST IPv6 default was not learned via RA",
                )
                expected = (str(router[0]), self.host_interface(name))
            else:
                continue
            require(
                len(defaults) == 1
                and (defaults[0].get("gateway"), defaults[0].get("dev")) == expected,
                f"{name}: IPv6 default escapes the subscriber path",
            )
            return
        raise LabError(f"{name}: unauthorized IPv6 default")

    def simulator(self):
        tcp = self.exec("internet-01", "ss", "-H", "-lnt6", timeout=4).stdout
        udp = self.exec("internet-01", "ss", "-H", "-lnu6", timeout=4).stdout
        address = f"[{self.plan['simulation']}]"
        return all(f"{address}:{port}" in tcp for port in (53, 8080)) and all(
            f"{address}:{port}" in udp for port in (53, 9000)
        )

    def verify_routes(self):
        from automation.bgp import persistent_routes, state_uses_bgp

        bgp = state_uses_bgp(self.path)
        for node in (*self.providers, "internet-01"):
            wanted = [Route(**row) for row in persistent_routes(self.plan["routes"], node, bgp)]
            active = self.json(node, "ip", "-6", "-j", "route", "show", "proto", PROTO)
            require(len(active) == len(wanted), f"{node}: unexpected IPv6 route count")
            for route in wanted:
                dst = "default" if route.prefix == "::/0" else route.prefix
                if dst.endswith("/128"):
                    dst = dst.removesuffix("/128")
                require(
                    any(
                        row.get("dst") in (dst, route.prefix)
                        and (
                            (row.get("gateway"), row.get("dev")) == (route.gateway, route.device)
                            if route.device
                            else row.get("type") == "blackhole"
                        )
                        for row in active
                    ),
                    f"{node}: native IPv6 route {route.prefix} differs",
                )

    def peer(self, fixture, sub):
        target = live_target(fixture, sub)
        if not target or not re.fullmatch(r"ppp[0-9]+", target["interface"]):
            return None
        if open_record(self.aaa, target) != target["class"]:
            return None
        bng, dev = target["node"], target["interface"]
        cpe = self.book["subscribers"][sub]["cpe"]
        bng_link, cpe_link = self.links(bng, dev), self.links(cpe, PPP_DEVICE)
        if not bng_link or not cpe_link:
            return None
        if fixture.address(bng, dev) != (fixture.book["bngs"][bng]["peer"], target["address"]):
            return None
        if fixture.address(cpe, PPP_DEVICE) != (
            target["address"],
            fixture.book["bngs"][bng]["peer"],
        ):
            return None
        bng_ll, cpe_ll = linklocal(self.addr(bng, dev)), linklocal(self.addr(cpe, PPP_DEVICE))
        if bng_ll != [IPv6Address("fe80::1")] or cpe_ll != [
            IPv6Address(int(IPv6Address("fe80::")) + int(sub.split("-")[-1]) + 16)
        ]:
            return None
        target.update(ifindex=bng_link[0], cpe_index=cpe_link[0], cpe=cpe)
        target["group"] = device_group(self.instance, target)
        if any(link[1] not in (0, target["group"]) for link in (bng_link, cpe_link)):
            return None
        from automation.qos import admits

        if not admits(fixture, self.instance, target):
            return None
        return target

    def installed(self, row, prefix):
        entries = self.json(row["node"], "ip", "-6", "-j", "route", "show", "exact", prefix)
        return (
            len(entries) == 1
            and entries[0].get("dst") == prefix
            and (entries[0].get("dev") == row["interface"] and not entries[0].get("gateway"))
        )

    def gate(self, row, remaining=0):
        circuit = self.book["subscribers"][row["subscriber"]]
        cpe, key = circuit["cpe"], lease_key(row["subscriber"])
        providers = (row["node"],) if "node" in row else tuple(self.book["bngs"])
        if remaining:
            remaining = min(remaining, grant_seconds(row["valid_until"], monotonic()))
            require(remaining > 0, "delegation too close to expiry")
            (bng,) = providers
            self.nft(bng, ruleset(row["prefix"], (row["ifindex"], row["group"]), remaining, key))
            remaining = min(remaining, grant_seconds(row["valid_until"], monotonic()))
            require(remaining > 0, "delegation expired between provider and CPE admission")
            self.exec(
                cpe,
                "env",
                f"PYTHONPATH={LIB}",
                "python3",
                "-m",
                "automation.pd_client",
                "apply",
                row["token"],
                str(row["observed"]),
                str(remaining),
                input_text=ruleset(row["lan"], (row["cpe_index"], row["group"]), remaining),
                timeout=5,
            )
        else:
            # Scope both sides even if either transaction encounters a failure.
            errors = []
            for node, lease in ((cpe, "lan"), *((bng, key) for bng in providers)):
                try:
                    self.nft(node, ruleset(key=lease))
                except ERRORS as exc:
                    errors.append(exc)
            if errors:
                raise LabError("PD gate close failed; unrenewed kernel leases expire") from errors[
                    0
                ]

    def conntrack(self, row):
        prefix = str(belongs(row["prefix"], self.plan["pools"][row["node"]]))
        for node in (row["cpe"], row["node"], "edge-01", "upstream-01", "internet-01"):
            for direction in ("--orig-src", "--orig-dst", "--reply-src", "--reply-dst"):
                scoped_delete(
                    lambda *args, node=node, **kw: self.exec(node, *args, timeout=3, **kw),
                    (direction, prefix),
                    family="ipv6",
                )

    def ads_down(self, row):
        circuit = self.book["subscribers"][row["subscriber"]]
        cpe, lan = row["cpe"], circuit["lan"]
        self.resolver(circuit["host"])
        for role, binary in (("radvd", "/usr/sbin/radvd"), ("dnsmasq", "/usr/sbin/dnsmasq")):
            self.stop(cpe, role, binary)
        if row.get("lan"):
            self.exec(
                cpe,
                "env",
                f"PYTHONPATH={LIB}",
                "python3",
                "-m",
                "automation.pd_client",
                "withdraw",
                lan,
                row["lan"],
                row["gateway"],
                check=False,
                timeout=3,
            )
            self.exec(
                cpe,
                "ip",
                "-6",
                "addr",
                "del",
                f"{row['gateway']}/64",
                "dev",
                lan,
                check=False,
                timeout=3,
            )
        self.exec(
            cpe, "ip", "-6", "route", "del", "default", "proto", PROTO, check=False, timeout=3
        )

    def close(self, row, *, session=False):
        self.gate(row)
        if row.get("prefix"):
            self.ads_down(row)
            row.pop("resolver_ready", None)
            self.conntrack(row)
            if row.get("lease_id"):
                retire(self.aaa.db, row["lease_id"], time())
        if session:
            self.set_intent(row["cpe"], {})
            self.stop(row["cpe"], "odhcp6c", "/usr/local/sbin/odhcp6c")

    def set_intent(self, cpe, intent):
        self.exec(
            cpe,
            "env",
            f"PYTHONPATH={LIB}",
            "python3",
            "-m",
            "automation.pd_client",
            "intent",
            input_text=json.dumps(intent),
            timeout=4,
        )

    def expected_intent(self, row):
        server = int(row["node"].split("-")[-1])
        return {
            "token": row["token"],
            "pool": self.plan["pools"][row["node"]],
            "group": row["group"],
            "ifindex": row["cpe_index"],
            "server_duid": f"0003001b{server:016x}",
            "client_duid": row["duid"],
        }

    def start_client(self, row, duid):
        current = self.links(row["node"], row["interface"])
        require(current is not None and current[0] == row["ifindex"], "BNG PPP device changed")
        self.exec(
            row["node"],
            "ip",
            "link",
            "set",
            "dev",
            row["interface"],
            "group",
            str(row["group"]),
            timeout=3,
        )
        self.exec(
            row["cpe"],
            "ip",
            "link",
            "set",
            "dev",
            PPP_DEVICE,
            "group",
            str(row["group"]),
            timeout=3,
        )
        cpe = row["cpe"]
        self.set_intent(cpe, self.expected_intent(row))
        self.command(
            cpe,
            "odhcp6c",
            0,
            "/usr/local/sbin/odhcp6c",
            "-N",
            "none",
            "-F",
            "-P",
            "56:1",
            "-c",
            duid,
            "-s",
            f"{LIB}/pd-event.sh",
            PPP_DEVICE,
            extra=(f"ISP_PD_TOKEN={row['token']}",),
        )

    def advertise(self, row):
        cpe, prefix = row["cpe"], row["lan"]
        lan = self.book["subscribers"][row["subscriber"]]["lan"]
        life = ra_lifetimes(row["preferred_until"], row["valid_until"], monotonic())
        self.exec(
            cpe,
            "ip",
            "-6",
            "addr",
            "replace",
            f"{row['gateway']}/64",
            "dev",
            lan,
            "valid_lft",
            str(life["valid"]),
            "preferred_lft",
            str(life["preferred"]),
            timeout=3,
        )
        poll(lambda: self.has_address(cpe, lan, row["gateway"]), f"{cpe} gateway DAD", 5)
        self.exec(
            cpe,
            "ip",
            "-6",
            "route",
            "replace",
            "default",
            "via",
            "fe80::1",
            "dev",
            PPP_DEVICE,
            "src",
            row["gateway"],
            "proto",
            PROTO,
            timeout=3,
        )
        # Reserve dispatch time for PIO and stop fixed router/RDNSS advertisements
        # early enough that even the last full lifetime fits the delegation.
        life = ra_lifetimes(row["preferred_until"], row["valid_until"], monotonic() + 5)
        ra = template("cpe/radvd.conf.in", lan=lan, prefix=prefix, dns=row["gateway"], **life)
        deadline = row["valid_until"] - max(life["router"], life["rdnss"]) - 2
        require(monotonic() < deadline, "delegation too close to expiry for advertisements")
        self.file(cpe, "radvd.conf", ra)
        self.exec(cpe, "/usr/sbin/radvd", "-c", "-C", f"{RUN}/radvd.conf", timeout=3)
        self.refresh_service(
            cpe,
            "radvd",
            deadline,
            "/usr/sbin/radvd",
            "-n",
            "-C",
            f"{RUN}/radvd.conf",
            "-p",
            f"{RUN}/radvd.pid",
        )
        if not self.process_ready(cpe, "dnsmasq"):
            dns = template(
                "cpe/dnsmasq-ipv6.conf.in",
                lan=lan,
                gateway=row["gateway"],
                simulator=self.plan["simulation"],
            )
            self.file(cpe, "dnsmasq.conf", dns)
            self.exec(
                cpe, "/usr/sbin/dnsmasq", "--test", f"--conf-file={RUN}/dnsmasq.conf", timeout=3
            )
        self.refresh_service(
            cpe,
            "dnsmasq",
            row["valid_until"] - 2,
            "/usr/sbin/dnsmasq",
            "--keep-in-foreground",
            f"--conf-file={RUN}/dnsmasq.conf",
            f"--pid-file={RUN}/dnsmasq.pid",
        )

    def refresh_service(self, cpe, role, deadline, executable, *args):
        pid = self.worker(cpe, role, executable)
        if pid is None:
            self.stop(cpe, role, executable)
            self.command(cpe, role, deadline, executable, *args)
            return
        identity = self.remote(cpe, f"{role}.json")
        require(identity and identity["pid"] == pid, "IPv6 worker identity changed")
        self.file(cpe, f"{role}-deadline.json", json.dumps({**identity, "deadline": deadline}))
        if role == "radvd":
            require(
                self.worker(cpe, role, executable) == pid, "radvd process changed before reload"
            )
            self.exec(cpe, "kill", "-HUP", str(pid), timeout=3)

    @staticmethod
    def key(row):
        return tuple(row[field] for field in ("class", "sid", "ifindex", "cpe_index", "group"))

    def close_all(self):
        errors = []
        for sub in self.book["subscribers"]:
            try:
                self.gate({"subscriber": sub})
            except ERRORS as exc:
                errors.append(exc)
        if errors:
            raise LabError("could not close every IPv6 gate; unrenewed leases expire") from errors[
                0
            ]

    def sync(self, fixture):
        state = self.cfg()
        path = self.journal(state)
        try:
            book = json.loads(path.read_text())
        except ERRORS as exc:
            # Enumerate the inventory's only dynamic sets even when the journal is unreadable.
            self.close_all()
            raise LabError("IPv6 session journal is unreadable") from exc
        if book["pending"]:
            self.close_all()
            for row in book["rows"].values():
                self.close(row, session=True)
                if row.get("prefix"):
                    book["retired"].append(
                        {key: row[key] for key in ("node", "ifindex", "class", "group", "prefix")}
                    )
            book["rows"].clear()
        book["pending"] = True
        try:
            atomic_json(path, book)
            duids = json.loads((path.parent / "duids.json").read_text())
            self.reconcile(fixture, state, book, path, duids)
            book["pending"] = False
            atomic_json(path, book)
        except (*ERRORS, KeyboardInterrupt):
            self.close_all()
            raise

    def reconcile(self, fixture, state, book, path, duids):
        require(
            self.aaa.status()["ready"] and self.simulator(), "IPv6 AAA or simulator unavailable"
        )
        active = book["rows"]
        targets = {
            sub: self.peer(fixture, sub)
            for sub in self.book["subscribers"]
            if self.aaa.db.subscriber_state(sub) == "active"
        }
        candidates = {}
        observed_prefixes = []
        retiring = {}
        for sub, row in active.items():
            target = targets.get(sub)
            if not target or self.key(row) != self.key(target):
                retiring[sub] = True
                continue
            cpe = row["cpe"]
            running = self.process_ready(cpe, "odhcp6c")
            if running:
                try:
                    intent = self.remote(cpe, "intent.json")
                    event = self.remote(cpe, "lease.json")
                    eligible = intent == self.expected_intent(row) and valid_lease(
                        event, intent, monotonic()
                    )
                except (AttributeError, KeyError, TypeError, ValueError):
                    eligible = False
                if eligible:
                    observed_prefixes.append(event["prefix"])
                    if self.installed(row, event["prefix"]):
                        candidates[sub] = {**event, "route_wall": time(), "route_mono": monotonic()}
            if not running or (
                row.get("prefix")
                and (
                    "route_wall" not in row
                    or row["prefix"] != candidates.get(sub, {}).get("prefix")
                )
            ):
                retiring[sub] = not running

        if len(observed_prefixes) != len(set(observed_prefixes)):
            raise LabError("duplicate live delegated prefix")

        # Retire and verify cleanup for all obsolete rows before any new grant.
        for sub in retiring:
            self.gate(active[sub])
        for sub, session in retiring.items():
            row = active[sub]
            self.close(row, session=session)
            if row.get("prefix"):
                book["retired"].append(
                    {key: row[key] for key in ("node", "ifindex", "class", "group", "prefix")}
                )
            if session:
                active.pop(sub)
            else:
                for key in (
                    "prefix",
                    "lan",
                    "gateway",
                    "lease_id",
                    "observed",
                    "observed_wall",
                    "activated_wall",
                    "route_wall",
                    "preferred_until",
                    "valid_until",
                    "server",
                    "iaid",
                    "proof",
                    "grant_until",
                ):
                    row.pop(key, None)
            atomic_json(path, book)

        for sub, target in targets.items():
            if not target:
                continue
            if sub not in active:
                # A reused ifindex cannot inherit a colliding group from an older PPP identity.
                require(
                    not any(
                        old["node"] == target["node"]
                        and old["ifindex"] == target["ifindex"]
                        and old["class"] != target["class"]
                        and old["group"] == target["group"]
                        for old in book["retired"]
                    ),
                    "ambiguous reuse of a PPP device identity",
                )
                row = {**target, "token": uuid4().hex, "duid": duids[sub]}
                active[sub] = row
                atomic_json(path, book)
                self.start_client(row, duids[sub])
            elif sub in candidates:
                self.reconcile_one(fixture, state, book, path, active[sub], candidates[sub])

    def reconcile_one(self, fixture, state, book, path, row, event):
        cpe = row["cpe"]
        new = "lease_id" not in row
        fresh = row.get("observed") != event["observed"]
        if new:
            row.update(
                lease_id=uuid4().hex,
                route_wall=event["route_wall"],
                observed_wall=event["route_wall"] - (event["route_mono"] - event["observed"]),
            )
        row.update(
            {
                key: event[key]
                for key in (
                    "prefix",
                    "lan",
                    "gateway",
                    "server",
                    "iaid",
                    "observed",
                    "preferred_until",
                    "valid_until",
                )
            }
        )
        if new:
            atomic_json(path, book)
            self.gate(row)
            self.conntrack(row)
            self.advertise(row)
            return
        if fresh:
            row.pop("proof", None)
            atomic_json(path, book)
            self.advertise(row)
            return
        if monotonic() + 23 >= row["valid_until"]:
            row.pop("proof", None)
            self.gate(row)
            return
        if not all(self.process_ready(cpe, role) for role in ("radvd", "dnsmasq")):
            row.pop("proof", None)
            self.gate(row)
            self.advertise(row)
            return
        latest = self.peer(fixture, row["subscriber"])
        require(
            latest
            and self.key(row) == self.key(latest)
            and self.links(row["node"], row["interface"]) == (row["ifindex"], row["group"])
            and self.links(cpe, PPP_DEVICE) == (row["cpe_index"], row["group"]),
            "PPP identity changed before IPv6 grant",
        )
        check_time = monotonic()
        remaining = grant_seconds(row["valid_until"], check_time)
        if remaining <= 0:
            self.gate(row)
            return
        proof = row.pop("proof", None)
        coverage = None
        checked_policy = False
        if proof and check_time < proof["deadline"]:
            try:
                deadline = self.verify_lease(row)
            except ERRORS:
                # A missing or expired grant cannot seal an interval.
                self.gate(row)
            else:
                checked_policy = True
                before, wall = monotonic(), time()
                if before < deadline:
                    coverage = sealed_coverage(proof, before, wall)
        if not checked_policy:
            for node in (row["node"], cpe):
                require(node in self.policy, f"{node}: IPv6 policy baseline is missing")
                self.kernel_policy(node, forward=True)
        remaining = grant_seconds(row["valid_until"], monotonic())
        if remaining <= 0:
            self.gate(row)
            return
        check_time = monotonic()
        self.gate(row, remaining)
        deadline = min(self.verify_lease(row), check_time + remaining)
        verified, wall = monotonic(), time()
        require(verified < deadline, "IPv6 grants expired before confirmation")
        remaining_valid = row["valid_until"] - verified
        row["proof"] = {
            "segment": uuid4().hex,
            "wall": wall,
            "monotonic": verified,
            "deadline": deadline,
            "grant_until": wall + deadline - verified,
        }
        row.setdefault("activated_wall", wall)
        require(
            observe(
                self.aaa.db,
                self.instance,
                state["generation"],
                row,
                {
                    "observed": row["observed_wall"],
                    "route": row["route_wall"],
                    "activated": row["activated_wall"],
                    "confirmed": wall,
                    "preferred": wall + row["preferred_until"] - verified,
                    "valid": wall + remaining_valid,
                },
                coverage,
            ),
            "IPv6 evidence no longer matches active AAA",
        )
        host = self.book["subscribers"][row["subscriber"]]["host"]
        if not row.get("resolver_ready") and self.host_ready(
            row, self.book["subscribers"][row["subscriber"]]
        ):
            try:
                self.resolver(host, row["gateway"])
            except ERRORS:
                row["resolver_ready"] = False
            else:
                row["resolver_ready"] = True
        row["grant_until"] = deadline

    def has_address(self, node, interface, address):
        return any(
            item["local"] == address and not (item.get("tentative") or item.get("dadfailed"))
            for entry in self.addr(node, interface)
            for item in entry["addr_info"]
        )

    def host_ready(self, row, circuit):
        host = circuit["host"]
        interface = self.host_interface(host)
        routes = self.json(host, "ip", "-6", "-j", "route", "show", "default")
        self.guard_defaults(host, routes)
        network = IPv6Network(row["lan"])
        return bool(routes) and any(
            addr["family"] == "inet6"
            and IPv6Address(addr["local"]) in network
            and addr.get("scope") == "global"
            and not (addr.get("tentative") or addr.get("dadfailed") or addr.get("deprecated"))
            for entry in self.addr(host, interface)
            for addr in entry["addr_info"]
        )

    def test_dns(self, host, gateway):
        result = self.exec(
            host,
            "python3",
            "-c",
            """
import sys
sys.path.insert(0, "/usr/local/lib/isp-cgnat")
from ipv6_dns import query
for tcp in (False, True):
    assert query(sys.argv[1], 53, 28, sys.argv[2], tcp=tcp)
""",
            gateway,
            self.plan["simulation"],
            timeout=4,
            check=False,
        )
        return result.returncode == 0

    def status(self, fixture, *, probe=False):
        from automation.cgnat_reconcile import active

        state = self.cfg()
        self.verify_routes()
        cgn = self.exec("cgn-01", "cat", "/proc/sys/net/ipv6/conf/all/forwarding", timeout=3)
        require(cgn.stdout.strip() == "0", "unexpected IPv6 forwarding on CGN")
        journal = json.loads(self.journal(state).read_text())
        healthy = self.simulator() and active(self.instance, "ipv6") and not journal["pending"]
        sessions = {}
        for name in (*self.providers, "internet-01"):
            self.kernel_policy(name, forward=name in self.providers)
        for sub, circuit in self.book["subscribers"].items():
            expected = self.aaa.db.subscriber_state(sub) == "active"
            row = journal["rows"].get(sub, {})
            peer = (
                self.peer(fixture, sub) if fixture and fixture.meta.is_file() and expected else None
            )
            lease = bool(row.get("prefix") and row.get("valid_until", 0) > monotonic())
            record = {"expected_active": expected, "ipv6cp_and_aaa": bool(peer), "ia_pd": lease}
            if lease:
                try:
                    record["bng_route"] = self.installed(row, row["prefix"])
                    record["cpe_lan"] = self.has_address(
                        circuit["cpe"], circuit["lan"], row["gateway"]
                    )
                    record["radvd"] = bool(self.process_ready(circuit["cpe"], "radvd"))
                    record["slaac_and_ra_default"] = self.host_ready(row, circuit)
                    self.verify_lease(row)
                    record["ipv6_firewall"] = bool(row.get("grant_until", 0) > monotonic())
                    record["prefix"] = row["prefix"]
                    record["lan"] = row["lan"]
                    record["valid_seconds"] = max(0, int(row["valid_until"] - monotonic()))
                    if probe and record["slaac_and_ra_default"]:
                        resolved = self.exec(
                            circuit["host"],
                            "getent",
                            "ahostsv6",
                            "internet.lab.test",
                            timeout=4,
                            check=False,
                        )
                        record["dns"] = (
                            self.test_dns(circuit["host"], row["gateway"])
                            and resolved.returncode == 0
                            and self.plan["simulation"] in resolved.stdout.split()
                        )
                        record["native_ipv6"] = (
                            self.exec(
                                circuit["host"],
                                "ping",
                                "-6",
                                "-c",
                                "1",
                                "-W",
                                "1",
                                self.plan["simulation"],
                                check=False,
                                timeout=3,
                            ).returncode
                            == 0
                        )
                except ERRORS:
                    record["ipv6_firewall"] = False
            required = (
                "ipv6cp_and_aaa",
                "ia_pd",
                "bng_route",
                "cpe_lan",
                "radvd",
                "slaac_and_ra_default",
                "ipv6_firewall",
            )
            if probe:
                required += ("dns", "native_ipv6")
            if fixture and fixture.meta.is_file():
                healthy = healthy and (
                    all(record.get(key) for key in required) if expected else not lease and not peer
                )
            sessions[sub] = record
        return {"ready": healthy, "generation": state["generation"], "subscribers": sessions}
