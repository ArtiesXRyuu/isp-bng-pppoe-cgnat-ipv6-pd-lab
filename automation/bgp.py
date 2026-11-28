"""Own and verify the optional Stage 08 transit in the existing deployment."""

import hashlib
import json
import subprocess
from ipaddress import ip_address, ip_network
from pathlib import Path
from time import monotonic

from automation.bgp_fib import provider_addresses, verify_lookup, verify_routes, verify_rules
from automation.ipam.validate import load_inventory
from automation.ipv4_routes import ROUTE_PROTOCOL, build_routes, endpoint
from automation.ipv4_routes import Route as IPv4Route
from automation.ipv6_routes import PROTO
from automation.ipv6_routes import Route as IPv6Route
from automation.ipv6_routes import build_routes as ipv6_routes
from automation.nat_allocator.allocator import allocate
from automation.nat_events import atomic_json
from automation.pppoe import poll, private_file, require
from automation.render_bgp import FAMILIES, NODES, plan, render_router
from automation.runtime import LabError
from automation.throughput import CAPACITY_PORT
from automation.topology import make_plan

TABLE = "inet isp_stage08"
RUN = "/run/frr"
TRANSIT = {"edge-01": "up0", "upstream-01": "edge0"}
LEASE = 25
ERRORS = (
    LabError,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    subprocess.SubprocessError,
)


def replaced(node, row):
    """Match only the previous inventory-owned transit paths."""
    return node in TRANSIT and row["device"] == TRANSIT[node]


def persistent_routes(routes, node, bgp):
    rows = [row for row in routes if row["node"] == node and not (bgp and replaced(node, row))]
    if bgp and node == "edge-01" and rows and "prefix" in rows[0]:
        rows.append({"node": node, "prefix": "2001:db8:1000::/48", "gateway": None, "device": None})
    return rows


def state_uses_bgp(path):
    """A failed or interrupted transition never restates static expectations."""
    return (path / "bgp.json").is_file()


def guard(router):
    dev = router.device
    lines = [
        f"add table {TABLE}",
        f"add set {TABLE} transit_ready {{ type ifname; flags timeout; }}",
        *(
            f"add chain {TABLE} {chain} {{ type filter hook {chain} "
            "priority -175; policy accept; }"
            for chain in ("input", "output", "forward")
        ),
    ]
    for direction, field in (("input", "iifname"), ("output", "oifname")):
        for peer in router.peers:
            family = "ip" if peer.family == 4 else "ip6"
            source, target = (
                (peer.remote, peer.local) if direction == "input" else (peer.local, peer.remote)
            )
            base = (
                f'add rule {TABLE} {direction} {field} "{dev}" {family} saddr {source} '
                f"{family} daddr {target} tcp "
            )
            for port in ("sport", "dport"):
                lines.extend(
                    f"{base}{port} {value} counter accept" for value in (179, CAPACITY_PORT)
                )
        for port in ("sport", "dport"):
            lines.append(
                f"add rule {TABLE} {direction} tcp {port} {{ 179, {CAPACITY_PORT} }} counter drop"
            )
    for port in ("sport", "dport"):
        lines.append(f"add rule {TABLE} forward tcp {port} {{ 179, {CAPACITY_PORT} }} counter drop")
    for field in ("iifname", "oifname"):
        lines.extend(
            (
                f"add rule {TABLE} forward {field} @transit_ready return",
                f'add rule {TABLE} forward {field} "{dev}" counter drop',
            )
        )
    # A matching ingress return cannot skip egress checks on a different link. Both
    # directions use the same owned transit port.
    return "\n".join(lines) + "\n"


def network(value, family):
    if value == "default":
        return "0.0.0.0/0" if family == 4 else "::/0"
    prefix = ip_network(value)
    if prefix.version != family:
        raise ValueError("route belongs to the wrong address family")
    return str(prefix)


def verify_summary(data, router, peer):
    af = data[f"{FAMILIES[peer.family]}Unicast"]
    require(
        af["as"] == router.asn and af["routerId"] == router.router_id, "wrong local BGP identity"
    )
    require(set(af["peers"]) == {peer.remote}, "unexpected neighbor or activated address family")
    row = af["peers"][peer.remote]
    require(
        row["state"] == "Established"
        and row["remoteAs"] == router.remote_asn
        and row["pfxRcd"] == len(peer.imported)
        and row["pfxSnt"] == len(peer.exported),
        "neighbor state, remote ASN or prefix count differs",
    )


def verify_path_table(data, router, peer):
    rows = data["routes"]
    require(set(rows) == set(peer.imported) | set(peer.exported), "unexpected BGP RIB prefix set")
    for prefix in peer.imported:
        (path,) = rows[prefix]
        hops = path["nexthops"]
        require(
            path["valid"]
            and path["bestpath"]
            and path["path"].strip() == str(router.remote_asn)
            and path["peerId"] == peer.remote
            and peer.remote in {hop["ip"] for hop in hops},
            "BGP learned path violates peer, best path, AS_PATH or next hop",
        )
    for prefix in peer.exported:
        (path,) = rows[prefix]
        require(
            path["valid"] and path["bestpath"] and not path["path"].strip(),
            "BGP local origin is missing or has an AS path",
        )


def verify_advertised(data, peer):
    require(set(data["advertisedRoutes"]) == set(peer.exported), "unexpected advertised prefix set")


def verify_kernel(kernel, peer):
    routes = {}
    for row in kernel:
        dst = network(row["dst"], peer.family)
        require(ip_network(dst).prefixlen != 0, "unexpected default route on BGP router")
        learned = row.get("protocol") in {"bgp", "186", 186}
        if row.get("table", "main") != "main":
            require(not learned, "BGP route outside the main FIB")
            continue
        if learned:
            require(dst not in routes, "duplicate kernel BGP route")
            routes[dst] = row
        if row.get("dev") == peer.device and not learned:
            require(
                dst in {peer.network, "fe80::/64"} and not row.get("gateway"),
                "unexpected static or fallback transit route",
            )
    require(set(routes) == set(peer.imported), "kernel FIB differs from expected BGP imports")
    for prefix in peer.imported:
        row = routes[prefix]
        require(
            row.get("gateway") == peer.remote
            and row.get("dev") == peer.device
            and not row.get("nexthops"),
            "wrong kernel forwarding next hop",
        )


def verify_zebra(zebra, peer):
    require(
        {
            prefix
            for prefix, paths in zebra.items()
            if any(p.get("protocol") == "bgp" for p in paths)
        }
        == set(peer.imported),
        "Zebra RIB differs from expected BGP imports",
    )
    for prefix in peer.imported:
        selected = [
            path for path in zebra[prefix] if path["protocol"] == "bgp" and path.get("selected")
        ]
        require(len(selected) == 1 and selected[0].get("installed"), "Zebra route not installed")
        hops = [hop for hop in selected[0]["nexthops"] if hop.get("active") and hop.get("fib")]
        require(
            len(hops) == 1
            and hops[0]["ip"] == peer.remote
            and hops[0]["interfaceName"] == peer.device,
            "wrong Zebra forwarding next hop",
        )


def daemon_fingerprint(pid, lines, daemon):
    stat = lines[0]
    fields = stat[stat.rindex(")") + 2 :].split()
    path = f"{RUN}/stage08-{daemon}.conf"
    require(
        stat.startswith(f"{pid} ({daemon}) ")
        and fields[0] not in {"Z", "X"}
        and tuple(lines[1:])
        == (
            f"/usr/lib/frr/{daemon}",
            "-f",
            path,
            "-i",
            f"{RUN}/stage08-{daemon}.pid",
            "-P",
            "0",
        ),
        "FRR process identity differs from the launched daemon",
    )
    return [pid, int(fields[19])]


def policy_config(text):
    """Compare all routing-affecting clauses, normalized by FRR configuration context."""
    rows = []
    context = ()
    optional_traditional = {"bgp ebgp-requires-policy", "bgp network import-check"}
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if not line:
            continue
        if line in ("!", "exit", "end", "exit-address-family"):
            if line == "exit-address-family":
                context = context[:1]
            elif line in {"exit", "end"} or raw == "!":
                context = ()
            continue
        if line.startswith(("router ", "route-map ")):
            context = (line,)
        elif line.startswith("address-family "):
            require(len(context) == 1, "FRR AF lacks router context")
            context = (*context, line)
        elif line.startswith(
            (
                "frr version ",
                "hostname ",
                "log ",
                "Building configuration",
                "Current configuration",
                "service integrated-vtysh-config",
            )
        ):
            continue
        elif line in optional_traditional and context and context[0].startswith("router bgp "):
            continue
        rows.append((context, line))
    return sorted(rows)


class BGP:
    def __init__(self, path, profile, instance, rows, execute, launch):
        self.path, self.instance, self.rows = path, instance, rows
        self.execute, self.launch = execute, launch
        inventory = load_inventory(path / "inventory.json")
        self.routers = plan(profile, inventory)
        self.topology = make_plan(profile, inventory)
        self.ipv4 = build_routes(inventory, profile, allocate(inventory, profile))
        self.ipv6 = ipv6_routes(profile, inventory)
        self.meta = path / "bgp.json"

    def exec(self, node, *args, **options):
        return self.execute(self.rows[node], *args, **options)

    def json(self, node, *args):
        return json.loads(self.exec(node, *args, timeout=3).stdout)

    def vty(self, node, command, daemon="bgpd"):
        return self.json(node, "/usr/bin/vtysh", "-d", daemon, "-c", command + " json")

    def nft(self, node, rules, *, check=False):
        self.exec(node, "nft", *(("-c",) if check else ()), "-f", "-", input_text=rules, timeout=4)

    def identity(self):
        nodes = {}
        for node in NODES:
            row = self.rows[node]
            scope = Path(f"/proc/{row['State']['Pid']}/ns/net").stat()
            nodes[node] = [row["Id"], scope.st_dev, scope.st_ino]
        return {
            "instance": self.instance,
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text(),
            "nodes": nodes,
        }

    def guard_state(self, node):
        return self.json(node, "nft", "-j", "-n", "-y", "list", "table", *TABLE.split())

    def guard_fingerprint(self, document):
        items = document["nftables"]
        rules = [
            (row["chain"], [part for part in row["expr"] if "counter" not in part])
            for entry in items
            if (row := entry.get("rule"))
        ]
        # Keep the complete rule order while excluding mutable counters and members.
        chains = [
            {key: value for key, value in entry["chain"].items() if key != "handle"}
            for entry in items
            if "chain" in entry
        ]
        (gate,) = [entry["set"] for entry in items if "set" in entry]
        require(
            gate["name"] == "transit_ready"
            and gate["type"] == "ifname"
            and set(gate["flags"]) == {"timeout"},
            "BGP transit set type changed",
        )
        payload = json.dumps([rules, chains], sort_keys=True)
        return hashlib.sha256(payload.encode()).hexdigest()

    def state(self):
        record = json.loads(self.meta.read_text())
        require(
            record["mode"] == "bgp" and record["identity"] == self.identity(),
            "BGP deployment namespace or boot generation changed",
        )
        return record

    def fence(self, *, renew=False, uncertain=()):
        commands = f"flush set {TABLE} transit_ready\n"
        if renew:
            try:
                for node, router in self.routers.items():
                    self.nft(
                        node,
                        commands + f'add element {TABLE} transit_ready {{ "{router.device}" '
                        f"timeout {LEASE}s }}\n",
                    )
            except (*ERRORS, KeyboardInterrupt):
                self.fence()
                raise
            return
        errors = []
        for node, router in self.routers.items():
            try:
                if node in uncertain:
                    self.emergency(node, router.device)
                self.nft(node, commands)
            except ERRORS:
                # A missing or replaced main chain may have lost its deny rule.
                # Use an independent, dedicated table and leave the lab fenced.
                try:
                    self.emergency(node, router.device)
                except ERRORS as exc:
                    errors.append(exc)
        if errors:
            raise LabError("could not immediately fence both BGP peers") from errors[0]

    def emergency(self, node, device):
        table = "inet isp_stage08_block"
        self.nft(
            node,
            f"add table {table}\nflush table {table}\n"
            f"add chain {table} forward {{ type filter hook forward "
            "priority -176; policy accept; }\n"
            f'add rule {table} forward iifname "{device}" counter drop\n'
            f'add rule {table} forward oifname "{device}" counter drop\n',
        )

    def daemon_identity(self, node, daemon):
        pid_path = f"{RUN}/stage08-{daemon}.pid"
        text = self.exec(node, "cat", pid_path, timeout=2).stdout.strip()
        require(text.isdecimal() and 1 < int(text) < 2**31, "missing or invalid FRR PID")
        pid = int(text)
        shell = r'set -e; test -S "$2"; cat "/proc/$1/stat"; tr "\000" "\n" < "/proc/$1/cmdline";'
        args = self.exec(
            node,
            "sh",
            "-ec",
            shell,
            "stage08-daemon",
            str(pid),
            f"{RUN}/{daemon}.vty",
            timeout=2,
        ).stdout.splitlines()
        return daemon_fingerprint(pid, args, daemon)

    def verify_runtime_policy(self, node, router):
        actual = self.exec(
            node, "/usr/bin/vtysh", "-d", "bgpd", "-c", "show running-config", timeout=3
        ).stdout
        expected = render_router(router)
        require(policy_config(actual) == policy_config(expected), "running FRR policy differs")

    def start_node(self, node, router):
        for binary in ("/usr/lib/frr/zebra", "/usr/lib/frr/bgpd", "/usr/bin/vtysh"):
            self.exec(node, binary, "--version", timeout=4)
        # FRR uses its package-managed frr/frrvty groups. The unique deployment
        # starts with no enabled FRR daemons or pre-existing listener.
        self.exec(node, "install", "-d", "-m", "0775", "-o", "frr", "-g", "frrvty", RUN, timeout=4)
        for daemon in ("zebra", "bgpd"):
            for artifact in (f"{RUN}/stage08-{daemon}.pid", f"{RUN}/{daemon}.vty"):
                self.exec(node, "test", "!", "-e", artifact, timeout=2)
        zebra = f"frr defaults traditional\nhostname {node}\nlog stdout\n"
        for daemon, body in (("zebra", zebra), ("bgpd", render_router(router))):
            conf = f"{RUN}/stage08-{daemon}.conf"
            private_file(self.execute, self.rows[node], conf, body)
            self.exec(node, "chown", "frr:frrvty", conf, timeout=3)
            self.exec(node, f"/usr/lib/frr/{daemon}", "-C", "-f", conf, timeout=8)
        for daemon in ("zebra", "bgpd"):
            conf = f"{RUN}/stage08-{daemon}.conf"
            self.launch(
                "exec",
                "-d",
                "--user",
                "0:0",
                self.rows[node]["Id"],
                f"/usr/lib/frr/{daemon}",
                "-f",
                conf,
                "-i",
                f"{RUN}/stage08-{daemon}.pid",
                "-P",
                "0",
                timeout=5,
            )

            def ready(node=node, daemon=daemon):
                try:
                    return self.daemon_identity(node, daemon)
                except ERRORS:
                    return None

            yield daemon, poll(ready, f"{node} {daemon} process and VTY socket", 8)

    def remove_static(self, cgnat, ipv6):
        for routes, cls in ((cgnat.plan["routes"], IPv4Route), (ipv6.plan["routes"], IPv6Route)):
            for item in routes:
                node = item["node"]
                if replaced(node, item):
                    command = list(cls(**item).argv())
                    command[3] = "del"
                    self.exec(node, *command, timeout=3)

    def configure(self, cgnat, ipv6):
        require(
            not self.meta.exists() and not (self.path / "pppoe.json").exists(),
            "configure BGP after CGNAT and IPv6, before PPPoE",
        )
        ipv6.cfg()
        cgnat.verify_routes()
        ipv6.verify_routes()
        for node, router in self.routers.items():
            self.nft(node, guard(router), check=True)
        record = {"mode": "bgp", "phase": "pending", "identity": self.identity()}
        atomic_json(self.meta, record)
        try:
            for node, router in self.routers.items():
                self.nft(node, guard(router))
            record["firewall"] = {
                node: self.guard_fingerprint(self.guard_state(node)) for node in NODES
            }
            atomic_json(self.meta, record)
            self.exec("edge-01", *IPv6Route("edge-01", "2001:db8:1000::/48").argv(), timeout=3)
            record["daemons"] = {
                node: dict(self.start_node(node, router)) for node, router in self.routers.items()
            }
            atomic_json(self.meta, record)
            self.remove_static(cgnat, ipv6)
            poll(lambda: self.status()["control_plane_ready"], "BGP RIB/FIB convergence", 35)
            cgnat.verify_routes()
            ipv6.verify_routes()
            self.fence(renew=True)
            atomic_json(self.meta, {**record, "phase": "configured"})
        except (*ERRORS, KeyboardInterrupt):
            try:
                self.fence()
            except ERRORS:
                pass  # Existing timed grants expire. Ownership metadata remains pending.
            raise

    def listeners(self, node, router):
        # FRR -l also enables no-kernel mode. The sockets are scoped by
        # the verified input/output rules and exact configured update sources.
        for peer in router.peers:
            output = self.exec(
                node, "ss", f"-{peer.family}", "-H", "-ntlp", "sport", "=", ":179", timeout=3
            ).stdout
            (line,) = output.splitlines()
            binding = line.split()[3]
            expected = {"*:179", "0.0.0.0:179"} if peer.family == 4 else {"*:179", "[::]:179"}
            require(binding in expected and '"bgpd"' in line, "BGP listening socket differs")

    def forwarding_probes(self, node, peer, static):
        # The probes use the actual simulator source and the subscriber return
        # spaces with the ingress device a forwarded packet would enter on.
        v4 = peer.family == 4
        provider = self.ipv4 if v4 else self.ipv6
        simulator = provider["simulation"]
        edge = node == "edge-01"
        if v4:
            sources = [(prefix.split("/")[0], "cgn0") for prefix in self.ipv4["external"]]
        else:
            sources = [
                (str(ip_network(prefix).network_address + 1), route["device"])
                for prefix in self.ipv6["pools"].values()
                for route in persistent_routes(self.ipv6["routes"], "edge-01", True)
                if route["prefix"] == prefix
            ]
        for address, local in sources:
            if edge:
                owned = next(
                    row
                    for row in static
                    if ip_address(address) in ip_network(row["destination" if v4 else "prefix"])
                    and row.get("device")
                )
                yield address, simulator, local, peer.remote, peer.device
                yield simulator, address, peer.device, owned["gateway"], local
            else:
                interface = endpoint(provider["links"]["upstream-internet"], "UPSTREAM-01")[
                    "interface"
                ]
                yield address, simulator, peer.device, None, interface
                yield simulator, address, interface, peer.remote, peer.device

    def effective_fib(self, node, peer, kernel):
        verify_kernel(kernel, peer)
        family = peer.family
        ip = ("ip", f"-{family}", "-j")
        verify_rules(self.json(node, *ip, "rule", "show"), family)
        live_addresses = self.json(node, *ip, "addr", "show")
        require(
            any(
                item["ifname"] == peer.device and {"UP", "LOWER_UP"} <= set(item["flags"])
                for item in live_addresses
            ),
            "the owned transit link has no carrier",
        )
        addresses = provider_addresses(self.topology, node, live_addresses, family)
        v4 = family == 4
        static = persistent_routes((self.ipv4 if v4 else self.ipv6)["routes"], node, True)
        expected = {
            (
                row["destination" if v4 else "prefix"],
                "main",
                "unicast" if row.get("device") else "blackhole",
                row["device"],
                row["gateway"],
                ROUTE_PROTOCOL if v4 else PROTO,
            )
            for row in static
        }
        expected.update(
            (dst, "main", "unicast", peer.device, peer.remote, "bgp") for dst in peer.imported
        )
        nexthops = {}
        if any("nhid" in row for row in kernel):
            for row in self.json(node, *ip, "nexthop", "show"):
                if "group" not in row and not row.get("blackhole"):
                    nexthops[row["id"]] = (row.get("gateway"), row.get("dev"))
        verify_routes(kernel, expected, addresses, family, nexthops)
        probes = list(self.forwarding_probes(node, peer, static))
        # Submit the independent route probes in one bounded owned exec.
        arguments = [part for src, dst, ingress, _, _ in probes for part in (src, dst, ingress)]
        script = (
            'family="$1"; shift; while [ "$#" -gt 0 ]; do '
            'ip "$family" -j route get "$2" from "$1" iif "$3"; shift 3; done'
        )
        output = self.exec(
            node, "sh", "-ec", script, "stage08-fib", f"-{family}", *arguments, timeout=4
        ).stdout
        decoder = json.JSONDecoder()
        for src, dst, ingress, via, out in probes:
            result, used = decoder.raw_decode(output)
            output = output[used:].lstrip()
            verify_lookup(result, src, dst, ingress, via, out)
        require(not output.strip(), "unexpected extra effective route evidence")

    def status(self):
        state = self.state()
        results = {}
        for node, router in self.routers.items():
            detail = {}
            results[node] = detail

            detail["transit_enabled"] = False

            def firewall(node=node, router=router, detail=detail):
                guard_state = self.guard_state(node)
                tables = self.json(node, "nft", "-j", "list", "tables")["nftables"]
                require(
                    not any(
                        obj.get("table", {}).get("name") == "isp_stage08_block" for obj in tables
                    ),
                    "BGP emergency fence is installed",
                )
                require(
                    self.guard_fingerprint(guard_state) == state["firewall"][node],
                    "BGP transit firewall changed",
                )
                (members,) = [
                    item["set"].get("elem", []) for item in guard_state["nftables"] if "set" in item
                ]
                if members:
                    (member,) = members
                    element = member["elem"]
                    require(
                        element["val"] == router.device
                        and type(element["expires"]) in (int, float)
                        and 0 <= element["expires"] <= LEASE
                        and type(element.get("timeout", LEASE)) in (int, float)
                        and 0 < element.get("timeout", LEASE) <= LEASE,
                        "invalid BGP transit grant",
                    )
                    detail["transit_enabled"] = element["expires"] > 0

            def daemon_ready(node, daemon):
                require(
                    self.daemon_identity(node, daemon) == state["daemons"][node][daemon],
                    "FRR process restarted or was replaced",
                )

            checks = {
                "policy": lambda node=node, router=router: self.verify_runtime_policy(node, router),
                "listeners": lambda node=node, router=router: self.listeners(node, router),
                "firewall": firewall,
            }
            for daemon in ("zebra", "bgpd"):
                checks[daemon] = lambda daemon=daemon, node=node: daemon_ready(node, daemon)
            for name, read in checks.items():
                try:
                    read()
                    detail[name] = True
                except ERRORS:
                    detail[name] = False
            try:
                summaries = self.vty(node, "show bgp summary")
            except ERRORS:
                summaries = {}
            for peer in router.peers:
                af = FAMILIES[peer.family]
                ready = dict.fromkeys(
                    ("neighbor", "exports", "bgp_rib", "zebra_rib", "kernel_fib", "forbidden"),
                    False,
                )
                detail[af] = ready
                try:
                    verify_summary(summaries, router, peer)
                    ready["neighbor"] = True
                    verify_advertised(
                        self.vty(
                            node, f"show bgp {af} unicast neighbors {peer.remote} advertised-routes"
                        ),
                        peer,
                    )
                    ready["exports"] = True
                    verify_path_table(self.vty(node, f"show bgp {af} unicast"), router, peer)
                    ready["bgp_rib"] = True
                    cmd = "show ip route" if peer.family == 4 else "show ipv6 route"
                    verify_zebra(self.vty(node, cmd, "zebra"), peer)
                    ready["zebra_rib"] = True
                    kernel = self.json(
                        node, "ip", f"-{peer.family}", "-j", "route", "show", "table", "all"
                    )
                    self.effective_fib(node, peer, kernel)
                    ready["kernel_fib"] = ready["forbidden"] = True
                except ERRORS:
                    continue
        plane = all(
            detail["listeners"]
            and detail["firewall"]
            and detail["zebra"]
            and detail["bgpd"]
            and detail["policy"]
            and all(all(detail[af].values()) for af in FAMILIES.values())
            for detail in results.values()
        )
        return {
            "ready": plane
            and state["phase"] == "configured"
            and all(detail["transit_enabled"] for detail in results.values()),
            "control_plane_ready": plane,
            "nodes": results,
            "native_reachability": "separate owned-HOST probe",
        }

    def reconcile(self):
        from automation.runtime import execution_budget

        try:
            state = self.state()
        except ERRORS:
            self.fence(uncertain=set(self.routers))
            raise
        uncertain = set()
        try:
            require(state["phase"] == "configured", "BGP remains fenced after partial setup")
            with execution_budget(14):
                result = self.status()
                uncertain = {
                    node for node, row in result.get("nodes", {}).items() if not row["firewall"]
                }
                require(result["control_plane_ready"], "BGP route verification failed")
            self.fence(renew=True)
        except (*ERRORS, KeyboardInterrupt):
            self.fence(uncertain=uncertain)
            raise

    def transit(self, up):
        self.state()
        node = NODES[0]
        iface = self.routers[node].device
        self.exec(node, "ip", "link", "set", "dev", iface, "up" if up else "down", timeout=4)

    def withdrawn(self):
        for node, router in self.routers.items():
            summary = self.vty(node, "show bgp summary")
            for peer in router.peers:
                af = FAMILIES[peer.family]
                if summary[f"{af}Unicast"]["peers"][peer.remote]["state"] == "Established":
                    return False
                imported = set(peer.imported)
                if imported & self.vty(node, f"show bgp {af} unicast")["routes"].keys():
                    return False
                cmd = "show ip route" if peer.family == 4 else "show ipv6 route"
                if imported & self.vty(node, cmd, "zebra").keys():
                    return False
                family = f"-{peer.family}"
                verify_rules(self.json(node, "ip", family, "-j", "rule", "show"), peer.family)
                for row in self.json(node, "ip", family, "-j", "route", "show", "table", "all"):
                    if (
                        row.get("dst") == "default"
                        or network(row["dst"], peer.family) in imported
                        or (row.get("dev") == peer.device and row.get("gateway"))
                    ):
                        return False
                provider = self.ipv4 if peer.family == 4 else self.ipv6
                static = persistent_routes(provider["routes"], node, True)
                for source, destination, ingress, _, device in self.forwarding_probes(
                    node, peer, static
                ):
                    if device != peer.device:
                        continue
                    probe = self.exec(
                        node,
                        "ip",
                        family,
                        "-j",
                        "route",
                        "get",
                        destination,
                        "from",
                        source,
                        "iif",
                        ingress,
                        timeout=3,
                        check=False,
                    )
                    if probe.returncode == 0:
                        return False
        return True

    def flap(self, unreachable, reachable):
        self.fence()
        start = monotonic()
        try:
            self.transit(False)
            poll(self.withdrawn, "BGP and kernel withdrawal", 30)
            down = monotonic() - start
            require(unreachable(), "simulator or isolation checks failed during withdrawal")
        finally:
            start = monotonic()
            self.transit(True)
        poll(lambda: self.status()["control_plane_ready"], "BGP recovery", 35)
        self.reconcile()
        require(reachable(), "owned HOST reachability did not recover")
        return {"withdrawal_seconds": down, "recovery_seconds": monotonic() - start}

    def leak_fixture(self, prefixes):
        """Prove egress and ingress policy while the owned transit is fenced."""
        self.state()
        self.fence()
        receive, send = (self.routers[node] for node in NODES)
        results = {}
        for peer in send.peers:
            af = FAMILIES[peer.family]
            receiver = next(item for item in receive.peers if item.family == peer.family)
            names = tuple(network(prefix, peer.family) for prefix in prefixes[peer.family])
            require(names and not set(names) & set(peer.exported), "invalid route-leak fixture")
            mode = ("configure terminal", f"router bgp {send.asn}", f"address-family {af} unicast")

            def configure(*commands, node=send.node):
                self.exec(
                    node,
                    "/usr/bin/vtysh",
                    "-d",
                    "bgpd",
                    *(arg for cmd in commands for arg in ("-c", cmd)),
                    timeout=5,
                )

            added = []
            table = f"show bgp {af} unicast"
            outbound = f"{table} neighbors {peer.remote} advertised-routes"
            override = f"neighbor {peer.remote} route-map stage08-leak out"
            try:
                for prefix in names:
                    existing = self.json(
                        send.node, "ip", f"-{peer.family}", "-j", "route", "show", "exact", prefix
                    )
                    if not existing:
                        self.exec(
                            send.node,
                            "ip",
                            f"-{peer.family}",
                            "route",
                            "add",
                            "blackhole",
                            prefix,
                            "proto",
                            "198",
                            timeout=3,
                        )
                        added.append(prefix)
                configure(*mode, *(f"network {prefix}" for prefix in names))
                poll(
                    lambda table=table, node=send.node, names=names: (
                        set(names) <= self.vty(node, table)["routes"].keys()
                    ),
                    "installed lab route-leak origins",
                    8,
                )
                verify_advertised(self.vty(send.node, outbound), peer)
                configure("configure terminal", "route-map stage08-leak permit 10")
                neighbor = f"{table} neighbors {receiver.remote}"

                def updates(command=neighbor, address=receiver.remote, node=receive.node):
                    return self.vty(node, command)[address]["messageStats"]["updatesRecv"]

                before = updates()
                configure(*mode, override)
                configure(f"clear bgp {peer.remote} soft out")
                poll(
                    lambda node=send.node, outbound=outbound, names=names: (
                        set(names) <= self.vty(node, outbound)["advertisedRoutes"].keys()
                    ),
                    "forbidden advertisements from controlled peer",
                    8,
                )
                poll(
                    lambda updates=updates, before=before: updates() > before,
                    "receiving peer processed a BGP UPDATE",
                    8,
                )
                verify_summary(self.vty(receive.node, "show bgp summary"), receive, receiver)
                verify_path_table(self.vty(receive.node, table), receive, receiver)
                zebra = "show ip route" if peer.family == 4 else "show ipv6 route"
                kernel = self.json(
                    receive.node, "ip", f"-{peer.family}", "-j", "route", "show", "table", "all"
                )
                verify_zebra(self.vty(receive.node, zebra, "zebra"), receiver)
                verify_kernel(kernel, receiver)
                results[af] = names
            finally:
                configure(
                    *mode,
                    f"neighbor {peer.remote} route-map lab-{af}-out out",
                    *(f"no network {prefix}" for prefix in names),
                )
                configure("configure terminal", "no route-map stage08-leak")
                configure(f"clear bgp {peer.remote} soft out")
                for prefix in added:
                    self.exec(
                        send.node,
                        "ip",
                        f"-{peer.family}",
                        "route",
                        "del",
                        "blackhole",
                        prefix,
                        "proto",
                        "198",
                        timeout=3,
                    )
        poll(lambda: self.status()["control_plane_ready"], "BGP policy restoration", 20)
        self.reconcile()
        return results
