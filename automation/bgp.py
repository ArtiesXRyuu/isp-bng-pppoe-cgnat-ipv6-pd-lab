"""Own and verify the optional Stage 08 transit in the existing deployment."""

import hashlib
import json
import subprocess
from ipaddress import ip_network
from pathlib import Path
from time import monotonic

from automation.ipam.validate import load_inventory
from automation.ipv4_routes import Route as IPv4Route
from automation.ipv6_routes import Route as IPv6Route
from automation.nat_events import atomic_json
from automation.pppoe import poll, private_file, require
from automation.render_bgp import FAMILIES, NODES, plan, render_router
from automation.runtime import LabError
from automation.throughput import CAPACITY_PORT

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


class BGP:
    def __init__(self, path, profile, instance, rows, execute, launch):
        self.path, self.instance, self.rows = path, instance, rows
        self.execute, self.launch = execute, launch
        self.routers = plan(profile, load_inventory(path / "inventory.json"))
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
            and "timeout" in gate["flags"],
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

    def fence(self, *, renew=False):
        errors = []
        for node, router in self.routers.items():
            commands = f"flush set {TABLE} transit_ready\n"
            if renew:
                commands += (
                    f'add element {TABLE} transit_ready {{ "{router.device}" timeout {LEASE}s }}\n'
                )
            try:
                self.nft(node, commands)
            except ERRORS as exc:
                errors.append(exc)
        if errors:
            raise LabError("BGP transit fence update failed; existing gates expire") from errors[0]

    def start_node(self, node, router):
        for binary in ("/usr/lib/frr/zebra", "/usr/lib/frr/bgpd", "/usr/bin/vtysh"):
            self.exec(node, binary, "--version", timeout=4)
        # FRR uses its package-managed frr/frrvty groups. The unique deployment
        # starts with no enabled FRR daemons or pre-existing listener.
        self.exec(node, "install", "-d", "-m", "0775", "-o", "frr", "-g", "frrvty", RUN, timeout=4)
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
            poll(
                lambda daemon=daemon, node=node: self.exec(
                    node, "test", "-S", f"{RUN}/{daemon}.vty", check=False, timeout=2
                ).returncode
                == 0,
                f"{node} {daemon} VTY socket",
                8,
            )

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
            for node, router in self.routers.items():
                self.start_node(node, router)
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

    def status(self):
        state = self.state()
        results = {}
        for node, router in self.routers.items():
            detail = {}
            results[node] = detail

            detail["transit_enabled"] = False

            def firewall(node=node, router=router, detail=detail):
                guard_state = self.guard_state(node)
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
                        element["val"] == router.device and 0 <= element["expires"] <= LEASE,
                        "invalid BGP transit grant",
                    )
                    detail["transit_enabled"] = element["expires"] > 0

            checks = {
                "listeners": lambda node=node, router=router: self.listeners(node, router),
                "firewall": firewall,
            }
            for daemon in ("zebra", "bgpd"):
                checks[daemon] = lambda daemon=daemon, node=node: self.exec(
                    node, "/usr/bin/vtysh", "-d", daemon, "-c", "show version", timeout=3
                )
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
                    verify_kernel(kernel, peer)
                    ready["kernel_fib"] = ready["forbidden"] = True
                except ERRORS:
                    continue
        plane = all(
            detail["listeners"]
            and detail["firewall"]
            and detail["zebra"]
            and detail["bgpd"]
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
        require(self.state()["phase"] == "configured", "BGP remains fenced after partial setup")
        try:
            require(self.status()["control_plane_ready"], "BGP route verification failed")
            self.fence(renew=True)
        except ERRORS:
            self.fence()
            raise

    def transit(self, up):
        self.state()
        node = NODES[0]
        iface = self.routers[node].device
        self.exec(node, "ip", "link", "set", "dev", iface, "up" if up else "down", timeout=4)

    def withdrawn(self):
        for node, router in self.routers.items():
            for peer in router.peers:
                af = FAMILIES[peer.family]
                summary = self.vty(node, "show bgp summary")
                if summary[f"{af}Unicast"]["peers"][peer.remote]["state"] == "Established":
                    return False
                imported = set(peer.imported)
                if imported & self.vty(node, f"show bgp {af} unicast")["routes"].keys():
                    return False
                cmd = "show ip route" if peer.family == 4 else "show ipv6 route"
                if imported & self.vty(node, cmd, "zebra").keys():
                    return False
                for row in self.json(node, "ip", f"-{peer.family}", "-j", "route", "show"):
                    if network(row["dst"], peer.family) in imported or (
                        row.get("dev") == peer.device and row.get("gateway")
                    ):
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
