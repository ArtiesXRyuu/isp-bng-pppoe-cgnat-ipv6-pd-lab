"""Instance-scoped PPPoE management backed by RADIUS."""

import hashlib
import json
import re
import secrets
import subprocess
import time
from ipaddress import IPv4Address

from automation.ipam.validate import load_inventory
from automation.lab_namespace import namespace_run
from automation.render_pppoe import (
    BNG_BINARY,
    MODULE_DIR,
    MODULES,
    PPP_DEVICE,
    PPP_IP_MTU,
    RUN_DIR,
    SERVICE,
    TCP_MSS,
    bng_config,
    cpe_config,
    pppoe_plan,
)
from automation.runtime import LabError, gate
from automation.stage02 import load_lock

HELPER = "/usr/local/lib/isp-pppoe/supervise"
COLUMNS = ("ifname", "username", "ip", "state", "uptime-raw", "sid", "inbound-if", "calling-sid")
SECRET_PATH = "/etc/ppp/chap-secrets"


def require(condition, message):
    if not condition:
        raise LabError(message)


def authorize(profile, args):
    require(not args.local_auth, "local authentication has been removed")
    require(getattr(args, "aaa", False), "PPP configuration requires --aaa")
    if profile == "full":
        require(args.full_fixture, "full test lab requires --full-fixture")
    else:
        require(not args.full_fixture and not args.capacity_fixture, "full fixture requires full")
    require(
        not args.capacity_fixture or args.full_fixture, "capacity override requires full fixture"
    )
    require(
        not args.pap_test or (profile == "smoke" and not args.pool_test),
        "PAP evaluation is restricted to a separate smoke fixture",
    )
    require(not args.pool_test or profile == "smoke", "pool exhaustion fixture requires smoke")


def private_file(execute, row, path, content):
    # Data goes through stdin, never argv or environment. Replace only a private container file.
    execute(
        row,
        "sh",
        "-ec",
        'umask 077; tmp=$(mktemp "$1.XXXXXX"); trap \'rm -f -- "$tmp"\' EXIT; '
        'cat >"$tmp"; chmod 0600 "$tmp"; mv -f -- "$tmp" "$1"',
        "sh",
        path,
        input_text=content,
    )


def cpe_rules(circuit, simulation=None, ports=None):
    host, lan = circuit["host_ip"], circuit["lan"]
    table = "inet isp_bng_baseline"
    outbound = (
        f'iifname "{lan}" oifname "{PPP_DEVICE}" ip saddr {host} ip daddr @ppp_active '
        "meta oif @ppp_ifindex"
    )
    inbound = (
        f'iifname "{PPP_DEVICE}" oifname "{lan}" ip saddr @ppp_active ip daddr {host} '
        "meta iif @ppp_ifindex ct state established,related"
    )
    clamp = (
        f"tcp flags & syn == syn tcp option maxseg size > {TCP_MSS} "
        f"tcp option maxseg size set {TCP_MSS}"
    )
    related, service_rules, service_output, service_forward = (), (), (), ()
    if simulation:
        from automation.render_cgnat import RELATED, protocols

        associated = f"ct original ip daddr {simulation} ct state related {RELATED}"
        related = (
            f'add rule {table} input iifname "{PPP_DEVICE}" meta iif @ppp_ifindex '
            f"{associated} accept",
            f'add rule {table} ppp_forward iifname "{PPP_DEVICE}" oifname "{lan}" '
            f"ip daddr {host} meta iif @ppp_ifindex {associated} accept",
        )
        service_rules = (
            f"add chain {table} ppp_simulator",
            f"add chain {table} ppp_fragments {{ type filter hook prerouting "
            "priority -450; policy accept; }",
            *(
                f"add rule {table} ppp_simulator {match} return"
                for match in protocols(simulation, ports)
            ),
            f"add rule {table} ppp_simulator counter drop",
            f'add rule {table} ppp_fragments iifname "{lan}" ip daddr {simulation} '
            "ip frag-off & 0x3fff != 0 counter drop",
            f'add rule {table} ppp_fragments iifname "{PPP_DEVICE}" '
            "ip frag-off & 0x3fff != 0 counter drop",
        )
        service_output = (
            f'add rule {table} output oifname "{PPP_DEVICE}" ip daddr {simulation} '
            "jump ppp_simulator",
        )
        service_forward = (
            f"add rule {table} ppp_forward {outbound} ip daddr {simulation} jump ppp_simulator",
        )
    return "\n".join(
        (
            f"add set {table} ppp_active {{ type ipv4_addr; }}",
            f"add set {table} ppp_ifindex {{ type iface_index; }}",
            f"add chain {table} ppp_forward",
            f"insert rule {table} forward jump ppp_forward",
            f"add counter {table} ppp_lan_drop",
            f"add counter {table} ppp_output_drop",
            *service_rules,
            *service_output,
            f'add rule {table} output oifname "{PPP_DEVICE}" ip daddr @ppp_active '
            "meta oif @ppp_ifindex accept",
            f'add rule {table} output oifname "{PPP_DEVICE}" counter name "ppp_output_drop" drop',
            f'add rule {table} input iifname "{PPP_DEVICE}" ip saddr @ppp_active '
            "meta iif @ppp_ifindex accept",
            *service_forward,
            *related,
            f'add rule {table} input iifname "{PPP_DEVICE}" drop',
            f"add rule {table} ppp_forward {outbound} {clamp}",
            f"add rule {table} ppp_forward {inbound} {clamp}",
            f"add rule {table} ppp_forward {outbound} "
            "ct state new,established,related counter accept",
            f"add rule {table} ppp_forward {inbound} counter accept",
            f'add rule {table} ppp_forward iifname "{lan}" counter name "ppp_lan_drop" drop',
            f'add rule {table} ppp_forward iifname "{PPP_DEVICE}" counter drop',
            "add table ip isp_ppp_nat",
            "add set ip isp_ppp_nat active { type ipv4_addr; }",
            "add set ip isp_ppp_nat ppp_ifindex { type iface_index; }",
            "add chain ip isp_ppp_nat srcnat { type nat hook postrouting priority srcnat; }",
            f'add rule ip isp_ppp_nat srcnat oifname "{PPP_DEVICE}" ip saddr {host} '
            "ip daddr @active meta oif @ppp_ifindex counter masquerade",
            "",
        )
    )


def device_group(instance, row):
    """Protocol-independent label for an authorized kernel PPP device."""
    material = f"{instance}:{row['node']}:{row['sid']}:{row['class']}:{row['ifindex']}"
    return 0x40000000 | (int(hashlib.sha256(material.encode()).hexdigest()[:8], 16) & 0x0FFFFFFF)


def bng_rules(bng, ipv6=False):
    ipv4 = (
        'add rule inet isp_bng_baseline input iifname "ppp*" '
        f"ip daddr != {bng['peer']} counter drop\n"
        'add rule inet isp_bng_baseline output oifname "ppp*" '
        f"ip saddr != {bng['peer']} counter drop\n"
    )
    if ipv6:
        return ipv4
    inbound, outbound = ipv4.splitlines()
    return (
        f"{inbound}\n"
        'add rule inet isp_bng_baseline input iifname "ppp*" meta nfproto ipv6 counter drop\n'
        f"{outbound}\n"
        'add rule inet isp_bng_baseline output oifname "ppp*" meta nfproto ipv6 counter drop\n'
    )


def poll(fn, what, seconds=30):
    deadline = time.monotonic() + seconds
    while True:
        result = fn()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise LabError(f"timed out waiting for {what}")
        time.sleep(0.25)


def parse_sessions(text, columns=COLUMNS):
    records = []
    lines = [line for line in text.splitlines() if "|" in line]
    require(
        lines and [word.strip() for word in lines[0].strip("| ").split("|")] == list(columns),
        "unexpected Accel-PPP session columns",
    )
    for line in lines[1:]:
        values = [word.strip() for word in line.strip("| ").split("|")]
        require(len(values) == len(columns), "unexpected Accel-PPP session row")
        records.append(dict(zip(columns, values, strict=True)))
    return records


def listen_interfaces(text):
    return set(re.findall(r"^\s*(\S+)\s+\d+\s+active\s*$", text, flags=re.M))


def plugin_compatible(version_text, marker, resolved):
    match = re.search(r"^pppd version ([0-9.]+)$", version_text.strip())
    return bool(
        match
        and marker == resolved
        and re.fullmatch(
            rf"/usr/lib/(?:[a-z0-9_-]+/)?pppd/{re.escape(match[1])}/(?:rp-)?pppoe\.so", marker
        )
    )


def address_pair(records):
    values = [
        info
        for row in records
        for info in row["addr_info"]
        if info["family"] == "inet" and "peer" in info
    ]
    if len(values) != 1:
        return None
    value = values[0]
    require(value["prefixlen"] == 32, "IPCP addresses must have /32 point-to-point semantics")
    return value["local"], value["peer"].split("/")[0]


def checked_session(entry, book, bng, cpe_pair, bng_pair, mtu):
    username = entry["username"]
    info = book["bngs"][bng]
    require(username in info["interfaces"], "session appears on the wrong active BNG")
    require(entry["inbound-if"] == info["interfaces"][username], "unexpected VLAN listener")
    require(
        entry["calling-sid"].lower() == book["subscribers"][username]["mac"], "unexpected CPE MAC"
    )
    require(
        IPv4Address(info["start"]) <= IPv4Address(entry["ip"]) <= IPv4Address(info["end"]),
        "IPCP allocation outside assigned pool",
    )
    require(
        cpe_pair == (entry["ip"], info["peer"]) and bng_pair == cpe_pair[::-1],
        "IPCP endpoint addresses disagree",
    )
    require(mtu == PPP_IP_MTU, "CPE PPP MTU differs from 1492")
    return {
        "subscriber": username,
        "bng": bng,
        "cpe": book["subscribers"][username]["cpe"],
        "terminal": entry["inbound-if"],
        "bng_interface": entry["ifname"],
        "cpe_interface": PPP_DEVICE,
        "local": entry["ip"],
        "peer": info["peer"],
        "session_identity": entry["sid"],
        "mtu": mtu,
        "uptime_seconds": int(entry["uptime-raw"]),
        "state": entry["state"],
    }


class Fixture:
    def __init__(self, path, profile, rows, execute, docker, *, aaa=None, cgnat=None):
        self.path = path
        self.rows = rows
        self.execute = execute
        self.aaa = aaa
        self.cgnat = cgnat
        self.simulation = cgnat.plan["simulation"] if cgnat else None
        self.services = cgnat.plan["services"] if cgnat else None
        self.docker = docker
        from automation.resilience import apply_owners

        self.book = apply_owners(path, pppoe_plan(profile, load_inventory(path / "inventory.json")))
        self.meta = path / "pppoe.json"
        self.ipv6 = None
        if (path / "ipv6.json").exists():
            from automation.ipv6_routes import build_routes

            self.ipv6 = build_routes(profile, load_inventory(path / "inventory.json"))

    def exec(self, node, *args, **kwargs):
        return self.execute(self.rows[node], *args, **kwargs)

    def cmd(self, node, *args):
        return self.exec(
            node, "/opt/accel-ppp/bin/accel-cmd", "-H", "127.0.0.1", "-p", "2001", *args, timeout=5
        ).stdout

    def worker(self, node, action):
        return self.exec(node, HELPER, action, check=False)

    def started(self, node):
        return self.worker(node, "status").returncode == 0

    def running(self, node, wanted):
        return self.started(node) == wanted

    def start(self, node, role):
        self.docker("exec", "-d", "--user", "0:0", self.rows[node]["Id"], HELPER, role)

    def stop(self, node, fault=False):
        require(
            self.worker(node, "fault-kill" if fault else "stop").returncode == 0,
            f"{node}: could not signal supervised worker",
        )
        # Wait on the supervisor lock too, including final CPE hook cleanup.
        cpe = any(row["cpe"] == node for row in self.book["subscribers"].values())
        cleanup = [HELPER, "cleanup-stopped"] if cpe else ["true"]
        self.exec(node, "flock", "-w", "12", f"{RUN_DIR}/process.lock", *cleanup)

    def state(self):
        require(self.meta.exists(), "PPP fixture is not configured")
        data = json.loads(self.meta.read_text())
        require(data.get("phase") == "configured", "PPP setup is incomplete; destroy the instance")
        return data

    def probe(self):
        gate(load_lock(), "deploy")
        for node in set(self.book["bngs"]) | {r["cpe"] for r in self.book["subscribers"].values()}:
            self.exec(node, "setpriv", "--pdeathsig", "KILL", "true")
            status = self.exec(node, "cat", "/proc/self/status").stdout
            caps = re.search(r"^CapEff:\s*([0-9a-f]+)$", status, re.M)
            mask = (1 << 12) | (1 << 13)
            require(
                caps and (int(caps[1], 16) & mask) == mask,
                f"{node}: controlled PPP exec needs CAP_NET_ADMIN and CAP_NET_RAW",
            )
            self.exec(node, "sh", "-ec", "exec 8<>/dev/ppp")
        for name in self.book["bngs"]:
            self.exec(name, "test", "-x", BNG_BINARY)
            self.exec(name, "test", "-x", "/opt/accel-ppp/bin/accel-cmd")
            for module in MODULES:
                self.exec(name, "test", "-r", f"{MODULE_DIR}/lib{module}.so")
            self.exec(name, "test", "-c", "/dev/ppp")
        for circuit in self.book["subscribers"].values():
            node = circuit["cpe"]
            self.exec(node, "test", "-c", "/dev/ppp")
            version = self.exec(node, "pppd", "--version")
            marker = self.exec(node, "cat", "/usr/local/share/isp-pppoe-plugin").stdout.strip()
            actual = self.exec(
                node, "readlink", "-f", "/usr/local/lib/isp-pppoe/pppoe.so"
            ).stdout.strip()
            require(
                plugin_compatible(version.stdout or version.stderr, marker, actual),
                f"{node}: pppd ABI differs from the verified package plugin",
            )
            self.exec(node, "test", "-x", HELPER)
            self.exec(node, "test", "-r", "/usr/local/lib/isp-pppoe/pppoe.so")
            self.exec(node, "conntrack", "-V")
            self.exec(
                node,
                "nft",
                "-c",
                "-f",
                "-",
                input_text=cpe_rules(circuit, self.simulation, self.services),
            )

    def setup(self, args):
        authorize(self.book["profile"], args)
        require(not self.meta.exists(), "PPP fixture already exists for this instance")
        self.probe()
        require(self.aaa is not None and self.aaa.state.is_file(), "configure AAA before PPPoE")
        aaa_flags = json.loads(self.aaa.state.read_text())
        require(aaa_flags["pap"] == args.pap_test, "PPP and AAA PAP fixture selection disagree")
        require(self.aaa.status()["ready"], "SQL and RADIUS must be ready before BNG admission")
        self.aaa.set_capacity(args.capacity_fixture)
        self.meta.write_text(json.dumps({"phase": "pending"}))
        try:
            pd_rules = {}
            for bng, info in self.book["bngs"].items():
                if self.book["profile"] == "full" and (self.path / "security.json").is_file():
                    info = {**info, "session_limit": len(self.book["subscribers"])}
                self.exec(bng, "install", "-d", "-m", "0700", RUN_DIR)
                radius_key, dae_key = self.aaa.bng_material(bng)
                private_file(
                    self.execute,
                    self.rows[bng],
                    f"{RUN_DIR}/accel.conf",
                    bng_config(
                        info,
                        args.pap_test,
                        1 if args.pool_test else None,
                        radius_key=radius_key,
                        dae_key=dae_key,
                        ipv6_pool=self.ipv6["pools"][bng] if self.ipv6 else None,
                    ),
                )
                self.exec(bng, "nft", "-f", "-", input_text=bng_rules(info, bool(self.ipv6)))
                self.start(bng, "bng")
                poll(
                    lambda bng=bng: self.listeners_ready(bng),
                    f"{bng} home-only PPPoE listeners",
                    15,
                )
            for sub, circuit in self.book["subscribers"].items():
                node = circuit["cpe"]
                self.exec(node, "install", "-d", "-m", "0700", RUN_DIR)
                bng = self.book["bngs"][circuit["home"]]
                net = f"{circuit['host_ip']} {bng['peer']} {bng['start']} {bng['end']}"
                if self.simulation:
                    net += f" {self.simulation}"
                net += "\n"
                private_file(self.execute, self.rows[node], f"{RUN_DIR}/network", net)
                password = self.aaa.db.credential(sub)
                name = "/etc/ppp/pap-secrets" if args.pap_test else SECRET_PATH
                private_file(
                    self.execute, self.rows[node], name, f"{sub} {bng['ac']} {password} *\n"
                )
                self.exec(
                    node,
                    "nft",
                    "-f",
                    "-",
                    input_text=cpe_rules(circuit, self.simulation, self.services),
                )
                if self.ipv6:
                    from automation.ipv6_pd import policy_rules
                    from automation.render_ipv6 import TABLE, cpe_policy

                    # Insert IPv6 ahead of the IPv4-only CPE jump.
                    self.exec(node, "nft", "-f", "-", input_text=cpe_policy(self.ipv6, circuit))
                    live = self.exec(
                        node, "nft", "-j", "-n", "-y", "list", "table", *TABLE.split(), timeout=4
                    )
                    pd_rules[node] = policy_rules(json.loads(live.stdout))
                self.exec(node, HELPER, "expect-down")
                # Docker mounts proc/sys read-only. This affects just the owned CPE namespace.
                namespace_run(self.rows[node], "sysctl", "-w", "net.ipv4.ip_forward=1")
                if self.ipv6:
                    namespace_run(self.rows[node], "sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
                self.exec(
                    circuit["host"],
                    "ip",
                    "-4",
                    "route",
                    "add",
                    "default",
                    "via",
                    circuit["lan_local"],
                )
            if self.ipv6:
                from automation.nat_events import atomic_json

                atomic_json(self.path / "ipv6-cpe-policy.json", pd_rules)
            self.meta.write_text(
                json.dumps(
                    {
                        "phase": "configured",
                        "pap": args.pap_test,
                        "pool_test": args.pool_test,
                        "capacity": args.capacity_fixture,
                    }
                )
            )
            if args.connect_all:
                for sub in self.book["subscribers"]:
                    if self.aaa.db.subscriber_state(sub) == "active":
                        self.connect(sub)
                        wait_session(self, sub)
                if self.cgnat:
                    try:
                        self.cgnat.sync(self)
                    except (LabError, OSError, ValueError, subprocess.SubprocessError):
                        if not self.ipv6:
                            raise
                        print("IPv4 CGNAT grants are pending automatic reconciliation")
        except (Exception, KeyboardInterrupt):
            for name in self.book["bngs"]:
                self.worker(name, "stop")
            self.aaa.set_capacity(False)
            raise

    def listeners_ready(self, bng):
        wanted = set(self.book["bngs"][bng]["interfaces"].values())
        if not wanted and not self.started(bng):
            return True
        try:
            found = listen_interfaces(self.cmd(bng, "pppoe", "interface", "show"))
        except LabError:
            return False
        require(not found - wanted, f"{bng}: unexpected PPPoE listener")
        return found == wanted and self.started(bng)

    def refresh_credential(self, sub):
        from automation.resilience import active_owner

        meta = self.state()
        circuit = self.book["subscribers"][sub]
        password = self.aaa.db.credential(sub)
        path = "/etc/ppp/pap-secrets" if meta["pap"] else SECRET_PATH
        ac = self.book["bngs"][active_owner(circuit)]["ac"]
        private_file(self.execute, self.rows[circuit["cpe"]], path, f"{sub} {ac} {password} *\\n")

    def connect(self, sub, *, once=False, service=SERVICE, user=None, expected=True, refresh=True):
        from automation.resilience import active_owner

        meta = self.state()
        circuit = self.book["subscribers"][sub]
        require(not circuit.get("admission_blocked"), "circuit admission is fenced")
        bng = self.book["bngs"][active_owner(circuit)]
        node = circuit["cpe"]
        require(not self.started(node), f"{sub}: pppd is already running")
        self.stop(node)
        if refresh:
            self.refresh_credential(sub)
        if "active_owner" in circuit:
            values = [circuit["host_ip"], bng["peer"], bng["start"], bng["end"]]
            if self.simulation:
                values.append(self.simulation)
            private_file(
                self.execute, self.rows[node], f"{RUN_DIR}/network", " ".join(values) + "\n"
            )
        token = secrets.token_hex(12)
        private_file(self.execute, self.rows[node], f"{RUN_DIR}/generation", token + "\n")
        config = cpe_config(
            circuit,
            bng,
            token,
            pap=meta["pap"],
            ipv6=bool(self.ipv6),
            once=once,
            service=service,
            user=user,
        )
        private_file(self.execute, self.rows[node], f"{RUN_DIR}/client.peer", config)
        expected = expected and self.aaa.db.subscriber_state(sub) == "active"
        self.exec(node, "rm", "-f", f"{RUN_DIR}/exit")
        self.exec(node, HELPER, "expect-up" if expected else "expect-down")
        self.start(node, "cpe")
        return token

    def address(self, node, iface):
        result = self.exec(node, "ip", "-j", "-4", "addr", "show", "dev", iface, check=False)
        return address_pair(json.loads(result.stdout)) if result.returncode == 0 else None

    def sessions(self, bngs=None):
        self.state()
        sessions = []
        for name in self.book["bngs"] if bngs is None else bngs:
            if not self.book["bngs"][name]["interfaces"] and not self.started(name):
                continue
            require(
                self.listeners_ready(name), f"{name}: PPPoE daemon or exact listeners unavailable"
            )
            rows = parse_sessions(self.cmd(name, "show", "sessions", ",".join(COLUMNS)))
            for entry in rows:
                if entry["state"] not in {"active"}:
                    continue
                sub = entry["username"]
                require(sub in self.book["subscribers"], "unexpected authenticated subscriber")
                node = self.book["subscribers"][sub]["cpe"]
                require(self.started(node), f"{sub}: pppd is stopped")
                require(
                    self.aaa.db.subscriber_state(sub) == "active",
                    f"{sub}: suppressed subscriber appears in the active session table",
                )
                link = self.exec(node, "ip", "-j", "link", "show", "dev", PPP_DEVICE)
                client_link = json.loads(link.stdout)[0]
                require("UP" in client_link["flags"], f"{node}: PPP interface is down")
                bng_link = self.exec(name, "ip", "-j", "link", "show", "dev", entry["ifname"])
                require(
                    json.loads(bng_link.stdout)[0]["mtu"] == PPP_IP_MTU,
                    f"{name}: BNG PPP MTU differs from 1492",
                )
                session = checked_session(
                    entry,
                    self.book,
                    name,
                    self.address(node, PPP_DEVICE),
                    self.address(name, entry["ifname"]),
                    client_link["mtu"],
                )
                self.validate_cpe(session, client_link["ifindex"])
                sessions.append(session)
        require(
            len({s["subscriber"] for s in sessions}) == len(sessions)
            and len({s["local"] for s in sessions}) == len(sessions),
            "duplicate active username or IPCP address",
        )
        return sessions

    def active_set(self, node, family, table, name):
        dump = self.exec(node, "nft", "-j", "-n", "list", "set", family, table, name)
        return next(
            s["set"].get("elem", []) for s in json.loads(dump.stdout)["nftables"] if "set" in s
        )

    def ppp_sets(self, node):
        return (
            self.active_set(node, "inet", "isp_bng_baseline", "ppp_active"),
            self.active_set(node, "ip", "isp_ppp_nat", "active"),
            self.active_set(node, "inet", "isp_bng_baseline", "ppp_ifindex"),
            self.active_set(node, "ip", "isp_ppp_nat", "ppp_ifindex"),
        )

    def validate_cpe(self, session, ifindex):
        node, peer = session["cpe"], session["peer"]
        require(
            self.exec(node, "test", "-f", f"{RUN_DIR}/ready", check=False).returncode == 0,
            f"{node}: PPP hook did not complete",
        )
        routes = self.routes(node)
        require(
            len(routes) == 1 and routes[0]["dev"] == PPP_DEVICE,
            f"{node}: expected a single PPP default route",
        )
        forward_peer, nat_peer, forward_link, nat_link = self.ppp_sets(node)
        # nft 1.0.9 prints known interface indexes as names, even in numeric JSON.
        require(
            sorted(forward_peer)
            == sorted(nat_peer)
            == sorted([peer, self.simulation] if self.simulation else [peer])
            and forward_link == nat_link
            and forward_link in ([PPP_DEVICE], [str(ifindex)]),
            f"{node}: inactive or unexpected PPP forwarding or NAT address",
        )

    def routes(self, node):
        return json.loads(self.exec(node, "ip", "-4", "-j", "route", "show", "default").stdout)

    def disconnected(self, sub):
        node = self.book["subscribers"][sub]["cpe"]
        return (
            self.address(node, PPP_DEVICE) is None
            and not self.routes(node)
            and not any(self.ppp_sets(node))
            and self.exec(
                node, "test", "!", "-f", f"{RUN_DIR}/cleanup-failed", check=False
            ).returncode
            == 0
            and self.exec(node, "test", "!", "-f", f"{RUN_DIR}/ready", check=False).returncode == 0
            and self.exec(node, "test", "!", "-f", f"{RUN_DIR}/session", check=False).returncode
            == 0
        )

    def disconnect(self, sub):
        from automation.resilience import active_owner

        revoke_error = None
        if self.cgnat:
            try:
                self.cgnat.revoke_subscriber(sub)
            except (
                LabError,
                OSError,
                ValueError,
                KeyError,
                TypeError,
                subprocess.SubprocessError,
            ) as exc:
                revoke_error = exc
        circuit = self.book["subscribers"][sub]
        node = circuit["cpe"]
        self.exec(node, HELPER, "expect-down")
        self.stop(node)
        poll(lambda: self.disconnected(sub), f"{sub} route and NAT cleanup")
        owner = active_owner(circuit)
        if self.started(owner):

            def gone():
                records = parse_sessions(self.cmd(owner, "show", "sessions", ",".join(COLUMNS)))
                return all(row["username"] != sub for row in records)

            poll(gone, f"{sub} BNG termination")
        if revoke_error:
            raise LabError(f"{sub}: PPP stopped, CGNAT revocation unverified") from revoke_error

    def status(self):
        self.state()
        active, bngs, errors = [], {}, {}
        for name in self.book["bngs"]:
            try:
                if self.listeners_ready(name):
                    bngs[name] = "ready"
                    active.extend(self.sessions((name,)))
                else:
                    bngs[name] = "unavailable"
            except LabError as exc:
                bngs[name] = "invalid"
                errors[name] = str(exc)
        if len({s["subscriber"] for s in active}) != len(active) or len(
            {s["local"] for s in active}
        ) != len(active):
            errors["sessions"] = "duplicate active username or IPCP address"
        live = {entry["subscriber"] for entry in active}
        peers = {}
        for sub, row in self.book["subscribers"].items():
            node = row["cpe"]
            result = self.exec(node, "cat", f"{RUN_DIR}/exit", check=False)
            intent = self.exec(node, "cat", f"{RUN_DIR}/expected", check=False).stdout.strip()
            running = self.started(node)
            suspended = self.aaa.db.subscriber_state(sub) != "active"
            expected = "suspended" if suspended else intent
            observed = "IPCP READY" if sub in live else "NEGOTIATING" if running else "STOPPED"
            ready = (
                intent == "expect-up"
                and not suspended
                and sub in live
                and running
                or expected in {"expect-down", "suspended"}
                and not running
                and sub not in live
                and self.disconnected(sub)
            )
            peers[sub] = {
                "expected": expected or "missing intent",
                "pppd_running": running,
                "negotiation": observed,
                "ready": ready,
                "exit_code": int(result.stdout) if result.returncode == 0 else None,
            }
        return {"sessions": active, "clients": peers, "bngs": bngs, "errors": errors}

    def verify_policy(self):
        for circuit in self.book["subscribers"].values():
            name = circuit["cpe"]
            desired = cpe_rules(circuit, self.simulation, self.services)
            self.policy_chain(
                name,
                "inet",
                "isp_bng_baseline",
                "forward",
                ("filter", "forward", 0, "drop"),
                ["jump ppp_forward"],
            )
            self.policy_chain(
                name,
                "inet",
                "isp_bng_baseline",
                "ppp_forward",
                None,
                policy_rules(desired, "inet", "isp_bng_baseline", "ppp_forward"),
            )
            self.policy_chain(
                name,
                "ip",
                "isp_ppp_nat",
                "srcnat",
                ("nat", "postrouting", 100, "accept"),
                policy_rules(desired, "ip", "isp_ppp_nat", "srcnat"),
            )
            if self.cgnat:
                for chain, spec in (
                    ("ppp_simulator", None),
                    ("ppp_fragments", ("filter", "prerouting", -450, "accept")),
                ):
                    self.policy_chain(
                        name,
                        "inet",
                        "isp_bng_baseline",
                        chain,
                        spec,
                        policy_rules(desired, "inet", "isp_bng_baseline", chain),
                    )
            self.verify_endpoint_chains(name, desired)
            for family, table, setting, datatype in (
                ("inet", "isp_bng_baseline", "ppp_active", "ipv4_addr"),
                ("ip", "isp_ppp_nat", "active", "ipv4_addr"),
                ("inet", "isp_bng_baseline", "ppp_ifindex", "iface_index"),
                ("ip", "isp_ppp_nat", "ppp_ifindex", "iface_index"),
            ):
                data = self.exec(name, "nft", "-j", "list", "set", family, table, setting).stdout
                sets = [item["set"] for item in json.loads(data)["nftables"] if "set" in item]
                require(
                    len(sets) == 1
                    and all(
                        sets[0].get(key) == value
                        for key, value in {
                            "family": family,
                            "table": table,
                            "name": setting,
                            "type": datatype,
                        }.items()
                    ),
                    f"{name}: unexpected active address set",
                )
        for name, bng in self.book["bngs"].items():
            self.verify_endpoint_chains(name, bng_rules(bng, bool(self.ipv6)))
            self.policy_chain(
                name,
                "inet",
                "isp_bng_baseline",
                "forward",
                ("filter", "forward", 0, "drop"),
                ["jump cgnat_forward"] if self.cgnat else [],
            )

    def verify_endpoint_chains(self, node, desired):
        for chain, priority in (("input", 0), ("output", -150)):
            self.policy_chain(
                node,
                "inet",
                "isp_bng_baseline",
                chain,
                ("filter", chain, priority, "accept"),
                policy_rules(desired, "inet", "isp_bng_baseline", chain),
                baseline=True,
            )

    def policy_chain(self, node, family, table, chain, hook, wanted, *, baseline=False):
        dump = self.exec(node, "nft", "-j", "list", "chain", family, table, chain).stdout
        chains = [item["chain"] for item in json.loads(dump)["nftables"] if "chain" in item]
        require(
            len(chains) == 1
            and tuple(chains[0].get(key) for key in ("family", "table", "name"))
            == (family, table, chain),
            f"{node}: unexpected {chain} identity",
        )
        metadata = tuple(chains[0].get(key) for key in ("type", "hook", "prio", "policy"))
        require(metadata == (hook or (None,) * 4), f"{node}: unexpected {chain} hook or policy")
        # The text renderer exists for all pinned nft expressions, including TCP option writes.
        # Compare complete rules in order, while ignoring counter values and formatting.
        dump = self.exec(node, "nft", "-s", "list", "chain", family, table, chain).stdout
        actual = chain_rules(dump)
        if getattr(self, "ipv6", None) and chain in {"input", "output", "forward"}:
            jump = {"input": "pd_input", "output": "pd_output", "forward": "ipv6_forward"}[chain]
            marker = f"meta nfproto ipv6 jump {jump}"
            require(
                actual.count(marker) == 1 and actual[0] == marker,
                f"{node}: IPv6 jump is not first in {chain}",
            )
            actual = actual[1:]
        if baseline:
            prefixes = (
                ('iifname "eth0" ',) if chain == "input" else ('oifname "eth0" ', 'oifname "lo" ')
            )
            require(
                all(rule.startswith(prefixes) for rule in actual[: -len(wanted)]),
                f"{node}: unexpected rules before {chain} restrictions",
            )
            actual = actual[-len(wanted) :]
        require(
            actual == [normalized_policy(rule) for rule in wanted],
            f"{node}: {chain} rules differ from scoped policy",
        )


def policy_rules(script, family, table, chain):
    prefix = f"add rule {family} {table} {chain} "
    return [line.removeprefix(prefix) for line in script.splitlines() if line.startswith(prefix)]


def chain_rules(dump):
    return [
        normalized_policy(rule)
        for line in dump.splitlines()
        if (rule := line.strip()) and not rule.startswith(("table ", "chain ", "type ", "}"))
    ]


def normalized_policy(rule):
    rule = " ".join(rule.split())
    rule = re.sub(r"counter packets \d+ bytes \d+", "counter", rule)
    rule = rule.replace("tcp flags & syn == syn", "tcp flags & syn syn")
    rule = rule.replace("tcp flags syn", "tcp flags & syn syn")
    rule = re.sub(r"\bmeta (iif|oif) ", r"\1 ", rule)
    rule = re.sub(r"ip frag-off & 0x0*3fff != (?:0x)?0+", "ip frag-off & 0x3fff != 0", rule)

    def states(match):
        return "ct state " + ",".join(sorted(state.strip() for state in match[1].split(",")))

    return re.sub(r"ct state\s+(?:\{\s*)?([a-z]+(?:\s*,\s*[a-z]+)*)(?:\s*\})?", states, rule)


def stop_owned(rows, execute):
    for row in rows.values():
        if row["State"]["Running"]:
            execute(row, HELPER, "stop", check=False)
    for row in rows.values():
        if row["State"]["Running"]:
            execute(row, "flock", "-w", "5", f"{RUN_DIR}/process.lock", "true", check=False)


def guard_defaults(node, role, family, routes, enabled, host_gateways):
    if not routes:
        return
    if family != "-4" or not enabled or len(routes) != 1:
        raise LabError(f"{node}: unexpected default route")
    if role == "cpe" and routes[0].get("dev") == PPP_DEVICE:
        return
    if (
        role == "host"
        and node in host_gateways
        and (routes[0].get("gateway"), routes[0].get("dev")) == host_gateways[node]
    ):
        return
    raise LabError(f"{node}: default route escapes the subscriber path")


def host_defaults(book, plan):
    return {
        circuit["host"]: (
            circuit["lan_local"],
            next(
                e["interface"]
                for link in plan["links"]
                if link["kind"] == "subscriber-lan"
                for e in link["endpoints"]
                if e["node"].lower() == circuit["host"]
            ),
        )
        for circuit in book["subscribers"].values()
    }


def wait_session(fixture, sub):
    def settled():
        try:
            return next((s for s in fixture.sessions() if s["subscriber"] == sub), None)
        except (LabError, ValueError):
            return None

    return poll(settled, f"{sub} IPCP, route and NAT readiness", 35)
