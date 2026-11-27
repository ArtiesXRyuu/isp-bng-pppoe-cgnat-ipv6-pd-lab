"""Instance-scoped local PPPoE fixture management."""

import json
import re
import secrets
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
    require(args.local_auth, "temporary local authentication requires --local-auth")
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


def credentials(book, capacity=False):
    return {
        sub: secrets.token_hex(24)
        for sub, row in book["subscribers"].items()
        if row["account_status"] == "active" or capacity
    }


def bng_secret_text(book, name, passwords):
    return "".join(
        f"{sub} {passwords[sub]} *\n"
        for sub in book["bngs"][name]["interfaces"]
        if sub in passwords
    )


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


def cpe_rules(circuit):
    host, lan = circuit["host_ip"], circuit["lan"]
    table = "inet isp_bng_baseline"
    outbound = f'iifname "{lan}" oifname "{PPP_DEVICE}" ip saddr {host} ip daddr @ppp_active'
    inbound = (
        f'iifname "{PPP_DEVICE}" oifname "{lan}" ip saddr @ppp_active ip daddr {host} '
        "ct state established,related"
    )
    clamp = (
        f"tcp flags & syn == syn tcp option maxseg size > {TCP_MSS} "
        f"tcp option maxseg size set {TCP_MSS}"
    )
    return "\n".join(
        (
            f"add set {table} ppp_active {{ type ipv4_addr; }}",
            f"add chain {table} ppp_forward",
            f"insert rule {table} forward jump ppp_forward",
            f'add rule {table} output oifname "{PPP_DEVICE}" ip daddr != @ppp_active drop',
            f"add rule {table} ppp_forward {outbound} {clamp}",
            f"add rule {table} ppp_forward {inbound} {clamp}",
            f"add rule {table} ppp_forward {outbound} "
            "ct state new,established,related counter accept",
            f"add rule {table} ppp_forward {inbound} counter accept",
            "add table ip isp_ppp_nat",
            "add set ip isp_ppp_nat active { type ipv4_addr; }",
            "add chain ip isp_ppp_nat srcnat { type nat hook postrouting priority srcnat; }",
            f'add rule ip isp_ppp_nat srcnat oifname "{PPP_DEVICE}" ip saddr {host} '
            "ip daddr @active counter masquerade",
            "",
        )
    )


def bng_rules(bng):
    return (
        'add rule inet isp_bng_baseline input iifname "ppp*" '
        f"ip daddr != {bng['peer']} counter drop\n"
        'add rule inet isp_bng_baseline input iifname "ppp*" meta nfproto ipv6 counter drop\n'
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


def parse_sessions(text):
    records = []
    lines = [line for line in text.splitlines() if "|" in line]
    require(
        lines and [word.strip() for word in lines[0].strip("| ").split("|")] == list(COLUMNS),
        "unexpected Accel-PPP session columns",
    )
    for line in lines[1:]:
        values = [word.strip() for word in line.strip("| ").split("|")]
        require(len(values) == len(COLUMNS), "unexpected Accel-PPP session row")
        records.append(dict(zip(COLUMNS, values, strict=True)))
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
    require(username in info["interfaces"], "session appears on the wrong home BNG")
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
    def __init__(self, path, profile, rows, execute, docker):
        self.path = path
        self.rows = rows
        self.execute = execute
        self.docker = docker
        self.book = pppoe_plan(profile, load_inventory(path / "inventory.json"))
        self.meta = path / "pppoe.json"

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
        self.worker(node, "fault-kill" if fault else "stop")
        # Wait on the supervisor lock too, including final CPE hook cleanup.
        self.exec(node, "flock", "-w", "12", f"{RUN_DIR}/process.lock", "true")

    def state(self):
        require(self.meta.exists(), "PPP fixture is not configured")
        data = json.loads(self.meta.read_text())
        require(data.get("phase") == "configured", "PPP setup is incomplete; destroy the instance")
        return data

    def probe(self):
        gate(load_lock(), "deploy")
        for node in set(self.book["bngs"]) | {r["cpe"] for r in self.book["subscribers"].values()}:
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
            self.exec(node, "nft", "-c", "-f", "-", input_text=cpe_rules(circuit))

    def setup(self, args):
        authorize(self.book["profile"], args)
        require(not self.meta.exists(), "PPP fixture already exists for this instance")
        self.probe()
        passwords = credentials(self.book, args.capacity_fixture)
        self.meta.write_text(json.dumps({"phase": "pending"}))
        try:
            for bng, info in self.book["bngs"].items():
                self.exec(bng, "install", "-d", "-m", "0700", RUN_DIR)
                private_file(
                    self.execute,
                    self.rows[bng],
                    f"{RUN_DIR}/bng-secrets",
                    bng_secret_text(self.book, bng, passwords),
                )
                private_file(
                    self.execute,
                    self.rows[bng],
                    f"{RUN_DIR}/accel.conf",
                    bng_config(info, args.pap_test, 1 if args.pool_test else None),
                )
                self.exec(bng, "nft", "-f", "-", input_text=bng_rules(info))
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
                net = f"{circuit['host_ip']} {bng['peer']} {bng['start']} {bng['end']}\n"
                private_file(self.execute, self.rows[node], f"{RUN_DIR}/network", net)
                password = passwords.get(sub) or secrets.token_hex(24)
                name = "/etc/ppp/pap-secrets" if args.pap_test else SECRET_PATH
                private_file(
                    self.execute, self.rows[node], name, f"{sub} {bng['ac']} {password} *\n"
                )
                self.exec(node, "nft", "-f", "-", input_text=cpe_rules(circuit))
                # Docker mounts proc/sys read-only. This affects just the owned CPE namespace.
                namespace_run(self.rows[node], "sysctl", "-w", "net.ipv4.ip_forward=1")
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
                for sub in passwords:
                    self.connect(sub)
                    wait_session(self, sub)
        except (Exception, KeyboardInterrupt):
            for name in self.book["bngs"]:
                self.worker(name, "stop")
            raise

    def listeners_ready(self, bng):
        try:
            found = listen_interfaces(self.cmd(bng, "pppoe", "interface", "show"))
        except LabError:
            return False
        wanted = set(self.book["bngs"][bng]["interfaces"].values())
        require(not found - wanted, f"{bng}: unexpected PPPoE listener")
        return found == wanted and self.started(bng)

    def connect(self, sub, *, once=False, service=SERVICE, user=None):
        meta = self.state()
        circuit = self.book["subscribers"][sub]
        node = circuit["cpe"]
        require(not self.started(node), f"{sub}: pppd is already running")
        self.stop(node)
        token = secrets.token_hex(12)
        private_file(self.execute, self.rows[node], f"{RUN_DIR}/generation", token + "\n")
        config = cpe_config(
            circuit,
            self.book["bngs"][circuit["home"]],
            token,
            pap=meta["pap"],
            once=once,
            service=service,
            user=user,
        )
        private_file(self.execute, self.rows[node], f"{RUN_DIR}/client.peer", config)
        self.start(node, "cpe")

    def address(self, node, iface):
        result = self.exec(node, "ip", "-j", "-4", "addr", "show", "dev", iface, check=False)
        return address_pair(json.loads(result.stdout)) if result.returncode == 0 else None

    def sessions(self):
        self.state()
        sessions = []
        for name in self.book["bngs"]:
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
                    self.state()["capacity"]
                    or self.book["subscribers"][sub]["account_status"] == "active",
                    f"{sub}: suppressed subscriber appears in the active session table",
                )
                link = self.exec(node, "ip", "-j", "link", "show", "dev", PPP_DEVICE)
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
                    json.loads(link.stdout)[0]["mtu"],
                )
                self.validate_cpe(session)
                sessions.append(session)
        require(
            len({s["subscriber"] for s in sessions}) == len(sessions)
            and len({s["local"] for s in sessions}) == len(sessions),
            "duplicate active username or IPCP address",
        )
        return sessions

    def active_set(self, node, family, table, name):
        dump = self.exec(node, "nft", "-j", "list", "set", family, table, name)
        return next(
            s["set"].get("elem", []) for s in json.loads(dump.stdout)["nftables"] if "set" in s
        )

    def ppp_sets(self, node):
        return (
            self.active_set(node, "inet", "isp_bng_baseline", "ppp_active"),
            self.active_set(node, "ip", "isp_ppp_nat", "active"),
        )

    def validate_cpe(self, session):
        node, peer = session["cpe"], session["peer"]
        routes = self.routes(node)
        require(
            len(routes) == 1 and routes[0]["dev"] == PPP_DEVICE,
            f"{node}: expected a single PPP default route",
        )
        require(
            all(values == [peer] for values in self.ppp_sets(node)),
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
            and self.exec(node, "test", "!", "-f", f"{RUN_DIR}/session", check=False).returncode
            == 0
        )

    def disconnect(self, sub):
        circuit = self.book["subscribers"][sub]
        self.stop(circuit["cpe"])
        poll(lambda: self.disconnected(sub), f"{sub} route and NAT cleanup")
        if self.started(circuit["home"]):

            def gone():
                records = parse_sessions(
                    self.cmd(circuit["home"], "show", "sessions", ",".join(COLUMNS))
                )
                return all(row["username"] != sub for row in records)

            poll(gone, f"{sub} BNG termination")

    def status(self):
        self.state()
        bngs = {
            name: "ready" if self.listeners_ready(name) else "unavailable"
            for name in self.book["bngs"]
        }
        active = self.sessions() if all(state == "ready" for state in bngs.values()) else []
        live = {entry["subscriber"] for entry in active}
        peers = {}
        for sub, row in self.book["subscribers"].items():
            node = row["cpe"]
            result = self.exec(node, "cat", f"{RUN_DIR}/exit", check=False)
            running = self.started(node)
            peers[sub] = {
                "pppd_running": running,
                "readiness": "IPCP READY"
                if sub in live
                else "NEGOTIATING"
                if running
                else "STOPPED",
                "exit_code": int(result.stdout) if result.returncode == 0 else None,
            }
        return {"sessions": active, "clients": peers, "bngs": bngs}

    def verify_policy(self):
        for circuit in self.book["subscribers"].values():
            name = circuit["cpe"]
            for family, table, chain in (
                ("inet", "isp_bng_baseline", "ppp_forward"),
                ("ip", "isp_ppp_nat", "srcnat"),
            ):
                rules = self.exec(name, "nft", "-s", "list", "chain", family, table, chain).stdout
                # The forwarding paths are tied to the peer set and the exact HOST address.
                wanted = [
                    rule.split(f"add rule {family} {table} {chain} ", 1)[1]
                    for rule in cpe_rules(circuit).splitlines()
                    if rule.startswith(f"add rule {family} {table} {chain} ")
                ]
                normalized = normalized_policy(rules)
                for line in wanted:
                    if "tcp option" in line:
                        require(
                            "tcp option maxseg size" in normalized and str(TCP_MSS) in normalized,
                            f"{name}: MSS clamp missing",
                        )
                    else:
                        require(
                            line in normalized, f"{name}: staged forwarding or NAT rule missing"
                        )
            baseline = self.exec(
                name, "nft", "-s", "list", "chain", "inet", "isp_bng_baseline", "forward"
            ).stdout
            require(
                "policy drop" in baseline and "jump ppp_forward" in baseline,
                f"{name}: default-drop or scoped forwarding attachment missing",
            )


def normalized_policy(rule):
    rule = " ".join(rule.split())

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
