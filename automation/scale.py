"""Single-BNG access scale fixture attached only to a disposable, owned full lab."""

import json
import re
import subprocess
import time
from dataclasses import dataclass
from ipaddress import IPv4Address, ip_network
from math import ceil
from pathlib import Path
from secrets import token_hex

from automation.ipam.validate import load_inventory
from automation.lab_namespace import namespace_run
from automation.nat_allocator.allocator import allocate
from automation.nat_events import atomic_json
from automation.pppoe import (
    COLUMNS,
    Fixture,
    bng_rules,
    listen_interfaces,
    parse_sessions,
    poll,
    private_file,
)
from automation.render_pppoe import PPP_DEVICE, RUN_DIR, bng_config, pppoe_plan, validate_pool
from automation.runtime import LabError, execution_budget, run
from automation.subscriber_manager.database import Database, copy_parameters, private_key

LEVELS = (10, 25, 50, 100)
BNG, CLIENT_IMAGE = "bng-01", "cpe-01"
REGISTRY = "stage11-scale.json"
BATCH = 4


@dataclass(frozen=True)
class Subject:
    ordinal: int
    account: str
    terminal: str
    mac: str
    namespace: str


def cohort(inventory, size, owner):
    if size not in LEVELS or not re.fullmatch(r"[a-f0-9]{32}", owner):
        raise ValueError("invalid scale level or run")
    pool = next(row for row in inventory["pools"]["per_bng"] if row["bng"] == "BNG-01")
    _, first, last = validate_pool(pool)
    ipv6 = ip_network(pool["ipv6_pd"])
    limits = {
        "ipv4": int(last) - int(first) + 1,
        "pd": 2 ** (inventory["pools"]["ipv6"]["delegated_prefix_length"] - ipv6.prefixlen),
        "deterministic_slots": sum(
            1
            for item in allocate(inventory, "full").entries
            if item.bng == BNG and item.protocol == "tcp"
        ),
    }
    if size > min(limits.values()):
        raise ValueError("requested level exceeds the canonical single-BNG pool or mapping limits")
    return [
        Subject(
            i,
            f"SUB-{100 + i:03}",
            f"s3000c{300 + i}",
            f"02:11:00:00:00:{i:02x}",
            f"sp-{owner[:10]}-{i:03}",
        )
        for i in range(1, size + 1)
    ], limits


def percentile(values, percent):
    """Nearest rank on successful observations. An empty sample has no quantile."""
    if not 0 < percent <= 100:
        raise ValueError("invalid percentile")
    if not values:
        return None
    return sorted(values)[ceil(len(values) * percent / 100) - 1]


def check_pressure(before, after, elapsed):
    cpu_delta = after["throttled_usec"] - before["throttled_usec"]
    if after["memory_events"] > before["memory_events"] or cpu_delta > elapsed * 250000:
        raise LabError("scale resource pressure threshold exceeded")
    if after["memory_max"] is not None and after["memory_current"] >= 0.80 * after["memory_max"]:
        raise LabError("scale memory safety margin exhausted")


def namespace_identity(name):
    details = (Path("/run/netns") / name).stat(follow_symlinks=False)
    return [details.st_dev, details.st_ino]


def cleanup_namespaces(path, instance):
    marker = path / REGISTRY
    if not marker.exists():
        return
    record = json.loads(marker.read_text())
    if record["instance"] != instance:
        raise LabError("scale namespace journal belongs to another instance")
    unknown = []
    for name, identity in record["namespaces"].items():
        if not re.fullmatch(r"sp-[0-9a-f]{10}-[0-9]{3}", name):
            raise LabError("invalid scale namespace registry")
        location = Path("/run/netns") / name
        if not location.exists():
            continue
        if (
            namespace_identity(name) != identity
            or run("ip", "netns", "pids", name, timeout=3).stdout.strip()
        ):
            unknown.append(name)
            continue
        run("ip", "netns", "delete", name, timeout=4)
    if unknown:
        raise LabError("scale namespace identity or process ownership requires operator review")
    marker.unlink()


def seed(aaa, bng, subjects, credentials):
    sql = copy_parameters(
        "scale_seed",
        "subject text, port text, station macaddr, secret text",
        [(s.account, s.terminal, s.mac, credentials[s.account]) for s in subjects],
    )
    # All values are from a validated schema-bound fixture in a fresh owned DB.
    source, first, last = (bng[name] for name in ("address", "start", "end"))
    aaa.db.psql(
        "BEGIN; " + sql + "INSERT INTO subscribers(username,status,profile) "
        "SELECT subject,'active','basic' FROM scale_seed; "
        "INSERT INTO nas_circuits(nas_identifier,nas_address,terminal,"
        "calling_station,first_ip,last_ip) "
        f"SELECT 'isp-bng-01','{source}',port,station,'{first}','{last}' "
        "FROM scale_seed; "
        "INSERT INTO subscriber_circuits(username,nas_identifier,terminal) "
        "SELECT subject,'isp-bng-01',port FROM scale_seed; "
        "INSERT INTO radcheck(username,attribute,op,value) "
        "SELECT subject,'Cleartext-Password',':=',secret FROM scale_seed; COMMIT;"
    )


class ScaleSeedDatabase(Database):
    """Readiness proof scoped to this disposable database and exact generated cohort."""

    def __init__(self, database, accounts):
        super().__init__(database.execute, database.row)
        self.accounts = sorted((*[f"SUB-{i:03}" for i in range(1, 7)], *accounts))

    def seed_ready(self):
        observed = self.psql(
            "SELECT count(*) = 3 FROM service_profiles; "
            "SELECT username FROM subscriber_circuits ORDER BY username;"
        ).splitlines()
        return observed == ["t", *self.accounts]


class AccessScale:
    def __init__(self, path, run_id, size):
        from automation.aaa import AAA
        from automation.lifecycle import (
            cgnat_context,
            docker,
            execute,
            load_state,
            owned_containers,
            verify_container,
        )

        plan, info = load_state(path, "full")
        if info.get("validation_run") != run_id or (path / "pppoe.json").exists():
            raise LabError("scale requires a fresh full validation instance without PPP clients")
        rows = owned_containers(plan, info["instance"])
        if rows.keys() != plan["nodes"].keys():
            raise LabError("scale deployment is incomplete")
        for name, row in rows.items():
            verify_container(row, plan["nodes"][name], info["image_ids"], plan)
        self.path, self.instance, self.rows, self.execute = path, info["instance"], rows, execute
        self.aaa = AAA(path, "full", self.instance, rows, execute, docker)
        self.cgn = cgnat_context(path, plan, info, rows, self.aaa).configured()
        self.fixture = Fixture(path, "full", rows, execute, docker, aaa=self.aaa, cgnat=self.cgn)
        self.namespaces, self.processes = {}, []
        self.client_pid = rows[CLIENT_IMAGE]["State"]["Pid"]
        self.client_stamp = self.stamp(self.client_pid)
        inventory = load_inventory(path / "inventory.json")
        self.subjects, self.limits = cohort(inventory, size, run_id)
        bng = pppoe_plan("full", inventory)["bngs"][BNG]
        self.bng = {
            **bng,
            "session_limit": size,
            "interfaces": {row.account: row.terminal for row in self.subjects},
        }
        self.pool = next(
            p["ipv6_pd"] for p in inventory["pools"]["per_bng"] if p["bng"] == "BNG-01"
        )
        self.root = f"{RUN_DIR}/scale"
        self.credentials = {row.account: private_key() for row in self.subjects}
        self.aaa.db = ScaleSeedDatabase(self.aaa.db, self.credentials)
        self.cgn_scope_started = False
        self.results = {
            "requested": size,
            "attempted": 0,
            "limits": self.limits,
            "sessions": [],
            "ppp_confirmed": 0,
            "pd_confirmed": 0,
            "phase": "setup",
        }

    @staticmethod
    def stamp(pid):
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]

    def resources(self):
        value = self.fixture.exec(
            BNG,
            "cat",
            "/sys/fs/cgroup/cpu.stat",
            "/sys/fs/cgroup/memory.current",
            "/sys/fs/cgroup/memory.max",
            "/sys/fs/cgroup/memory.events",
            timeout=4,
        ).stdout.splitlines()
        pairs = dict(line.split() for line in value if len(line.split()) == 2)
        memory = [line for line in value if len(line.split()) == 1]
        return {
            "usage_usec": int(pairs["usage_usec"]),
            "throttled_usec": int(pairs["throttled_usec"]),
            "memory_current": int(memory[0]),
            "memory_max": None if memory[1] == "max" else int(memory[1]),
            "memory_events": sum(int(pairs[name]) for name in ("high", "max", "oom")),
        }

    def register(self, name, identity):
        self.namespaces[name] = identity
        atomic_json(
            self.path / REGISTRY, {"instance": self.instance, "namespaces": self.namespaces}
        )

    def setup(self):
        self.fixture.probe()
        if not self.aaa.radius_running():
            raise LabError("scale requires configured FreeRADIUS")
        seed(self.aaa, self.bng, self.subjects, self.credentials)
        for node, directories in (
            (BNG, (RUN_DIR,)),
            (CLIENT_IMAGE, (RUN_DIR, self.root)),
        ):
            self.fixture.exec(node, "install", "-d", "-m", "0700", *directories)
        for row in self.subjects:
            if (Path("/run/netns") / row.namespace).exists():
                raise LabError("scale namespace already exists")
            self.register(row.namespace, None)
            run("ip", "netns", "add", row.namespace, timeout=5)
            self.register(row.namespace, namespace_identity(row.namespace))
            namespace_run(
                self.rows[BNG],
                "ip",
                "link",
                "add",
                row.terminal,
                "type",
                "veth",
                "peer",
                "name",
                "wan0",
                "netns",
                row.namespace,
                timeout=5,
            )
            self.fixture.exec(BNG, "ip", "link", "set", row.terminal, "up", timeout=4)
            run("ip", "-n", row.namespace, "link", "set", "lo", "up", timeout=4)
            run(
                "ip",
                "-n",
                row.namespace,
                "link",
                "set",
                "wan0",
                "address",
                row.mac,
                "up",
                timeout=4,
            )
        radius, dae = self.aaa.bng_material(BNG)
        private_file(
            self.execute,
            self.rows[BNG],
            f"{RUN_DIR}/accel.conf",
            bng_config(self.bng, radius_key=radius, dae_key=dae, ipv6_pool=self.pool),
        )
        self.fixture.exec(BNG, "nft", "-f", "-", input_text=bng_rules(self.bng, True))
        self.fixture.start(BNG, "bng")
        poll(
            lambda: self.fixture.started(BNG)
            and listen_interfaces(self.fixture.cmd(BNG, "pppoe", "show", "interfaces"))
            == set(self.bng["interfaces"].values()),
            "scale terminal readiness",
            20,
        )

    def spawn(self, row, binary, *args):
        if (
            self.stamp(self.client_pid) != self.client_stamp
            or namespace_identity(row.namespace) != self.namespaces[row.namespace]
        ):
            raise LabError("scale client root or namespace changed")
        # Reuse the verified CPE image's pppd, plugin, device and odhcp6c.
        child = subprocess.Popen(
            (
                "nsenter",
                f"--net=/run/netns/{row.namespace}",
                f"--root=/proc/{self.client_pid}/root",
                "--wdns=/",
                "--",
                "setpriv",
                "--pdeathsig",
                "KILL",
                binary,
                *args,
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.processes.append(child)
        return child

    def launch_ppp(self, row):
        secret = self.credentials[row.account]
        filename = f"{self.root}/peer-{row.ordinal}"
        private_file(
            self.execute,
            self.rows[CLIENT_IMAGE],
            filename,
            "plugin /usr/local/lib/isp-pppoe/pppoe.so\nnic-wan0\n"
            f"rp_pppoe_ac isp-bng-01\nrp_pppoe_service isp-broadband\n"
            f"pppoe-host-uniq {token_hex(12)}\nuser {row.account}\npassword {secret}\n"
            f"ipv6 ::{row.ordinal + 16:x},::1\nifname {PPP_DEVICE}\n"
            "noauth\nrefuse-pap\nrefuse-eap\nrefuse-mschap\nrefuse-mschap-v2\nnoipdefault\n"
            "nodefaultroute\nnodetach\nnopersist\nmaxfail 1\nmtu 1492\nmru 1492\n"
            "noccp\nnopcomp\nnoaccomp\nip-up-script /bin/true\nip-down-script /bin/true\n",
        )
        self.results["attempted"] += 1
        return time.monotonic(), self.spawn(row, "/usr/sbin/pppd", "file", filename)

    def live(self):
        cols = (*COLUMNS, "radius-class")
        records = parse_sessions(self.fixture.cmd(BNG, "show", "sessions", ",".join(cols)), cols)
        return {row["username"]: row for row in records if row["state"] == "active"}

    def launch_pd(self, row):
        hook = f"{self.root}/pd-{row.ordinal}"
        written = f"{hook}.result"
        private_file(
            self.execute,
            self.rows[CLIENT_IMAGE],
            hook,
            '#!/bin/sh\numask 077\nif [ "$2" = bound ] || [ "$2" = updated ]; then\n'
            f'  printf "%s\\n" "${{PREFIXES:-}}" > {written}.tmp\n'
            f"  mv -- {written}.tmp {written}\nfi\n",
        )
        self.fixture.exec(CLIENT_IMAGE, "chmod", "0700", hook)
        duid = "00030001" + row.mac.replace(":", "")
        return written, self.spawn(
            row,
            "/usr/local/sbin/odhcp6c",
            "-N",
            "none",
            "-P",
            "56:1",
            "-c",
            duid,
            "-s",
            hook,
            PPP_DEVICE,
        )

    def prefix(self, filename):
        line = self.fixture.exec(CLIENT_IMAGE, "cat", filename, check=False, timeout=3)
        if line.returncode:
            return None
        return ip_network(line.stdout.strip().split(",")[0])

    def measure(self):
        opened = time.monotonic()
        first = self.resources()
        self.results["sampled_memory_peak_bytes"] = first["memory_current"]
        total = set()
        for index in range(0, len(self.subjects), BATCH):
            subset = self.subjects[index : index + BATCH]
            self.results["phase"] = "pppoe"
            started = {row.account: self.launch_ppp(row) for row in subset}
            waiting = {row.account: row for row in subset}
            delegated = {}
            bound = time.monotonic() + 22
            while waiting and time.monotonic() < bound:
                records = self.live()
                for name, row in list(waiting.items()):
                    current = records.get(name)
                    if current is None:
                        if started[name][1].poll() is not None:
                            del waiting[name]
                        continue
                    if (
                        current["inbound-if"] != row.terminal
                        or current["calling-sid"].lower() != row.mac
                        or not re.fullmatch(r"[a-f0-9]{32}", current["radius-class"])
                        or not IPv4Address(self.bng["start"])
                        <= IPv4Address(current["ip"])
                        <= IPv4Address(self.bng["end"])
                    ):
                        raise LabError("scale session identity or IPCP observation disagrees")
                    observed = time.monotonic()
                    self.results["ppp_confirmed"] += 1
                    delegated[name] = (
                        row,
                        self.launch_pd(row)[0],
                        observed,
                        observed - started[name][0],
                    )
                    del waiting[name]
                if waiting:
                    time.sleep(0.25)
            if len(delegated) != len(subset):
                raise LabError("scale PPP admission did not reach the requested batch")
            self.results["phase"] = "prefix-delegation"
            pd_limit = time.monotonic() + 22
            while delegated and time.monotonic() < pd_limit:
                for name, (row, file, ppp_at, setup) in list(delegated.items()):
                    prefix = self.prefix(file)
                    if prefix is None:
                        continue
                    if (
                        prefix.prefixlen != 56
                        or not prefix.subnet_of(ip_network(self.pool))
                        or prefix in total
                    ):
                        raise LabError("scale PD lease outside pool or duplicated")
                    total.add(prefix)
                    self.results["pd_confirmed"] += 1
                    self.results["sessions"].append(
                        {
                            "sample": row.ordinal,
                            "ppp_seconds": setup,
                            "pd_after_ppp_seconds": time.monotonic() - ppp_at,
                        }
                    )
                    del delegated[name]
                if delegated:
                    time.sleep(0.30)
            if delegated:
                raise LabError("scale DHCPv6 PD did not reach the requested batch")
            resource = self.resources()
            check_pressure(first, resource, time.monotonic() - opened)
            self.results["resources"] = resource
            self.results["sampled_memory_peak_bytes"] = max(
                self.results["sampled_memory_peak_bytes"],
                resource["memory_current"],
            )
        self.results["phase"] = "simultaneous-session-and-accounting-witness"
        records = self.live()
        addresses = {row["ip"] for row in records.values()}
        if len(addresses) != len(self.subjects) or records.keys() != {
            row.account for row in self.subjects
        }:
            raise LabError("scale sessions did not stay concurrently active")
        raw = self.aaa.db.psql(
            "SELECT json_build_object("
            "'accepts',(SELECT count(*) FROM radpostauth WHERE "
            "username BETWEEN 'SUB-101' AND 'SUB-200' "
            "AND reply='Access-Accept'), 'rejects',(SELECT count(*) FROM radpostauth WHERE "
            "username BETWEEN 'SUB-101' AND 'SUB-200' AND reply='Access-Reject'), "
            "'starts',(SELECT count(*) FROM radacct WHERE "
            "username BETWEEN 'SUB-101' AND 'SUB-200' "
            "AND acctstarttime IS NOT NULL AND acctstoptime IS NULL));"
        )
        self.results.update(json.loads(raw))
        if self.results["starts"] != len(self.subjects):
            raise LabError("scale accounting does not witness every concurrent session")
        timings = [row["ppp_seconds"] for row in self.results["sessions"]]
        target = self.subjects[0]
        ping = run(
            "ip",
            "netns",
            "exec",
            target.namespace,
            "env",
            "LC_ALL=C",
            "ping",
            "-nq",
            "-I",
            PPP_DEVICE,
            "-c",
            "3",
            "-W",
            "1",
            self.bng["peer"],
            check=False,
            timeout=8,
        )
        loss = re.search(r"([0-9.]+)% packet loss", ping.stdout)
        self.results["local_ipcp_peer_loss_ratio"] = float(loss[1]) / 100 if loss else None
        occupancy = self.fixture.exec(
            "cgn-01",
            "sysctl",
            "-n",
            "net.netfilter.nf_conntrack_count",
            check=False,
            timeout=3,
        )
        self.results["cgn_namespace_baseline_entries"] = (
            int(occupancy.stdout)
            if occupancy.returncode == 0 and occupancy.stdout.strip().isdigit()
            else None
        )
        seconds = time.monotonic() - opened
        self.results.update(
            {
                "concurrent": len(records),
                "ipv4_allocations": len(addresses),
                "pd_allocations": len(total),
                "ppp_percentile_seconds": {f"p{p}": percentile(timings, p) for p in (50, 95, 99)},
                "elapsed_seconds": seconds,
                "sessions_per_second": len(records) / seconds,
                "ipv4_pool_utilization": len(addresses) / self.limits["ipv4"],
                "nat_authorized": None,
                "throughput_bps": None,
                "packet_loss": None,
                "scope": "isolated PPPoE IPCP and IA_PD access",
            }
        )
        self.results["phase"] = "deterministic-grants"
        self.authorize_and_probe(records)
        self.results["phase"] = "access-and-cgn-measured"
        return self.results

    def authorize_and_probe(self, records):
        from automation.lifecycle import lab_lock

        # Use the Stage 06 proofs and timed sets. Its regular timer ignores this
        # overlay because it deliberately has no canonical pppoe.json.
        self.fixture.meta = self.path / REGISTRY
        self.fixture.book["bngs"][BNG] = self.bng
        self.fixture.book["subscribers"] = {
            row.account: {"home": BNG, "mac": row.mac} for row in self.subjects
        }
        self.cgn_scope_started = True
        with lab_lock(wait=8), execution_budget(24):
            checked = self.cgn.sync(self.fixture)
            active = self.cgn.load_grants()
            grants = [row for row in active["current"].values() if row["enabled"]]
            if active["pending"] or set(checked["enabled"]) != records.keys():
                raise LabError("scale authorization did not reach every active Class")
            if len(grants) != len(records) or not all(
                grant["lease_mono"] > time.monotonic() for grant in grants
            ):
                raise LabError("scale authorization expired before verification")
            self.cgn.verify_grants(grants)
            self.results["nat_authorized"] = len(grants)
        # Observe one real translated subscriber-origin UDP exchange within
        # this short lease. This does not exercise a separate LAN host.
        first = self.subjects[0]
        server = self.cgn.plan["simulation"]
        port = str(self.cgn.plan["services"]["udp"])
        if not namespace_identity(first.namespace) == self.namespaces[first.namespace]:
            raise LabError("scale client namespace changed before NAT probe")
        run(
            "ip",
            "-n",
            first.namespace,
            "route",
            "add",
            f"{server}/32",
            "dev",
            PPP_DEVICE,
            timeout=3,
        )
        target = self.cgn.mapping.forward(records[first.account]["ip"], "udp")
        token = token_hex(12)
        program = (
            "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
            "s.settimeout(2); s.connect((sys.argv[1],int(sys.argv[2]))); "
            "s.send(sys.argv[3].encode().ljust(256)); print(s.recv(512).decode())"
        )
        began = time.monotonic()
        reply = json.loads(
            run(
                "ip",
                "netns",
                "exec",
                first.namespace,
                "python3",
                "-c",
                program,
                server,
                port,
                token,
                timeout=4,
            ).stdout
        )
        if not (
            target
            and reply["id"] == token
            and reply["server_ipv4"] == server
            and reply["remote_ipv4"] == target.external_ipv4
            and target.port_start <= int(reply["remote_port"]) <= target.port_end
        ):
            raise LabError("scale NAT simulator did not witness the deterministic tuple")
        self.results["cgn_udp_probe_seconds"] = time.monotonic() - began

    def stop(self):
        try:
            if self.cgn_scope_started:
                from automation.lifecycle import lab_lock

                with lab_lock(wait=8), execution_budget(15):
                    self.cgn.block()
        finally:
            for child in self.processes:
                if child.poll() is None:
                    child.terminate()
            for child in self.processes:
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            if self.fixture.started(BNG):
                self.fixture.stop(BNG)
        cleanup_namespaces(self.path, self.instance)
        self.aaa.db.psql(
            "BEGIN; UPDATE subscribers SET status='suspended' WHERE username "
            "BETWEEN 'SUB-101' AND 'SUB-200'; DELETE FROM radcheck "
            "WHERE username BETWEEN 'SUB-101' AND 'SUB-200'; COMMIT;"
        )
