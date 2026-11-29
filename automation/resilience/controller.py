"""Run explicit reconnect operations through the owned deployment lifecycle."""

import json
import re
import subprocess
from ipaddress import ip_address, ip_network
from time import monotonic, time
from uuid import uuid4

from automation.bgp import BGP
from automation.lifecycle import cgnat_context, ipv6_context, lab_lock
from automation.nat_events import atomic_json
from automation.pppoe import (
    COLUMNS,
    HELPER,
    RUN_DIR,
    Fixture,
    listen_interfaces,
    parse_sessions,
    poll,
    private_file,
    require,
)
from automation.qos import inspect
from automation.render_pppoe import bng_config
from automation.resilience import (
    PRIMARY,
    STAGES,
    STANDBY,
    identity,
    load_record,
    rto,
    save_record,
    standby_terminals,
)
from automation.runtime import LabError, execution_budget
from automation.subscriber_manager.database import copy_parameters
from automation.subscriber_manager.dynamic import accounting_stop, live_target, open_record

FINAL_WINDOW = 20

CHECK_ERRORS = (LabError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError)


class Controller:
    def __init__(self, path, plan, info, rows, execute, docker, aaa):
        self.path, self.plan, self.info, self.rows = path, plan, info, rows
        self.execute, self.docker, self.aaa = execute, docker, aaa
        self.cgn = cgnat_context(path, plan, info, rows, aaa)
        self.ipv6 = ipv6_context(path, plan, info, rows, aaa)
        self.bgp = BGP(path, plan["profile"], info["instance"], rows, execute, docker)

    def fixture(self):
        return Fixture(
            self.path, "full", self.rows, self.execute, self.docker, aaa=self.aaa, cgnat=self.cgn
        )

    def advance(self, row, stage, **fields):
        require(
            STAGES.index(stage) == STAGES.index(row["stage"]) + 1, "invalid recovery transition"
        )
        updated = {
            **row,
            **fields,
            "stage": stage,
            "failure": None,
            "phases": {**row["phases"], stage: monotonic()},
        }
        save_record(self.path, updated)
        row.update(updated)

    def sql(self, row, phase):
        account = row["subjects"]
        steps = {
            "fence": (row["prior_epoch"], row["fence_epoch"], row["old"]),
            "transfer": (row["fence_epoch"], row["epoch"], row["new"]),
            "open": (row["epoch"], row["epoch"], row["new"]),
        }
        previous, current, nas = steps[phase]
        query = copy_parameters(
            "move",
            "scope uuid, operation uuid, stage text, previous uuid, epoch uuid, nas text",
            [(self.info["instance"], row["operation"], phase, previous, current, f"isp-{nas}")],
        )
        query += copy_parameters("move_accounts", "username text", [(sub,) for sub in account])
        require(
            self.aaa.db.psql(
                query
                + "SELECT resilience_transition(scope, operation, stage, previous, epoch, nas,"
                " ARRAY(SELECT username FROM move_accounts ORDER BY username)) FROM move;"
            )
            == str(len(account)),
            "SQL ownership did not confirm the whole circuit set",
        )

    def witness_sql(self, row, *, enabled, fenced=False):
        epoch = row["fence_epoch"] if fenced else row["epoch"]
        nas = row["old"] if fenced else row["new"]
        statuses = json.loads(
            self.aaa.db.psql(
                "SELECT COALESCE(json_agg(row_to_json(o) ORDER BY username), '[]') "
                "FROM resilience_owners o;"
            )
        )
        require(
            [item["username"] for item in statuses] == row["subjects"]
            and all(
                item["instance"].replace("-", "") == self.info["instance"]
                and item["epoch"] == epoch
                and item["nas_identifier"] == f"isp-{nas}"
                and item["enabled"] is enabled
                for item in statuses
            ),
            "SQL owner epoch, admission fence or deployment does not match",
        )
        return statuses

    def seed_alternates(self, fixture, subjects):
        alternate = fixture.book["bngs"][STANDBY]
        candidates = []
        for sub in subjects:
            circuit = fixture.book["subscribers"][sub]
            terminal = f"s{circuit['s_vlan']}c{circuit['c_vlan']}"
            candidates.append(
                (
                    f"isp-{STANDBY}",
                    alternate["address"],
                    terminal,
                    circuit["mac"],
                    alternate["start"],
                    alternate["end"],
                )
            )
        query = copy_parameters(
            "alt",
            "nas text, address inet, terminal text, station macaddr, first inet, last inet",
            candidates,
        )
        wanted = str(len(candidates))
        self.aaa.db.psql(
            query + "INSERT INTO nas_circuits SELECT * FROM alt ON CONFLICT DO NOTHING; "
            "DO $$ BEGIN IF (SELECT count(*) FROM alt a JOIN nas_circuits n "
            "ON (n.nas_identifier, n.nas_address, n.terminal, n.calling_station, n.first_ip, "
            "n.last_ip) = (a.nas, a.address, a.terminal, a.station, a.first, a.last)) "
            f"<> {wanted} THEN RAISE EXCEPTION 'alternate circuits differ'; END IF; END $$;"
        )

    def snapshot(self, fixture, subjects):
        ipv6 = json.loads(self.ipv6.journal(self.ipv6.cfg()).read_text())["rows"]
        current = self.cgn.load_grants()["current"]
        snapshot = {}
        for sub in subjects:
            if self.aaa.db.subscriber_state(sub) != "active":
                continue
            target = live_target(fixture, sub)
            require(
                target and open_record(self.aaa, target) == target["class"],
                f"{sub}: original session accounting is unavailable",
            )
            pd = ipv6.get(sub, {})
            nat = current.get(target["address"], {})
            require(
                pd.get("prefix")
                and pd["class"] == target["class"]
                and nat.get("enabled")
                and nat["class"] == target["class"],
                f"{sub}: original NAT and PD evidence are unavailable",
            )
            snapshot[sub] = {
                "class": target["class"],
                "sid": target["sid"],
                "address": target["address"],
                "prefix": pd["prefix"],
                "mark": nat["mark"],
                "nas": target["node"],
            }
        require(snapshot, "no active original test circuit")
        return snapshot

    def failure_snapshot(self, fixture, subjects, old, prior_epoch):
        # CGN history survives a normal reconciler pass after loss of the worker.
        # Join its verified generation to the same accounting and durable PD evidence.
        latest = self.cgn.load_grants()
        deployment = self.ipv6.cfg()["generation"]
        require(not latest["pending"], "previous CGN grant history is pending")
        snapshot = {}
        for sub in subjects:
            if self.aaa.db.subscriber_state(sub) != "active":
                continue
            candidates = [
                item
                for item in latest["history"].values()
                if item["subscriber"] == sub
                and item["node"] == old
                and item.get("verified_through") is not None
                and 0 <= time() - item["verified_through"] <= 180
            ]
            require(candidates, f"{sub}: no recent verified CGN history")
            nat = max(candidates, key=lambda item: item["mark"])
            circuit = fixture.book["subscribers"][sub]
            terminal = fixture.book["bngs"][old]["interfaces"][sub]
            query = copy_parameters(
                "prior_session",
                "scope uuid, deployment uuid, username text, token text, nas text, sid text, "
                "assigned inet, terminal text, station macaddr, idx integer, device_group bigint, "
                "witness double precision, epoch uuid",
                [
                    (
                        self.info["instance"],
                        deployment,
                        sub,
                        nat["class"],
                        f"isp-{old}",
                        nat["sid"],
                        nat["inside"],
                        terminal,
                        circuit["mac"],
                        nat["ifindex"],
                        nat["group"],
                        nat["verified_through"],
                        prior_epoch,
                    )
                ],
            )
            matches = self.aaa.db.psql(
                query
                + """
                SELECT DISTINCT p.prefix FROM prior_session w
                JOIN radius_admissions a ON (a.token, a.username, a.nas_identifier,
                    a.session_id, a.terminal, a.station) =
                    (w.token, w.username, w.nas, w.sid, w.terminal, w.station)
                JOIN radacct r ON (r.acctuniqueid, r.username, r.nasidentifier, r.acctsessionid)
                    = (w.token, w.username, w.nas, w.sid)
                JOIN ipv6_pd_evidence p ON (p.instance, p.deployment, p.class, p.username,
                    p.nas, p.sid, p.terminal, p.station, p.ifindex, p.device_group) =
                    (w.scope, w.deployment, w.token, w.username, w.nas, w.sid,
                     w.terminal, w.station, w.idx, w.device_group)
                WHERE a.owner_epoch IS NOT DISTINCT FROM w.epoch
                  AND r.framedipaddress = w.assigned AND r.acctstarttime IS NOT NULL
                  AND r.acctstarttime <= to_timestamp(w.witness)
                  AND p.activated_at <= to_timestamp(w.witness) + interval '30 seconds'
                  AND p.confirmed_until >= to_timestamp(w.witness) - interval '30 seconds';
            """
            ).splitlines()
            require(len(matches) == 1, f"{sub}: missing or ambiguous prior accounting and PD")
            snapshot[sub] = {
                "class": nat["class"],
                "sid": nat["sid"],
                "address": nat["inside"],
                "prefix": matches[0],
                "mark": nat["mark"],
                "nas": old,
            }
        require(snapshot, "no verified prior session evidence")
        return snapshot

    def prepare(self, direction, previous, *, mode="planned"):
        require(not previous or previous["stage"] == "RECOVERED", "pending recovery exists")
        old, new = (PRIMARY, STANDBY) if direction == "failover" else (STANDBY, PRIMARY)
        if previous:
            require(previous["new"] == old, "the selected source is not the current owner")
            self.witness_sql(previous, enabled=True)
        else:
            require(old == PRIMARY, "failback requires a completed failover")
        fixture = self.fixture()
        flags = fixture.state()
        require(
            not any(flags[field] for field in ("capacity", "pap", "pool_test")),
            "resilience requires the normal RADIUS fixture",
        )
        subjects = sorted(standby_terminals(fixture.book))
        if mode == "worker-failure":
            require(direction == "failover", "worker-failure recovery is only for BNG-01")
            worker_witness = self.verify_worker_loss(fixture, old)
            observed = monotonic()
            require(fixture.listeners_ready(new), "standby discovery differs from the owned plan")
        else:
            observed = None
            worker_witness = None
            require(
                all(fixture.listeners_ready(bng) for bng in fixture.book["bngs"]),
                "old and standby discovery differ from the owned plan",
            )
        require(self.aaa.status()["ready"] and self.bgp.status()["ready"], "AAA or BGP is unready")
        self.cgn.configured().verify_routes()
        self.ipv6.cfg()
        self.ipv6.verify_routes()
        self.seed_alternates(fixture, subjects)
        prior_epoch = previous["epoch"] if previous else None
        history = (
            self.failure_snapshot(fixture, subjects, old, prior_epoch)
            if mode == "worker-failure"
            else self.snapshot(fixture, subjects)
        )
        now = monotonic()
        if previous:
            archive = self.aaa.storage / "resilience-history"
            archive.mkdir(mode=0o700, exist_ok=True)
            atomic_json(archive / f"{previous['operation']}.json", previous)
        return save_record(
            self.path,
            {
                "version": 2,
                "identity": identity(self.path),
                "mode": mode,
                "failure_observed": observed,
                "worker_witness": worker_witness,
                "stage": STAGES[0],
                "operation": str(uuid4()),
                "old": old,
                "new": new,
                "subjects": subjects,
                "opened": False,
                "old_sessions": history,
                "previous_operation": previous["operation"] if previous else None,
                "prior_epoch": previous["epoch"] if previous else None,
                "fence_epoch": str(uuid4()),
                "epoch": str(uuid4()),
                "failure": None,
                "created_wall": time(),
                "phases": {STAGES[0]: now},
                "failure_start": None,
                "completed": {},
                "subscriber_phases": {},
                "accounting": {},
            },
        )

    def configure_daemon(self, fixture, node, wanted):
        settings = {
            **fixture.book["bngs"][node],
            "interfaces": wanted,
            "session_limit": len(fixture.book["subscribers"]),
        }
        radius, dae = self.aaa.bng_material(node)
        value = bng_config(
            settings, radius_key=radius, dae_key=dae, ipv6_pool=self.ipv6.plan["pools"][node]
        )
        private_file(self.execute, self.rows[node], f"{RUN_DIR}/accel.conf", value)

    def discovered(self, fixture, node):
        if not fixture.started(node):
            # The supervised stop and an independent localhost listener readback
            # establish shutdown. Failure to execute either probe is not fencing.
            result = fixture.exec(node, "ss", "-H", "-lnt", "sport", "=", ":2001", timeout=3)
            require(not result.stdout.strip(), f"{node}: unowned Accel CLI listener")
            process = fixture.exec(
                node,
                "sh",
                "-ec",
                "for p in /proc/[0-9]*/comm; do "
                'name=$(cat "$p" 2>/dev/null) || continue; '
                '[ "$name" != accel-pppd ] || printf "%s\n" "$name"; done; true',
                timeout=3,
            )
            require(not process.stdout.strip(), f"{node}: unowned Accel process")
            return set()
        return listen_interfaces(fixture.cmd(node, "pppoe", "interface", "show"))

    def verify_worker_loss(self, fixture, node):
        # The controller is constructed only after owned namespace identity checks.
        require(not fixture.started(node), "previous Accel-PPP worker is still supervised")
        fixture.exec(node, "flock", "-n", f"{RUN_DIR}/process.lock", "true", timeout=3)
        record = fixture.exec(node, HELPER, "last-bng-terminated", timeout=3).stdout.strip()
        require(re.fullmatch(r"[1-9][0-9]* [1-9][0-9]*", record), "missing prior worker identity")
        require(not self.discovered(fixture, node), "previous NAS still has listeners")
        require(not fixture.started(node), "previous worker restarted during failure inspection")
        return record

    def verify_fence(self, row, fixture):
        old = row["old"]
        keep = fixture.book["bngs"][old]["interfaces"]
        expected = {terminal for sub, terminal in keep.items() if sub not in row["subjects"]}
        require(
            self.discovered(fixture, old) == expected,
            "old discovery has not been definitively fenced",
        )
        if fixture.started(old):
            sessions = parse_sessions(fixture.cmd(old, "show", "sessions", ",".join(COLUMNS)))
            require(
                not any(item["username"] in row["subjects"] for item in sessions),
                "old NAS still has a selected session",
            )

    def fence(self, row):
        with lab_lock(wait=8), execution_budget(14):
            if row.get("mode") == "worker-failure":
                require(
                    self.verify_worker_loss(self.fixture(), row["old"]) == row["worker_witness"],
                    "previous worker identity changed after failure observation",
                )
            if row["failure_start"] is None and row.get("mode") != "worker-failure":
                row["failure_start"] = monotonic()
                save_record(self.path, row)
            self.sql(row, "fence")
            self.witness_sql(row, enabled=False, fenced=True)
            fixture = self.fixture()
            old = row["old"]
            active = fixture.book["bngs"][old]["interfaces"]
            keep = {sub: term for sub, term in active.items() if sub not in row["subjects"]}
            self.configure_daemon(fixture, old, keep)
            existing = self.discovered(fixture, old)
            require(existing <= set(active.values()), "unrecognized old discovery listener")
            for terminal in sorted(existing - set(keep.values())):
                fixture.cmd(old, "pppoe", "interface", "del", terminal)
        # These waits do not hold the shared deployment lock.
        if not keep and fixture.started(old):
            fixture.stop(old)
        for sub in row["subjects"]:
            cpe = fixture.book["subscribers"][sub]["cpe"]
            fixture.exec(cpe, HELPER, "expect-down", timeout=4)
            fixture.stop(cpe)
        with lab_lock(wait=8), execution_budget(14):
            self.verify_fence(row, fixture)
            require(
                all(fixture.disconnected(sub) for sub in row["subjects"]),
                "old CPE session or NAT state remains",
            )
            self.advance(row, "PRIMARY_FENCED")

    def retire(self, row):
        with lab_lock(wait=8), execution_budget(12):
            self.witness_sql(row, enabled=False, fenced=True)
            self.verify_fence(row, self.fixture())
        for sub in row["subjects"]:
            with lab_lock(wait=8), execution_budget(19):
                self.cgn.revoke_subscriber(sub)
            with lab_lock(wait=8), execution_budget(19):
                self.retire_ipv6(sub)
                previous = row["old_sessions"].get(sub)
                if previous:
                    row["accounting"][sub] = (
                        "Accounting-Stop observed"
                        if accounting_stop(self.aaa, previous["class"])
                        else "controller observed fenced session; Accounting-Stop unverified"
                    )
                save_record(self.path, row)
        with lab_lock(wait=8):
            self.advance(row, "OLD_STATE_RETIRED")

    def retire_ipv6(self, sub):
        journal = self.ipv6.journal(self.ipv6.cfg())
        state = json.loads(journal.read_text())
        require(not state["pending"], "IPv6 reconciliation requires recovery before transfer")
        prior = state["rows"].get(sub)
        if not prior:
            self.ipv6.gate({"subscriber": sub})
            return
        self.ipv6.close(prior, session=True)
        if prior.get("prefix"):
            require(
                not self.ipv6.installed(prior, prior["prefix"]),
                "retired BNG prefix still has a PPP route",
            )
            state["retired"].append(
                {
                    key: prior[key]
                    for key in (
                        "node",
                        "ifindex",
                        "class",
                        "group",
                        "prefix",
                    )
                }
            )
        del state["rows"][sub]
        atomic_json(journal, state)

    def transfer(self, row):
        with lab_lock(wait=8), execution_budget(14):
            self.verify_fence(row, self.fixture())
            self.sql(row, "transfer")
            self.witness_sql(row, enabled=False)
            self.advance(row, "OWNER_TRANSFERRED")

    def enable(self, row):
        with lab_lock(wait=8), execution_budget(14):
            self.witness_sql(row, enabled=False)
            fixture = self.fixture()
            self.verify_fence(row, fixture)
            node = row["new"]
            wanted = dict(fixture.book["bngs"][node]["interfaces"])
            for sub in row["subjects"]:
                circuit = fixture.book["subscribers"][sub]
                wanted[sub] = f"s{circuit['s_vlan']}c{circuit['c_vlan']}"
            self.configure_daemon(fixture, node, wanted)
            existing = self.discovered(fixture, node)
            require(existing <= set(wanted.values()), "unexpected discovery listeners")
            if fixture.started(node):
                for terminal in sorted(set(wanted.values()) - existing):
                    fixture.cmd(node, "pppoe", "interface", "add", terminal)
            else:
                fixture.start(node, "bng")
        poll(
            lambda: fixture.started(node)
            and self.discovered(fixture, node) == set(wanted.values()),
            "new NAS discovery readback",
            10,
        )
        with lab_lock(wait=8):
            self.advance(row, "STANDBY_ENABLED")

    def reconnect(self, row):
        with lab_lock(wait=8), execution_budget(14):
            fixture = self.fixture()
            require(
                all(fixture.listeners_ready(node) for node in fixture.book["bngs"]),
                "discovery state changed before opening admission",
            )
            self.verify_fence(row, fixture)
            self.sql(row, "open")
            self.witness_sql(row, enabled=True)
            self.advance(row, "RECONNECTING", opened=True)
        self.start_clients(row)

    def start_clients(self, row):
        for sub in row["old_sessions"]:
            with lab_lock(wait=8), execution_budget(10):
                fixture = self.fixture()
                self.witness_sql(row, enabled=True)
                if self.aaa.db.subscriber_state(sub) == "active":
                    cpe = fixture.book["subscribers"][sub]["cpe"]
                    if not fixture.started(cpe):
                        fixture.connect(sub)
        with lab_lock(wait=8):
            self.advance(row, "VERIFYING")

    def http(self, host, family, address):
        token = uuid4().hex
        endpoint = f"[{address}]" if family == 6 else address
        result = self.execute(
            self.rows[host],
            "curl",
            "--noproxy",
            "*",
            f"-{family}",
            "-gfsS",
            "--max-time",
            "3",
            f"http://{endpoint}:8080/echo/{token}",
            check=False,
            timeout=4,
        )
        if result.returncode:
            return {}
        data = json.loads(result.stdout)
        if data["id"] != token:
            raise LabError("HTTP correlation token mismatch")
        return data

    def verify_subscriber(self, fixture, sub, target, delegation):
        require(open_record(self.aaa, target) == target["class"], "new accounting missing")
        require(
            self.ipv6.installed(delegation, delegation["prefix"]),
            "live delegated-prefix route is missing",
        )
        circuit = fixture.book["subscribers"][sub]
        require(
            self.ipv6.has_address(circuit["cpe"], circuit["lan"], delegation["gateway"]),
            "CPE no longer has the delegated prefix",
        )
        deadline = self.ipv6.verify_lease(delegation)
        require(deadline > monotonic(), "kernel IPv6 grant expired")
        qos = inspect(fixture, sub, self.info["instance"], target)
        require(
            qos["state"] == "ready"
            and qos["ifindex"] == delegation["ifindex"]
            and qos["group"] == delegation["group"],
            "live PPP or QoS generation changed",
        )
        return {
            "ifindex": qos["ifindex"],
            "group": qos["group"],
            "interface": qos["interface"],
            "profile": qos["profile"],
            "down": qos["download_kbps"],
            "up": qos["upload_kbps"],
            "tc": qos["tc"]["identity"],
        }, deadline

    def evidence(self, row, sub):
        timing = row.setdefault("subscriber_phases", {}).setdefault(sub, {})
        try:
            with lab_lock(wait=2), execution_budget(12):
                fixture = self.fixture()
                self.witness_sql(row, enabled=True)
                target = live_target(fixture, sub)
                require(target and target["node"] == row["new"], "unexpected recovery NAS")
                prior = row["old_sessions"][sub]
                require(
                    target["class"] != prior["class"] and target["address"] != prior["address"],
                    "recovery retained a previous allocation or Class",
                )
                if timing.get("class") != target["class"]:
                    timing.clear()
                    timing.update({"class": target["class"], "ppp_observed": monotonic()})
                require(open_record(self.aaa, target) == target["class"], "new accounting missing")
                timing.setdefault("aaa_observed", monotonic())
                nat = self.cgn.load_grants()["current"][target["address"]]
                require(
                    nat["enabled"]
                    and nat["lease_mono"] > monotonic()
                    and nat["class"] == target["class"],
                    "IPv4 grant missing",
                )
                pd = json.loads(self.ipv6.journal(self.ipv6.cfg()).read_text())["rows"][sub]
                require(
                    pd["class"] == target["class"]
                    and pd["prefix"] != prior["prefix"]
                    and pd["grant_until"] > monotonic(),
                    "IPv6 grant missing",
                )
                live_proof, _ = self.verify_subscriber(fixture, sub, target, pd)
                timing.setdefault("pd_observed", monotonic())
                mapping = self.cgn.mapping.forward(target["address"], "tcp")
                require(mapping.bng == row["new"], "unexpected deterministic NAT owner")
                host = fixture.book["subscribers"][sub]["host"]
            service_started = monotonic()
            ipv4 = self.http(host, 4, self.cgn.plan["simulation"])
            ipv6 = self.http(host, 6, self.ipv6.plan["simulation"])
            if ipv4.get("remote_ipv4") != mapping.external_ipv4 or not ipv6:
                return None
            if ip_address(ipv6["remote_ipv6"]) not in ip_network(pd["lan"]):
                return None
            with lab_lock(wait=2), execution_budget(8):
                require(live_target(self.fixture(), sub) == target, "session changed during HTTP")
                self.witness_sql(row, enabled=True)
            now = monotonic()
            timing["http_verified"] = now
            return {
                "observed": service_started,
                "session": target["sid"],
                "class": target["class"],
                "address": target["address"],
                "prefix": pd["prefix"],
                "external": ipv4["remote_ipv4"],
                "host": host,
                "generation": live_proof,
            }
        except CHECK_ERRORS:
            return None

    def finalize(self, row):
        with lab_lock(wait=8), execution_budget(19):
            fixture = self.fixture()
            self.witness_sql(row, enabled=True)
            self.verify_fence(row, fixture)
            active = {item["subscriber"]: item for item in fixture.sessions()}
            pd = json.loads(self.ipv6.journal(self.ipv6.cfg()).read_text())
            if pd["pending"]:
                return False
            delegations = [item["prefix"] for item in pd["rows"].values() if item.get("prefix")]
            require(len(delegations) == len(set(delegations)), "duplicate delegated prefix")

            cgnat = self.cgn.load_grants()
            if cgnat["pending"]:
                return False
            grants = cgnat["current"]
            now = monotonic()
            stale, deadlines = [], []
            for sub, evidence in row["completed"].items():
                session = active.get(sub, {})
                delegation = pd["rows"].get(sub, {})
                grant = grants.get(evidence["address"], {})
                if (
                    not 0 <= now - evidence.get("observed", -FINAL_WINDOW) <= FINAL_WINDOW
                    or session.get("bng") != row["new"]
                    or session.get("session_identity") != evidence["session"]
                    or session.get("local") != evidence["address"]
                    or delegation.get("prefix") != evidence["prefix"]
                    or delegation.get("class") != evidence["class"]
                    or delegation.get("grant_until", 0) <= now
                    or grant.get("class") != evidence["class"]
                    or not grant.get("enabled")
                    or grant.get("lease_mono", 0) <= now
                ):
                    stale.append(sub)
                    continue
                try:
                    target = live_target(fixture, sub)
                    require(
                        target
                        and (target["node"], target["sid"], target["address"], target["class"])
                        == (
                            row["new"],
                            evidence["session"],
                            evidence["address"],
                            evidence["class"],
                        ),
                        "live recovery session changed",
                    )
                    proof, expires = self.verify_subscriber(fixture, sub, target, delegation)
                    require(
                        proof == evidence.get("generation"),
                        "PPP generation or QoS changed since service probe",
                    )
                    deadlines.extend((expires, grant["lease_mono"], delegation["grant_until"]))
                except CHECK_ERRORS:
                    stale.append(sub)
            if stale:
                for sub in stale:
                    del row["completed"][sub]
                save_record(self.path, row)
                return False

            self.cgn.verify_grants([grant for grant in grants.values() if grant["enabled"]])
            require(
                "SUB-006" not in active and self.aaa.db.subscriber_state("SUB-006") == "suspended",
                "suspended subscriber must remain disabled",
            )
            completed = monotonic()
            if min(deadlines) <= completed or any(
                completed - item["observed"] > FINAL_WINDOW for item in row["completed"].values()
            ):
                row["completed"].clear()
                save_record(self.path, row)
                return False
            if row.get("mode") == "worker-failure":
                timing = {
                    "worst_rto_seconds": None,
                    "rto_met": None,
                    "observed_recovery_seconds": round(completed - row["failure_observed"], 3),
                }
            else:
                # Published journals without a mode predate worker-loss recovery.
                timing = {
                    "worst_rto_seconds": None,
                    "rto_met": None,
                    "switchover": rto(row["failure_start"], completed),
                }
            self.advance(row, "RECOVERED", verified_at=completed, **timing)
            return True

    def verify(self, row):
        def ready():
            for sub in row["old_sessions"]:
                if sub not in row["completed"]:
                    evidence = self.evidence(row, sub)
                    if evidence:
                        row["completed"][sub] = evidence
                save_record(self.path, row)
            return row["completed"].keys() == row["old_sessions"].keys() and self.finalize(row)

        poll(ready, "actual dual-stack subscriber service recovery", 150)

    def run(self, row):
        handlers = {
            "FAILOVER_PENDING": self.fence,
            "PRIMARY_FENCED": self.retire,
            "OLD_STATE_RETIRED": self.transfer,
            "OWNER_TRANSFERRED": self.enable,
            "STANDBY_ENABLED": self.reconnect,
            "RECONNECTING": self.start_clients,
            "VERIFYING": self.verify,
        }
        try:
            while row["stage"] != "RECOVERED":
                handlers[row["stage"]](row)
        except (*CHECK_ERRORS, KeyboardInterrupt):
            row["failure"] = (
                "RECOVERY_REQUIRED"
                if row["opened"] or row["stage"] == "FAILOVER_PENDING"
                else "FAILED_FENCED"
            )
            save_record(self.path, row)
            raise
        return load_record(self.path)
