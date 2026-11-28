"""Opt-in Stage 05 acceptance against a disposable owned lab."""

import json
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from tempfile import mkdtemp

from automation.ipam.validate import load_inventory
from automation.lab_namespace import namespace_run
from automation.pppoe import poll, require, wait_session
from automation.pppoe_evidence import (
    after_pads,
    collect,
    discover,
    negative,
    verify_discovery,
    verify_negotiation,
    wrong_circuit,
)
from automation.render_access import make_access_plan
from automation.subscriber_manager.cli import provision_sql
from automation.subscriber_manager.database import copy_parameters, private_key
from automation.subscriber_manager.dynamic import (
    current_rate,
    live_target,
    open_record,
    send,
    shaper,
    verify_stop,
)


def subscribers_by_status(aaa, fixture):
    active, suspended = [], []
    for sub in fixture.book["subscribers"]:
        status = aaa.db.subscriber_state(sub)
        require(status in {"active", "suspended"}, f"missing SQL subscriber status for {sub}")
        (active if status == "active" else suspended).append(sub)
    return active, suspended


def request(aaa, circuit, **overrides):
    account, nas, address, terminal, mac, *_ = circuit
    fields = {
        "User-Name": account,
        "Service-Type": "Authenticate-Only",
        "NAS-Identifier": nas,
        "NAS-IP-Address": address,
        "Called-Station-Id": terminal,
        "Calling-Station-Id": mac,
        "Acct-Session-Id": private_key()[:16],
        "Message-Authenticator": "0x00",
        "CHAP-Password": aaa.db.credential(account),
    }
    fields.update(overrides)
    return {key: value for key, value in fields.items() if value is not None}


def accepted(aaa, node, fields, expected):
    reply = aaa.auth_request(node, fields, inspect_reply=expected)
    code = "Access-Accept" if expected else "Access-Reject"
    require(code in reply.stdout, f"{node}: expected a verified {code}")
    return reply.stdout


def negative_ports(aaa, fixture, sub):
    node = fixture.book["subscribers"][sub]["cpe"]

    def counters():
        text = aaa.exec(node, "nft", "-j", "list", "chain", "inet", "isp_aaa_access", "guard")
        return [
            expr["counter"]["packets"]
            for item in json.loads(text.stdout)["nftables"]
            for expr in item.get("rule", {}).get("expr", [])
            if "counter" in expr
        ]

    before = counters()
    require(len(before) == 3, "missing subscriber management-port guards")
    program = (
        "import socket,sys\n"
        "s=socket.socket();s.settimeout(2)\n"
        "try: s.connect((sys.argv[1],5432))\n"
        "except OSError: pass\n"
        "else: raise RuntimeError('database port accepted subscriber connection')\n"
        "u=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
        "u.sendto(b'guard-canary',(sys.argv[2],1812))\n"
        "u.sendto(b'guard-canary',(sys.argv[3],3799))\n"
    )
    namespace_run(
        aaa.rows[node],
        sys.executable,
        "-c",
        program,
        aaa.hosts["db-01"],
        aaa.hosts["aaa-01"],
        aaa.hosts[aaa.bngs[0]],
    )
    require(
        all(after > old for after, old in zip(counters(), before, strict=True)),
        "each unauthorized management probe must hit its expected drop counter",
    )


@contextmanager
def temporary_account(aaa, original, replacement):
    binding = copy_parameters("binding", "original text, username text", [(original, replacement)])
    aaa.db.psql(
        binding + "DELETE FROM radius_fixture_circuits WHERE expires_at <= now(); "
        "INSERT INTO radius_fixture_circuits (username, original, expires_at) "
        "SELECT username, original, clock_timestamp() + interval '3 minutes' FROM binding;"
    )
    try:
        yield
    finally:
        aaa.db.psql(
            binding + "DELETE FROM radius_fixture_circuits c USING binding b "
            "WHERE (c.username, c.original) = (b.username, b.original);"
        )


def auth_cases(aaa, fixture, directory, sub):
    node = fixture.book["subscribers"][sub]["home"]
    circuit = next(row for row in aaa.plan["circuits"] if row[0] == sub)
    fields = request(aaa, circuit)
    response = accepted(aaa, node, fields, True)
    require(
        f'Filter-Id = "{current_rate(aaa.db, sub)}"' in response,
        "missing verified diagnostic profile",
    )
    wrong_nas = request(
        aaa, circuit, **{"NAS-Identifier": "isp-bng-02" if node == "bng-01" else "isp-bng-01"}
    )
    for case in (
        request(aaa, circuit, **{"CHAP-Password": private_key()}),
        request(aaa, circuit, **{"User-Name": "SUB-000"}),
        request(aaa, circuit, **{"Called-Station-Id": None}),
        wrong_nas,
    ):
        accepted(aaa, node, case, False)
    for foreign in (name for name in aaa.bngs if name != node):
        wrong_source = request(
            aaa,
            circuit,
            **{"NAS-Identifier": f"isp-{foreign}", "NAS-IP-Address": aaa.hosts[foreign]},
        )
        accepted(aaa, foreign, wrong_source, False)
    for account in ("SUB-007", "SUB-008"):
        with temporary_account(aaa, sub, account):
            context = [account, *circuit[1:]]
            if account == "SUB-008":
                accepted(aaa, node, request(aaa, context), True)
            case = request(aaa, context)
            if account == "SUB-008":
                case["CHAP-Password"] = private_key()
            accepted(aaa, node, case, False)

    reply = aaa.auth_request(node, request(aaa, circuit), wrong_secret=True)
    require(
        "no reply" in (reply.stdout + reply.stderr).lower(),
        "wrong shared secret did not result in a verified discard",
    )
    negative_ports(aaa, fixture, sub)
    wrong_circuit(directory / "wrong-terminal", fixture, sub)


def unavailable_cases(aaa, fixture, sub, directory):
    fixture.disconnect(sub)
    node = fixture.book["subscribers"][sub]["home"]
    circuit = next(row for row in aaa.plan["circuits"] if row[0] == sub)
    fields = request(aaa, circuit)
    row = fixture.book["subscribers"][sub]
    point = row["cpe"], row["wan"]
    for stop, start, expect_reject in (
        (aaa.stop_db, aaa.start_db, True),
        (aaa.stop_radius, aaa.start_radius, False),
    ):
        stop()
        try:
            result = aaa.auth_request(node, fields)
            require("Access-Accept" not in result.stdout, "AAA admitted during dependency failure")
            if expect_reject:
                require("Access-Reject" in result.stdout, "SQL outage rejection not observed")
            else:
                require(
                    "no reply" in (result.stdout + result.stderr).lower(),
                    "FreeRADIUS outage did not discard request",
                )
            with collect(
                directory / ("aaa-sql-outage" if expect_reject else "aaa-radius-outage"),
                fixture,
                [point],
                seconds=36,
            ) as captured:
                nonce = fixture.connect(sub, once=True, expected=False, refresh=False)
                poll(
                    lambda: fixture.exec(
                        point[0], "test", "-f", "/run/isp-pppoe/exit", check=False
                    ).returncode
                    == 0,
                    "bounded PPP failure during AAA outage",
                    30,
                )
                require(
                    live_target(fixture, sub) is None and fixture.disconnected(sub),
                    "PPP acquired authorization or forwarding during outage",
                )
            events = captured[point]
            context = verify_discovery(events, row["mac"], fixture.book["bngs"][node]["ac"], nonce)
            verify_negotiation(
                after_pads(events, context), row["mac"], context[1], context[2], reject=True
            )
        finally:
            start()
            fixture.disconnect(sub)


def start_session(aaa, fixture, sub):
    fixture.disconnect(sub)
    fixture.connect(sub, once=True)
    wait_session(fixture, sub)
    target = live_target(fixture, sub)
    token = poll(lambda: open_record(aaa, target), "an authenticated Accounting-Start", 15)
    return target, token


def row_by_token(aaa, token):
    binds = copy_parameters("target", "token text", [(token,)])
    return json.loads(
        aaa.db.psql(
            binds + "SELECT row_to_json(s) FROM (SELECT a.* FROM radacct a JOIN target "
            "ON acctuniqueid = token) s;",
            "isp_provision",
        )
    )


def account_cases(aaa, fixture, sub):
    target, token = start_session(aaa, fixture, sub)
    start = row_by_token(aaa, token)
    require(
        start["acctstarttime"]
        and start["acctstarttime"].endswith("+00:00")
        and start["acctsessionid"] == target["sid"]
        and start["acctstoptime"] is None
        and start["framedipaddress"].split("/")[0] == target["address"],
        "Accounting-Start lacks UTC session/interface correlation",
    )
    circuit = fixture.book["subscribers"][sub]
    peer = fixture.book["bngs"][target["node"]]["peer"]
    fixture.exec(circuit["host"], "ping", "-4", "-c", "4", "-W", "1", peer)
    updated = poll(
        lambda: (
            current
            if (current := row_by_token(aaa, token))["acctupdatetime"] > start["acctupdatetime"]
            else None
        ),
        "Accounting Interim-Update",
        80,
    )
    require(
        updated["acctinputoctets"] > start["acctinputoctets"]
        and updated["acctoutputoctets"] > start["acctoutputoctets"],
        "accounting octets did not reflect bidirectional peer traffic",
    )
    fixture.disconnect(sub)
    verify_stop(aaa, fixture, target, token)
    require(row_by_token(aaa, token)["acctterminatecause"], "missing Accounting-Stop cause")


def persistence_cases(aaa, fixture, sub):
    target, token = start_session(aaa, fixture, sub)
    fixture.disconnect(sub)
    verify_stop(aaa, fixture, target, token)
    before = row_by_token(aaa, token)
    credential = aaa.db.credential(sub)
    before_state = aaa.db.subscriber(sub)
    plan = before_state["profile"]
    alternate = "standard" if plan != "standard" else "basic"
    aaa.db.psql(provision_sql("plan", sub, "acceptance", alternate), "isp_provision")
    try:
        aaa.stop_radius()
        aaa.stop_db()
        aaa.start_db()
        aaa.db.migrate()
        aaa.db.seed(aaa.plan)
        require(
            row_by_token(aaa, token) == before and aaa.db.credential(sub) == credential,
            "restart or seed changed accounting or a credential",
        )
        current = aaa.db.subscriber(sub)["profile"]
        require(
            aaa.db.schema_ready() and current == alternate,
            "migration or seed replaced the provisioned profile",
        )
        aaa.start_radius()
        aaa.check_authentication()
        negative_ports(aaa, fixture, sub)
    finally:
        aaa.db.psql(provision_sql("plan", sub, "acceptance", plan), "isp_provision")


def dynamic_cases(aaa, fixture, directory, sub):
    target, token = start_session(aaa, fixture, sub)
    original = shaper(fixture, target)
    before_state = aaa.db.subscriber(sub)
    plan = before_state["profile"]
    alternate = "standard" if plan != "standard" else "basic"
    try:
        unknown = {**target, "sid": private_key()[:16]}
        require(send(aaa, unknown, "disconnect") == "Disconnect-NAK", "missing unknown-session NAK")
        require(send(aaa, unknown, "coa", original) == "CoA-NAK", "missing unknown-session CoA NAK")
        for timestamp in (int(time.time()) - 60, int(time.time()) + 60):
            require(
                send(aaa, target, "coa", original, timestamp=timestamp) == "CoA-NAK",
                "out-of-window CoA did not receive NAK",
            )
        for invalid in (
            {**target, "class": private_key()[:32]},
            {**target, "subscriber": "SUB-000"},
        ):
            require(
                send(aaa, invalid, "disconnect") == "Disconnect-NAK",
                "wrong Class or username did not receive NAK",
            )
        wrong_nas = "isp-bng-02" if target["node"] == "bng-01" else "isp-bng-01"
        require(
            send(aaa, target, "disconnect", nas_override=wrong_nas) == "Disconnect-NAK",
            "wrong NAS identifier did not receive NAK",
        )
        require(
            send(aaa, target, "disconnect", source=target["node"]) == "TIMEOUT",
            "non-AAA source was not discarded",
        )
        require(
            send(aaa, target, "disconnect", wrong_secret=True) == "TIMEOUT",
            "incorrect Dynamic Authorization secret was not discarded",
        )
        aaa.db.psql(provision_sql("plan", sub, "acceptance", alternate), "isp_provision")
        rate = current_rate(aaa.db, sub)
        require(send(aaa, target, "coa", rate) == "CoA-ACK", "CoA not verified")
        poll(lambda: shaper(fixture, target) == rate, "changed BNG shaper state", 10)
        require(original != rate, "CoA test selected current shaper rate")
        fixture.exec(
            fixture.book["subscribers"][sub]["host"],
            "ping",
            "-4",
            "-c",
            "2",
            "-W",
            "1",
            fixture.book["bngs"][target["node"]]["peer"],
        )
        aaa.db.psql(provision_sql("suspend", sub, "acceptance"), "isp_provision")
        require(send(aaa, target, "disconnect") == "Disconnect-ACK", "Disconnect not verified")
        verify_stop(aaa, fixture, target, token)
        negative(directory / "aaa-suspended-reconnect", fixture, sub, "suspended")
    finally:
        restore = "activate" if before_state["status"] == "active" else "suspend"
        aaa.db.psql(provision_sql(restore, sub, "acceptance"), "isp_provision")
        aaa.db.psql(provision_sql("plan", sub, "acceptance", plan), "isp_provision")


def acceptance(aaa, suite, fixture):
    case_groups = {"radius": ("A01", "A02", "A04"), "accounting": ("A03",), "dynamic": ("A05",)}
    results = dict.fromkeys(("A01", "A02", "A03", "A04", "A05"), "NOT RUN")
    case = case_groups[suite][0]
    directory = Path(mkdtemp(prefix=f"aaa-{suite}-evidence-", dir=aaa.path))
    report = directory / "results.json"
    try:
        active, suspended = subscribers_by_status(aaa, fixture)
        require(active, "no active SQL subscribers in this profile")
        if suite == "radius":
            aaa.check_authentication()
            access = make_access_plan(aaa.profile, load_inventory(aaa.path / "inventory.json"))
            for sub in active:
                discover(directory / f"pppoe-{sub}", fixture, access, sub)
                target = live_target(fixture, sub)
                require(target is not None, "missing active NAS evidence")
                poll(lambda target=target: open_record(aaa, target), "SQL session correlation", 15)
                require(
                    shaper(fixture, target) == current_rate(aaa.db, sub),
                    "PPP subscriber profile did not reach the NAS",
                )
                fixture.disconnect(sub)
            results["A01"] = "PASS"
            case = "A02"
            for sub in suspended:
                negative(directory / f"suspended-{sub}", fixture, sub, "suspended")
            by_nas = {fixture.book["subscribers"][sub]["home"]: sub for sub in active}
            for node, sub in by_nas.items():
                nas_directory = directory / node
                nas_directory.mkdir(mode=0o700)
                auth_cases(aaa, fixture, nas_directory, sub)
                unavailable_cases(aaa, fixture, sub, nas_directory)
            results["A02"] = "PASS"
            case = "A04"
            for sub in by_nas.values():
                persistence_cases(aaa, fixture, sub)
        elif suite == "accounting":
            for sub in active:
                account_cases(aaa, fixture, sub)
        else:
            for sub in active:
                sub_directory = directory / sub
                sub_directory.mkdir(mode=0o700)
                dynamic_cases(aaa, fixture, sub_directory, sub)
        results[case] = "PASS"
    except Exception:
        results[case] = "FAIL"
        raise
    finally:
        report.write_text(json.dumps(results, indent=2) + "\n")
        print(json.dumps(results, indent=2))
