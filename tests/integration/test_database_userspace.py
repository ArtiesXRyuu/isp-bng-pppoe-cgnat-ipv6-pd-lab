"""Opt-in SQL integration on an unprivileged, temporary PostgreSQL 16 server."""

import os

import pytest

from automation.ipam.validate import load_inventory
from automation.render_radius import aaa_plan
from automation.subscriber_manager.cli import provision_sql
from automation.subscriber_manager.database import (
    migration_sql,
    migrations,
    seed_sql,
)

PG_BIN = os.getenv("ISP_AAA_TEST_PG_BIN")
pytestmark = pytest.mark.skipif(PG_BIN is None, reason="requires explicit userspace PostgreSQL")


@pytest.fixture
def sql(pg_cluster):
    with pg_cluster() as cluster:
        yield cluster.sql


def test_migration_seed_policy_accounting_and_grants(sql):
    records = migrations()
    migration = migration_sql(records)
    book = aaa_plan("full", load_inventory())
    sql(migration, role="isp_owner")
    sql(migration, role="isp_owner")
    sql(seed_sql(book), role="isp_owner")
    credential = "SELECT value FROM radcheck WHERE username='SUB-001';"
    original = sql(credential, role="isp_owner")
    sql(provision_sql("plan", "SUB-001", "userspace-test", "premium"), role="isp_provision")
    sql(seed_sql(book), role="isp_owner")
    assert sql(credential, role="isp_owner") == original
    assert sql("SELECT count(*) FROM provisioning_events;", role="isp_owner") == "1"
    for role in ("isp_provision", "isp_report"):
        assert sql(credential, role=role, allow_failed=True) != 0
    assert sql("DELETE FROM subscribers;", role="isp_radius", allow_failed=True) != 0

    _, nas, ip, terminal, mac, local, _ = book["circuits"][0]
    principal = f"'SUB-001','{ip}','{nas}','{ip}','{terminal}','{mac}'"
    query = f"SELECT rate FROM radius_authorized({principal});"
    assert sql(query, role="isp_radius") == "250000/50000"
    assert sql(query.replace(terminal, "s2001c102"), role="isp_radius") == ""
    assert sql(query.replace(nas, "isp-bng-02"), role="isp_radius") == ""
    policy = sql(
        f"SELECT version || ':' || rate FROM radius_policy({principal});", role="isp_radius"
    )
    statement = f"SELECT radius_admit_checked({principal},'fedcba01','{policy}');"
    admitted = sql(statement, role="isp_radius")
    token, rate = admitted.split(":")
    assert rate == "250000/50000"
    assert sql(statement, role="isp_radius") == admitted
    start = sql("SELECT date_trunc('second', clock_timestamp() - interval '60 seconds');")
    sql(
        f"UPDATE radius_admissions SET accepted_at = '{start}' WHERE token = '{token}';",
        role="isp_owner",
    )

    def account(event, address=local, seconds=0, octets=0):
        return sql(
            f"SELECT radius_account('{event}','{token}','SUB-001','{ip}','{nas}',"
            f"'{terminal}','{mac}','fedcba01','{address}','{start}'::timestamptz"
            f"+interval '{seconds} seconds',{seconds if event != 'Start' else 0},"
            f"{octets},{octets},'User-Request','ppp0');",
            role="isp_radius",
        )

    assert account("Start", address="100.64.0.1") == "0"
    assert account("Start") == account("Start") == "1"
    assert account("Interim-Update", address="100.64.0.11", seconds=5) == "0"
    assert account("Interim-Update", seconds=20, octets=2**32 + 100) == "1"
    assert account("Stop", seconds=-1) == "0"
    assert account("Stop", seconds=25, octets=2**32 + 200) == "1"
    assert account("Interim-Update", seconds=15, octets=2**32 + 999) == "1"
    assert account("Stop", seconds=35, octets=2**32 + 300) == "0"
    assert account("Stop", seconds=25, octets=2**32 + 200) == "1"
    assert account("Start", seconds=26) == "0"
    assert (
        sql(
            "SELECT count(*), max(acctinputoctets), "
            "bool_and(acctstoptime IS NOT NULL) FROM radacct;",
            role="isp_provision",
        )
        == f"1|{2**32 + 200}|t"
    )
    lookup = f"SELECT result FROM lookup_ipv4_allocation('{local}', '{{}}');"
    assert sql(lookup.format(start), role="isp_report") == "unique-verified-match"
    assert sql(lookup.format("2000-01-01"), role="isp_report") == "no-match"

    from datetime import timedelta
    from types import SimpleNamespace

    from automation.nat_trace import lookup as trace_lookup
    from automation.nat_trace import utc_timestamp

    database = SimpleNamespace(psql=lambda statement, role: sql(statement, role=role))
    event = utc_timestamp(start)
    tolerance = timedelta(seconds=2)
    assert trace_lookup(database, local, event + timedelta(seconds=10), tolerance) == {
        "result": "unique-verified-match",
        "username": "SUB-001",
        "class": token,
        "candidates": 1,
    }
    assert trace_lookup(database, local, event, tolerance) == {"result": "incomplete-evidence"}
    assert trace_lookup(database, local, event + timedelta(seconds=25), tolerance) == {
        "result": "incomplete-evidence",
    }

    name, _, source = records[1]
    corrupted = [records[0], (name, "0" * 64, source), *records[2:]]
    assert sql(migration_sql(corrupted), role="isp_owner", allow_failed=True) != 0
    failed = [*records, ("999_test", "1" * 64, "CREATE TABLE doomed (id int); SELECT 1/0;")]
    assert sql(migration_sql(failed), role="isp_owner", allow_failed=True) != 0
    assert sql("SELECT to_regclass('doomed') IS NULL;", role="isp_owner") == "t"


def test_concurrent_policy_and_durable_operations(sql):
    from concurrent.futures import ThreadPoolExecutor

    from automation.subscriber_manager.database import private_key

    sql(migration_sql(migrations()), role="isp_owner")
    book = aaa_plan("full", load_inventory())
    sql(seed_sql(book), role="isp_owner")
    _, nas, ip, terminal, mac, *_ = book["circuits"][0]
    principal = f"'SUB-001','{ip}','{nas}','{ip}','{terminal}','{mac}'"
    policy = f"SELECT version || ':' || rate FROM radius_policy({principal});"
    snapshot = sql(policy, role="isp_radius")
    credential = private_key()
    mutations = [
        provision_sql("plan", "SUB-001", "operator-one", "premium"),
        provision_sql("reset-password", "SUB-001", "operator-two", credential=credential),
    ]
    with ThreadPoolExecutor(2) as pool:
        list(pool.map(lambda query: sql(query, role="isp_provision"), mutations))
    assert (
        sql(f"SELECT radius_admit_checked({principal},'a012','{snapshot}');", role="isp_radius")
        == ""
    )
    latest = sql(policy, role="isp_radius")
    assert latest.endswith(":250000/50000")
    assert (
        sql(f"SELECT radius_admit_checked({principal},'a012','{latest}', true);", role="isp_radius")
        == "diagnostic:250000/50000"
    )
    assert sql("SELECT count(*) FROM radius_admissions;") == "0"
    assert sql("SELECT count(*) FROM provisioning_events;") == "2"
    state = "SELECT kind, state FROM subscriber_runtime_actions ORDER BY kind;"
    assert sql(state, role="isp_report") == "credential-refresh|pending"
    sql(provision_sql("suspend", "SUB-001", "operator-one"), role="isp_provision")
    assert sql(state, role="isp_report") == "credential-refresh|pending\ndisconnect|pending"
    assert (
        sql(f"SELECT radius_admit_checked({principal},'a012','{latest}');", role="isp_radius") == ""
    )
    assert (
        sql(
            provision_sql("activate", "SUB-099", "operator-one"),
            role="isp_provision",
            allow_failed=True,
        )
        != 0
    )
    assert (
        sql(
            provision_sql("add", "SUB-001", "operator-one", "basic", private_key()),
            role="isp_provision",
            allow_failed=True,
        )
        != 0
    )
    assert sql("SELECT count(*) FROM provisioning_events;") == "3"
    assert sql("SELECT value FROM radcheck WHERE username='SUB-001';") == credential
    sql(provision_sql("activate", "SUB-001", "operator-one"), role="isp_provision")
    assert sql(state, role="isp_report") == "credential-refresh|pending\ndisconnect|cancelled"

    latest = sql(policy, role="isp_radius")
    sql(
        "UPDATE subscriber_circuits SET terminal='s2001c103' WHERE username='SUB-001';",
        allow_failed=True,
    )  # Existing terminal ownership remains exclusive.
    assert sql(policy, role="isp_radius") == latest
    sql("DELETE FROM subscriber_circuits WHERE username='SUB-001';")
    assert (
        sql(f"SELECT radius_admit_checked({principal},'a012','{latest}');", role="isp_radius") == ""
    )


def test_ipv4_reuse_overlap_and_missing_values(sql):
    sql(migration_sql(migrations()), role="isp_owner")
    book = aaa_plan("smoke", load_inventory())
    sql(seed_sql(book), role="isp_owner")
    start = sql("SELECT date_trunc('second', clock_timestamp() - interval '180 seconds');")

    def time_at(seconds):
        return f"'{start}'::timestamptz + interval '{seconds} seconds'"

    address = book["circuits"][0][5]

    def session(index, sid, admitted):
        account, nas, source, terminal, mac, *_ = book["circuits"][index]
        context = f"'{account}','{source}','{nas}','{source}','{terminal}','{mac}'"
        policy = sql(f"SELECT version || ':' || rate FROM radius_policy({context});")
        token = sql(f"SELECT radius_admit_checked({context},'{sid}','{policy}');").split(":")[0]
        sql(f"UPDATE radius_admissions SET accepted_at={time_at(admitted)} WHERE token='{token}';")

        def record(kind, seconds, duration=0, *, dynamic_address=address, counter=100):
            return sql(
                f"SELECT radius_account({kind},'{token}','{account}','{source}','{nas}',"
                f"'{terminal}','{mac}','{sid}',{dynamic_address},"
                f"{time_at(seconds) if seconds is not None else 'NULL'},"
                f"{duration},{counter},{counter},'User-Request','ppp1');",
                role="isp_radius",
            )

        return record

    def lookup(seconds):
        return sql(
            f"SELECT result FROM lookup_ipv4_allocation('{address}', {time_at(seconds)});",
            role="isp_report",
        )

    quoted_address = f"'{address}'"
    one = session(0, "1a01", 0)
    assert one("'Start'", 5, dynamic_address=quoted_address) == "1"
    assert one("NULL", 6, dynamic_address=quoted_address) == "0"
    assert one("'Interim-Update'", None, dynamic_address=quoted_address) == "0"
    assert one("'Interim-Update'", 500, dynamic_address=quoted_address) == "0"
    assert one("'Interim-Update'", 10, dynamic_address="NULL") == "0"
    assert lookup(10) == "incomplete-interval"
    two = session(1, "1a02", 15)
    assert two("'Start'", 20, dynamic_address=quoted_address) == "1"
    assert lookup(25) == "conflicting-allocation"
    assert one("'Stop'", 30, 25, dynamic_address=quoted_address) == "1"
    assert two("'Stop'", 45, 25, dynamic_address=quoted_address) == "1"
    assert lookup(25) == "ambiguous-match"
    assert lookup(35) == "unique-verified-match"
    assert lookup(46) == "no-match"

    three = session(0, "1a03", 50)
    assert three("'Stop'", 70, 15, dynamic_address=quoted_address) == "1"
    assert lookup(60) == "incomplete-interval"
    assert three("'Start'", 71, dynamic_address=quoted_address) == "0"
    assert three("'Start'", 55, dynamic_address=quoted_address) == "1"
    assert lookup(60) == "unique-verified-match"


def test_forward_upgrade_preserves_historical_accounting(sql):
    records = migrations()
    book = aaa_plan("smoke", load_inventory())
    sql(migration_sql(records[:2]), role="isp_owner")
    sql(seed_sql(book), role="isp_owner")
    user, nas, source, terminal, station, address, _ = book["circuits"][0]
    principal = f"'{user}','{source}','{nas}','{source}','{terminal}','{station}'"
    token = sql(f"SELECT radius_admit({principal}, 'd00d');", role="isp_radius")
    acct = f"'{token}','{user}','{source}','{nas}','{terminal}','{station}','d00d','{address}'"
    stamp = sql("SELECT date_trunc('second', now());")
    assert (
        sql(
            f"SELECT radius_account('Start',{acct},'{stamp}',0,0,0,'','ppp1');",
            role="isp_radius",
        )
        == "1"
    )
    assert (
        sql(
            f"SELECT radius_account('Stop',{acct},'{stamp}'::timestamptz "
            "+ interval '2 seconds',2,20,30,'User-Request','ppp1');",
            role="isp_radius",
        )
        == "1"
    )
    before = sql("SELECT acctuniqueid, acctstarttime, acctstoptime, acctinputoctets FROM radacct;")
    sql(migration_sql(records), role="isp_owner")
    sql(migration_sql(records), role="isp_owner")
    assert (
        sql("SELECT acctuniqueid, acctstarttime, acctstoptime, acctinputoctets FROM radacct;")
        == before
    )
    assert (
        sql(
            f"SELECT result FROM lookup_ipv4_allocation('{address}', '{stamp}');", role="isp_report"
        )
        == "incomplete-interval"
    )
    assert (
        sql(f"SELECT radius_admit({principal}, 'd00d');", role="isp_radius", allow_failed=True) != 0
    )


def test_prefix_evidence_is_distinct_from_accounting_start(sql):
    from concurrent.futures import ThreadPoolExecutor
    from datetime import datetime, timedelta
    from types import SimpleNamespace

    from automation.ipv6_accounting import lookup, observe, retire

    sql(migration_sql(migrations()), role="isp_owner")
    plan = aaa_plan("smoke", load_inventory())
    sql(seed_sql(plan), role="isp_owner")
    user, nas, nas_ip, terminal, station, address, _ = plan["circuits"][0]
    context = f"'{user}','{nas_ip}','{nas}','{nas_ip}','{terminal}','{station}'"
    policy = sql(f"SELECT version || ':' || rate FROM radius_policy({context});")
    sid = "dd0110"
    token = sql(f"SELECT radius_admit_checked({context},'{sid}','{policy}');").split(":")[0]
    started = sql("SELECT date_trunc('second', clock_timestamp() - interval '30 seconds');")
    start = datetime.fromisoformat(started).timestamp()
    sql(f"UPDATE radius_admissions SET accepted_at = '{started}' WHERE token = '{token}';")
    acct = f"'{token}','{user}','{nas_ip}','{nas}','{terminal}','{station}','{sid}','{address}'"
    assert (
        sql(
            f"SELECT radius_account('Start',{acct},'{started}',0,0,0,'','ppp1');",
            role="isp_radius",
        )
        == "1"
    )
    db = SimpleNamespace(psql=lambda statement, role: sql(statement, role=role))
    scope, deployment = "a" * 32, "b" * 32
    row = {
        "lease_id": "c" * 32,
        "subscriber": user,
        "class": token,
        "node": "bng-01",
        "sid": sid,
        "terminal": terminal,
        "station": station,
        "prefix": "2001:db8:1000::/56",
        "duid": "0004" + "d" * 32,
        "server": "0003001b0000000000000001",
        "ifindex": 8,
        "iaid": 1,
        "group": 0x40000001,
    }
    timing = {
        "observed": start + 5,
        "activated": start + 8,
        "route": start + 7,
        "confirmed": start + 15,
        "preferred": start + 120,
        "valid": start + 240,
    }

    def result(seconds, uncertainty=0):
        instant = datetime.fromisoformat(started)
        return lookup(db, scope, row["prefix"], instant + timedelta(seconds=seconds), uncertainty)

    first = {**timing, "confirmed": timing["activated"]}
    proof = {
        "segment": "e" * 32,
        "starts_at": start + 8,
        "stops_at": start + 15,
        "grant_until": start + 24,
    }

    assert result(10)["result"] == "no-match"
    assert not observe(db, scope, deployment, {**row, "class": "wrong"}, timing)
    assert observe(db, scope, deployment, row, first)
    with ThreadPoolExecutor(max_workers=2) as tasks:
        duplicate = tasks.map(
            lambda _: observe(db, scope, deployment, row, timing, proof), range(2)
        )
        assert list(duplicate) == [True, True]
    assert sql("SELECT count(*) FROM ipv6_pd_coverage;") == "1"
    assert not observe(db, scope, deployment, row, first)
    for change in (
        {"prefix": "2001:db8:1000:100::/56"},
        {"class": "different"},
        {"subscriber": "SUB-002"},
        {"sid": "dd0111"},
    ):
        assert not observe(
            db, scope, deployment, {**row, **change}, {**timing, "confirmed": start + 16}
        )
    for change in (
        {"prefix": "2001:db8:1000:8000::/56"},
        {"duid": None},
    ):
        bad = {**row, **change, "lease_id": "f" * 32}
        invalid = SimpleNamespace(
            psql=lambda statement, role: sql(statement, role=role, allow_failed=True)
        )
        assert not observe(invalid, scope, deployment, bad, timing)
    invalid = SimpleNamespace(
        psql=lambda statement, role: sql(statement, role=role, allow_failed=True)
    )
    assert not observe(
        invalid, scope, deployment, {**row, "lease_id": "f" * 32}, {**timing, "route": start + 4}
    )
    assert sql("UPDATE ipv6_pd_evidence SET iaid=1;", role="isp_provision", allow_failed=True) != 0
    assert sql("SELECT observe_ipv6_pd('{}');", role="isp_report", allow_failed=True) != 0

    # A fresh observation after a lapse cannot bridge the previous grant timeout.
    assert observe(db, scope, deployment, row, {**timing, "confirmed": start + 24})
    assert result(20)["result"] == "incomplete-interval"
    assert observe(db, scope, deployment, {**row, "lease_id": "f" * 32}, timing)
    assert result(10)["result"] == "conflicting-allocation"
    retire(db, "f" * 32, start + 6)

    assert result(6)["result"] == "incomplete-interval"
    assert result(8)["result"] == "incomplete-interval"
    assert (
        sql(
            f"SELECT radius_account('Stop',{acct},'{started}'::timestamptz "
            "+ interval '25 seconds',25,20,30,'User-Request','ppp1');",
            role="isp_radius",
        )
        == "1"
    )
    assert result(7)["result"] == "incomplete-interval"
    assert result(8) == {
        "result": "unique-verified-match",
        "username": user,
        "class": token,
        "candidates": 1,
    }
    assert result(9, 1)["result"] == "unique-verified-match"
    assert result(14, 1)["result"] == "incomplete-interval"
    assert result(15)["result"] == "incomplete-interval"
    assert sql("SELECT * FROM ipv6_pd_evidence;", role="isp_report", allow_failed=True) != 0
    retire(db, row["lease_id"], start + 12)
    assert not observe(db, scope, deployment, row, {**timing, "confirmed": start + 27})
    assert result(11)["result"] == "unique-verified-match"
    assert result(12)["result"] == "no-match"


def test_benchmark_intent_survives_process_loss_and_respects_concurrent_policy(sql):
    import json
    from uuid import uuid4

    sql(migration_sql(migrations()), role="isp_owner")
    sql(seed_sql(aaa_plan("smoke", load_inventory())), role="isp_owner")

    def policy():
        return json.loads(sql("SELECT benchmark_policy('SUB-001');", role="isp_provision"))

    def switch(operation, revision, restore, **options):
        return sql(
            f"SELECT benchmark_transition('{operation}','SUB-001','basic','standard',"
            f"'{revision}','userspace-test',{str(restore).lower()});",
            role="isp_provision",
            **options,
        )

    initial = policy()
    operation = uuid4()
    applied = json.loads(switch(operation, initial["revision"], False))
    assert applied["profile"] == "standard" and applied["revision"] != initial["revision"]
    assert applied == json.loads(switch(operation, initial["revision"], False))
    # Separate psql calls resolve the committed temporary change even if the client was killed.
    restored = json.loads(switch(operation, initial["revision"], True))
    assert restored["profile"] == "basic" and restored["revision"] != applied["revision"]
    assert restored == json.loads(switch(operation, initial["revision"], True))
    assert sql("SELECT count(*) FROM provisioning_events;", role="isp_owner") == "2"
    assert json.loads(switch(uuid4(), restored["revision"], True)) == restored
    another = uuid4()
    switch(another, restored["revision"], False)
    sql(provision_sql("plan", "SUB-001", "other-provisioner", "premium"), role="isp_provision")
    assert switch(another, restored["revision"], True, allow_failed=True) != 0
    assert policy()["profile"] == "premium"
    assert (
        sql("SELECT * FROM benchmark_plan_operations;", role="isp_report", allow_failed=True) != 0
    )


def test_resilience_concurrent_admission_and_retired_class(sql):
    from concurrent.futures import ThreadPoolExecutor
    from uuid import uuid4

    book = aaa_plan("full", load_inventory())
    sql(migration_sql(migrations()), role="isp_owner")
    sql(seed_sql(book), role="isp_owner")
    sub, primary, primary_ip, terminal, station, first, _ = book["circuits"][0]
    _, secondary, secondary_ip, *_ = book["circuits"][3]
    sql(
        "INSERT INTO nas_circuits VALUES "
        f"('{secondary}','{secondary_ip}','{terminal}','{station}','100.64.0.138','100.64.0.247');",
        role="isp_owner",
    )
    old = f"'{sub}','{primary_ip}','{primary}','{primary_ip}','{terminal}','{station}'"
    new = f"'{sub}','{secondary_ip}','{secondary}','{secondary_ip}','{terminal}','{station}'"

    def policy(principal):
        return sql(
            f"SELECT version || ':' || rate FROM radius_policy({principal});", role="isp_radius"
        )

    def admit(principal, sid, snapshot):
        return sql(
            f"SELECT radius_admit_checked({principal},'{sid}','{snapshot}');", role="isp_radius"
        )

    allow = policy(old)
    assert allow and not policy(new)
    previous = admit(old, "0a", allow).split(":")[0]

    instance, operation, fence, transferred = (str(uuid4()) for _ in range(4))

    def statement(phase, prior, epoch, nas, subjects=f"ARRAY['{sub}']"):
        previous_epoch = f"'{prior}'" if prior else "NULL"
        return (
            f"SELECT resilience_transition('{instance}','{operation}','{phase}',{previous_epoch},"
            f"'{epoch}','{nas}',{subjects});"
        )

    assert sql(statement("open", fence, fence, secondary), role="isp_owner", allow_failed=True)
    assert sql(
        statement("fence", None, fence, primary, "ARRAY['SUB-001','SUB-999']"),
        role="isp_owner",
        allow_failed=True,
    )
    assert policy(old) == allow
    assert sql(statement("fence", None, fence, primary), role="isp_radius", allow_failed=True)
    with ThreadPoolExecutor(2) as pool:
        left = pool.submit(sql, statement("fence", None, fence, primary), role="isp_owner")
        right = pool.submit(sql, statement("fence", None, fence, primary), role="isp_owner")
        assert left.result() == right.result() == "1"
    assert not policy(old) and not policy(new)
    assert not admit(old, "0b", allow)
    assert sql(statement("transfer", fence, transferred, secondary), role="isp_owner") == "1"
    assert not policy(new)
    assert sql(statement("open", transferred, transferred, secondary), role="isp_owner") == "1"
    assert not policy(old)
    new_policy = policy(new)
    assert new_policy and new_policy != allow
    with ThreadPoolExecutor(3) as pool:
        requests = [(old, "0c", allow), (new, "0d", new_policy), (new, "0e", new_policy)]
        results = list(pool.map(lambda args: admit(*args), requests))
    assert not results[0]
    assert sum(bool(result) for result in results[1:]) == 1
    current = next(result.split(":")[0] for result in results if result)
    assert current != previous
    assert (
        sql(
            f"SELECT radius_account('Start','{previous}','{sub}','{primary_ip}','{primary}',"
            f"'{terminal}','{station}','0a','{first}',clock_timestamp(),0,0,0,'','ppp0');",
            role="isp_radius",
        )
        == "0"
    )
    assert sql("SELECT count(*) FROM radacct;") == "0"
    assert sql("SELECT count(*) FROM resilience_transitions;") == "3"
    assert sql("SELECT count(*) FROM radius_admissions WHERE owner_epoch IS NOT NULL;") == "1"


def test_resilience_failback_upgrades_published_ownership(sql):
    from uuid import uuid4

    book = aaa_plan("full", load_inventory())
    records = migrations()
    published = [record for record in records if record[0] <= "007_active_nas"]
    sql(migration_sql(published), role="isp_owner")
    sql(seed_sql(book), role="isp_owner")
    sub, home, home_ip, terminal, station, first, last = book["circuits"][0]
    _, standby, standby_ip, _, _, standby_first, standby_last = book["circuits"][3]
    sql(
        "INSERT INTO nas_circuits VALUES "
        f"('{standby}','{standby_ip}','{terminal}','{station}','{standby_first}','{standby_last}');",
        role="isp_owner",
    )
    scope, outbound, old_fence, away = (str(uuid4()) for _ in range(4))

    def change(operation, phase, prior, epoch, nas, *, fail=False, subjects=f"ARRAY['{sub}']"):
        previous = f"'{prior}'" if prior else "NULL"
        return sql(
            f"SELECT resilience_transition('{scope}','{operation}','{phase}',{previous},"
            f"'{epoch}','{nas}',{subjects});",
            role="isp_owner",
            allow_failed=fail,
        )

    assert change(outbound, "fence", None, old_fence, home) == "1"
    assert change(outbound, "transfer", old_fence, away, standby) == "1"
    assert change(outbound, "open", away, away, standby) == "1"
    history = sql("SELECT count(*) FROM resilience_transitions;")
    sql(migration_sql(records), role="isp_owner")
    assert sql("SELECT count(*) FROM resilience_transitions;") == history == "3"
    assert sql("SELECT epoch, nas_identifier, enabled FROM resilience_owners;") == (
        f"{away}|{standby}|t"
    )

    inbound, fence, returned = (str(uuid4()) for _ in range(3))
    assert change(inbound, "fence", away, away, standby, fail=True)
    assert change(inbound, "fence", away, fence, standby) == "1"
    assert change(inbound, "open", fence, fence, standby, fail=True)
    assert change(str(uuid4()), "transfer", fence, returned, home, fail=True)
    assert change(
        inbound,
        "transfer",
        fence,
        returned,
        home,
        fail=True,
        subjects="ARRAY['SUB-001','SUB-002']",
    )
    assert sql("SELECT epoch, nas_identifier, enabled FROM resilience_owners;") == (
        f"{fence}|{standby}|f"
    )
    assert change(inbound, "transfer", fence, returned, home) == "1"
    assert change(inbound, "transfer", fence, returned, home) == "1"

    def policy(nas, address):
        principal = f"'{sub}','{address}','{nas}','{address}','{terminal}','{station}'"
        return sql(
            f"SELECT pool_first, pool_last FROM radius_policy({principal});", role="isp_radius"
        )

    assert not policy(home, home_ip) and not policy(standby, standby_ip)
    assert change(inbound, "open", returned, returned, home) == "1"
    assert change(inbound, "open", returned, returned, home) == "1"
    assert policy(home, home_ip) == f"{first}|{last}"
    assert not policy(standby, standby_ip)
    assert sql("SELECT count(*) FROM resilience_transitions;") == "6"


def test_current_phase_retry_rejects_historical_replays_and_partial_sets(sql):
    from concurrent.futures import ThreadPoolExecutor
    from uuid import uuid4

    book = aaa_plan("full", load_inventory())
    sql(migration_sql(migrations()), role="isp_owner")
    sql(seed_sql(book), role="isp_owner")
    first, second = book["circuits"][:2]
    standby, ip, low, high = book["circuits"][3][1:3] + book["circuits"][3][5:7]
    for _, _, _, terminal, mac, _, _ in (first, second):
        sql(
            "INSERT INTO nas_circuits VALUES "
            f"('{standby}','{ip}','{terminal}','{mac}','{low}','{high}');",
            role="isp_owner",
        )

    home = first[1]
    scope, operation, f1, e1, other, f2, e2 = (str(uuid4()) for _ in range(7))

    def change(op, phase, previous, epoch, nas, *, fail=False, partial=False):
        before = f"'{previous}'" if previous else "NULL"
        accounts = "ARRAY['SUB-001']" if partial else "ARRAY['SUB-001','SUB-002']"
        return sql(
            f"SELECT resilience_transition('{scope}','{op}','{phase}',{before},"
            f"'{epoch}','{nas}',{accounts});",
            role="isp_owner",
            allow_failed=fail,
        )

    _, _, home_ip, terminal, mac, _, _ = first
    home_principal = f"'SUB-001','{home_ip}','{home}','{home_ip}','{terminal}','{mac}'"

    def policy(principal):
        return sql(
            f"SELECT version || ':' || rate FROM radius_policy({principal});", role="isp_radius"
        )

    def admit(principal, sid, wanted):
        return sql(
            f"SELECT radius_admit_checked({principal},'{sid}','{wanted}');", role="isp_radius"
        )

    assert admit(home_principal, "a0", policy(home_principal))
    assert change(operation, "fence", None, f1, home) == "2"
    assert change(operation, "fence", None, f1, home) == "2"
    assert change(operation, "fence", None, f1, home, fail=True, partial=True)
    assert change(other, "fence", None, f1, home, fail=True)
    with ThreadPoolExecutor(3) as executor:
        left = executor.submit(change, operation, "transfer", f1, e1, standby)
        same = executor.submit(change, operation, "transfer", f1, e1, standby)
        rival = executor.submit(change, other, "transfer", f1, e2, standby, fail=True)
        assert left.result() == same.result() == "2"
        assert rival.result()
    assert change(operation, "open", e1, e1, standby, fail=True, partial=True)
    assert change(operation, "open", e1, e1, standby) == "2"
    assert change(operation, "open", e1, e1, standby) == "2"
    assert change(operation, "fence", None, f1, home, fail=True)
    assert change(operation, "transfer", f1, e1, standby, fail=True)

    principal = f"'SUB-001','{ip}','{standby}','{ip}','{terminal}','{mac}'"
    wanted = policy(principal)
    original = admit(principal, "a1", wanted)
    assert original and admit(principal, "a1", wanted) == original
    sql(
        "UPDATE radius_admissions SET accepted_at = now() - interval '90 seconds';",
        role="isp_owner",
    )
    assert not admit(principal, "a1", wanted) and not admit(principal, "a2", wanted)
    # Reservation age alone did not retire the prior attempt. An explicit
    # fenced ownership change still allows normal reconnect on the home NAS.
    assert change(other, "fence", e1, f2, standby) == "2"
    assert change(other, "transfer", f2, e2, home) == "2"
    assert change(other, "open", e2, e2, home) == "2"
    assert change(operation, "open", e1, e1, standby, fail=True)
    assert change(operation, "transfer", f1, e1, standby, fail=True)
    returned = policy(home_principal)
    assert returned and not admit(home_principal, "a0", returned)
    assert admit(home_principal, "a3", returned)
    assert sql("SELECT count(*) FROM resilience_transitions;") == "12"
    assert sql("SELECT DISTINCT nas_identifier FROM resilience_owners WHERE enabled;") == home


def test_monitoring_role_aggregate_permissions_and_packet_quality(sql):
    from monitoring.exporters.aaa import QUERY, parse_rows

    sql(migration_sql(migrations()), role="isp_owner")
    sql(seed_sql(aaa_plan("full", load_inventory())), role="isp_owner")
    before = parse_rows(sql(QUERY))
    assert sum(row["expected"] for row in before.values()) == 5
    assert sum(row["accepts"] for row in before.values()) == 0
    sql(
        """
        INSERT INTO radpostauth(username, reply, nasidentifier, nasipaddress)
        SELECT c.username, 'Access-Reject', n.nas_identifier, n.nas_address
        FROM subscriber_circuits c
        JOIN nas_circuits n USING (nas_identifier, terminal)
        WHERE c.username = 'SUB-001';

        INSERT INTO radpostauth(username, reply, nasidentifier, nasipaddress)
        SELECT 'ISP-READINESS', 'Access-Reject', nas_identifier, nas_address
        FROM nas_circuits LIMIT 1;

        INSERT INTO radius_admissions(token, username, nas_identifier, terminal, session_id,
                                      auth_version, accepted_at)
        SELECT repeat('a',32), c.username, c.nas_identifier, c.terminal, 'fixture-a',
               s.auth_version, now() - interval '1 minute'
        FROM subscriber_circuits c JOIN subscribers s USING (username)
        WHERE c.username = 'SUB-001';

        INSERT INTO radacct(acctsessionid, acctuniqueid, username, nasipaddress, nasidentifier,
                           acctstarttime, acctupdatetime, acctstoptime, calledstationid,
                           framedipaddress, class)
        SELECT a.session_id, a.token, a.username, n.nas_address, n.nas_identifier,
               now() - interval '40 seconds', now(), now(), n.terminal, n.first_ip, a.token
        FROM radius_admissions a JOIN nas_circuits n USING (nas_identifier, terminal)
        WHERE a.username = 'SUB-001';
    """,
        role="isp_owner",
    )
    closed = parse_rows(sql(QUERY))
    assert sum(row["rejects"] for row in closed.values()) == 1
    assert sum(row["starts"] for row in closed.values()) == 1
    assert sum(row["stops"] for row in closed.values()) == 0
    assert sum(row["open"] for row in closed.values()) == 0
    sql("UPDATE radacct SET stop_signature = 'fixture-packet';", role="isp_owner")
    assert sum(row["stops"] for row in parse_rows(sql(QUERY)).values()) == 1
    for statement in (
        "SELECT * FROM radcheck",
        "SELECT * FROM radacct",
        "SELECT * FROM radius_admissions",
        "SELECT * FROM ipv6_pd_evidence",
        "SELECT * FROM radius_dynamic_targets",
        "UPDATE subscribers SET status = 'suspended'",
        "DELETE FROM resilience_owners",
        "SELECT radius_reject('fixture','192.0.2.1','bng-01','','','')",
    ):
        assert sql(f"SET ROLE isp_metrics; {statement};", allow_failed=True) != 0
    assert sql("SELECT rolcanlogin::text FROM pg_roles WHERE rolname = 'isp_metrics';") == "false"
