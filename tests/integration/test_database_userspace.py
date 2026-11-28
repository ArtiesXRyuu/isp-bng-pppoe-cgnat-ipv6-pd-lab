"""Opt-in SQL integration on an unprivileged, temporary PostgreSQL 16 server."""

import getpass
import os
import shlex
import subprocess
from pathlib import Path

import pytest

from automation.ipam.validate import load_inventory
from automation.render_radius import aaa_plan
from automation.subscriber_manager.cli import provision_sql
from automation.subscriber_manager.database import (
    ROLES,
    bootstrap_sql,
    migration_sql,
    migrations,
    private_key,
    seed_sql,
)

PG_BIN = os.getenv("ISP_AAA_TEST_PG_BIN")
pytestmark = pytest.mark.skipif(PG_BIN is None, reason="requires explicit userspace PostgreSQL")


@pytest.fixture
def sql(tmp_path):
    binary = Path(PG_BIN)
    data, socket = tmp_path / "data", tmp_path / "socket"
    socket.mkdir(mode=0o700)
    assert os.geteuid() != 0, "the isolated userspace PostgreSQL test needs an unprivileged account"

    def run(program, *args, **kwargs):
        return subprocess.run(
            [binary / program, *args], text=True, capture_output=True, timeout=30, **kwargs
        )

    run("initdb", "-D", data, "--auth-local=peer", "--auth-host=scram-sha-256", check=True)
    options = f"-h '' -k {shlex.quote(str(socket))}"
    run(
        "pg_ctl",
        "-D",
        data,
        "-l",
        tmp_path / "postgres.log",
        "-o",
        options,
        "-w",
        "start",
        check=True,
    )

    def psql(query, *, role=None, db="isp_aaa", allow_failed=False):
        if role:
            query = f"SET ROLE {role};\n" + query
        result = run("psql", "-XqAtw", "-v", "ON_ERROR_STOP=1", "-h", socket, "-d", db, input=query)
        if allow_failed:
            return result.returncode
        assert result.returncode == 0, f"SQL as {role or 'cluster owner'} failed"
        return result.stdout.strip()

    try:
        keys = {role: private_key() for role in ROLES}
        bootstrap = bootstrap_sql(keys).replace(
            "\\connect isp_aaa postgres", f"\\connect isp_aaa {getpass.getuser()}"
        )
        psql(bootstrap, db="postgres")
        yield psql
    finally:
        run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop", check=True)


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
    token = sql(f"SELECT radius_admit({principal},'fedcba01');", role="isp_radius")

    def account(event, address=local, seconds=0, octets=0):
        return sql(
            f"SELECT radius_account('{event}','{token}','SUB-001','{ip}','{nas}',"
            f"'{terminal}','{mac}','fedcba01','{address}',now()+interval '{seconds} seconds',"
            f"{seconds},{octets},{octets},'User-Request','ppp0');",
            role="isp_radius",
        )

    assert account("Start", address="100.64.0.1") == "0"
    assert account("Start") == account("Start") == "1"
    assert account("Interim-Update", seconds=20, octets=2**32 + 100) == "1"
    assert account("Stop", seconds=25, octets=2**32 + 200) == "1"
    assert account("Interim-Update", seconds=15, octets=2**32 + 999) == "1"
    assert account("Stop", seconds=35, octets=2**32 + 300) == "1"
    assert (
        sql(
            "SELECT count(*), max(acctinputoctets), "
            "bool_and(acctstoptime IS NOT NULL) FROM radacct;",
            role="isp_provision",
        )
        == f"1|{2**32 + 200}|t"
    )

    name, _, source = records[1]
    corrupted = [records[0], (name, "0" * 64, source)]
    assert sql(migration_sql(corrupted), role="isp_owner", allow_failed=True) != 0
    failed = [*records, ("999_test", "1" * 64, "CREATE TABLE doomed (id int); SELECT 1/0;")]
    assert sql(migration_sql(failed), role="isp_owner", allow_failed=True) != 0
    assert sql("SELECT to_regclass('doomed') IS NULL;", role="isp_owner") == "t"
