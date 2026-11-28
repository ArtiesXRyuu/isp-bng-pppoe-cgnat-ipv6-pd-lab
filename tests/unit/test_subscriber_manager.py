import argparse
import csv
import io
from types import SimpleNamespace

import pytest

from automation.ipam.validate import load_inventory
from automation.render_radius import aaa_plan
from automation.runtime import LabError
from automation.subscriber_manager.cli import account_id, provision_sql
from automation.subscriber_manager.database import (
    ROLES,
    bootstrap_sql,
    copy_parameters,
    migration_sql,
    migrations,
    private_key,
    seed_sql,
)
from automation.subscriber_manager.dynamic import outcome, send


def test_migrations_lock_and_verify_checksums_in_same_transaction():
    records = migrations()
    compiled = migration_sql(records)
    assert compiled.index("BEGIN;") < compiled.index("pg_advisory_xact_lock")
    for name, checksum, _ in records:
        assert compiled.count(checksum) == 2
        assert f"checksum mismatch: {name}" in compiled
    assert compiled.endswith("COMMIT;\n")


def test_seed_and_roles_have_independent_credential_policies():
    statements = bootstrap_sql({role: private_key() for role in ROLES})
    assert "scram-sha-256" in statements and "NOSUPERUSER" in statements
    assert "GRANT CONNECT ON DATABASE isp_aaa TO isp_radius, isp_report" in statements
    seed = seed_sql(aaa_plan("full", load_inventory()))
    assert seed.count("ON CONFLICT DO NOTHING") == 5
    assert "TRUNCATE" not in seed and "DELETE" not in seed


def test_provisioning_wraps_mutation_and_secret_free_audit():
    key = private_key()
    query = provision_sql("add", "SUB-032", "operator", "premium", key)
    assert query.count(key) == 1
    assert query.index("BEGIN;") < query.index("INSERT INTO radcheck")
    assert query.index("INSERT INTO radcheck") < query.index("INSERT INTO provisioning_events")
    assert key not in query.split("INSERT INTO provisioning_events", 1)[1]
    with pytest.raises(LabError):
        provision_sql("plan", "SUB-032", "operator", "basic'); DROP TABLE radacct; --")
    with pytest.raises(argparse.ArgumentTypeError):
        account_id("SUB-032' OR true --")


def test_copy_parameters_escape_commas_quotes_and_newlines():
    value = 'operator,"audit"\ncontinued'
    script = copy_parameters("target", "actor text", [(value,)])
    payload = script.split("FROM STDIN CSV;\n", 1)[1].rsplit("\\.\n", 1)[0]
    assert list(csv.reader(io.StringIO(payload))) == [[value]]


@pytest.mark.parametrize(
    ("operation", "text", "wanted"),
    [
        ("coa", "Received CoA-ACK Id 3", "CoA-ACK"),
        ("coa", "Received CoA-NAK Id 3", "CoA-NAK"),
        ("disconnect", "Received Disconnect-ACK Id 9", "Disconnect-ACK"),
        ("disconnect", "Received Disconnect-NAK Id 9", "Disconnect-NAK"),
        ("disconnect", "No reply from server", "TIMEOUT"),
        ("disconnect", "Error verifying reply", "UNVERIFIED"),
    ],
)
def test_dynamic_ack_nak_and_timeout_are_distinct(operation, text, wanted):
    assert outcome(operation, SimpleNamespace(stdout=text, stderr="")) == wanted


def test_dynamic_requires_current_inventory_nas_and_session():
    aaa = SimpleNamespace(bngs=["bng-01"], hosts={"bng-01": "10.255.0.25"})
    target = {"node": "bng-02", "subscriber": "SUB-001", "sid": "f0", "address": "100.64.0.10"}
    with pytest.raises(LabError, match="target"):
        send(aaa, target, "disconnect")
    target.update(node="bng-01", sid="untrusted")
    with pytest.raises(LabError, match="identifier"):
        send(aaa, target, "disconnect")
