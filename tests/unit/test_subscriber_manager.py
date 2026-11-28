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


PEER = "10.255.0.25:3799"


def radius_result(operation, response, *, received_id=3, sender=PEER, error=""):
    request = "CoA" if operation == "coa" else "Disconnect"
    accepted = int(bool(response and response.endswith("-ACK")))
    rejected = int(bool(response and response.endswith("-NAK")))
    received = f"Received {response} Id {received_id} from {sender} to 10.255.0.30:1 length 20\n"
    stdout = (
        f"Sent {request}-Request Id 3 from 0.0.0.0:1 to {PEER} length 72\n"
        + (received if response else "")
        + f"Packet summary:\nAccepted : {accepted}\nRejected : {rejected}\n"
        + f"Lost : {int(not response)}\nPassed filter : {int(bool(response))}\nFailed filter : 0\n"
    )
    return SimpleNamespace(stdout=stdout, stderr=error, returncode=int(not response))


@pytest.mark.parametrize(
    ("operation", "response", "error", "wanted"),
    [
        ("coa", "CoA-ACK", "", "CoA-ACK"),
        ("coa", "CoA-NAK", "", "CoA-NAK"),
        ("disconnect", "Disconnect-ACK", "", "Disconnect-ACK"),
        ("disconnect", "Disconnect-NAK", "", "Disconnect-NAK"),
        ("disconnect", None, "No reply from server", "TIMEOUT"),
        ("disconnect", None, "Reply verification failed", "UNVERIFIED"),
    ],
)
def test_dynamic_ack_nak_and_timeout_are_distinct(operation, response, error, wanted):
    assert outcome(operation, radius_result(operation, response, error=error), PEER) == wanted


@pytest.mark.parametrize("change", ["wrong id", "wrong sender", "wrong exit", "no summary"])
def test_dynamic_needs_verified_exit_identity_and_statistics(change):
    result = radius_result(
        "coa",
        "CoA-ACK",
        received_id=4 if change == "wrong id" else 3,
        sender="10.255.0.26:3799" if change == "wrong sender" else PEER,
    )
    if change == "wrong exit":
        result.returncode = 1
    if change == "no summary":
        result.stdout = result.stdout.partition("Packet summary:")[0]
    assert outcome("coa", result, PEER) == "UNVERIFIED"


def test_dynamic_requires_current_inventory_nas_and_session():
    aaa = SimpleNamespace(bngs=["bng-01"], hosts={"bng-01": "10.255.0.25"})
    target = {"node": "bng-02", "subscriber": "SUB-001", "sid": "f0", "address": "100.64.0.10"}
    with pytest.raises(LabError, match="target"):
        send(aaa, target, "disconnect")
    target.update(node="bng-01", sid="untrusted")
    with pytest.raises(LabError, match="identifier"):
        send(aaa, target, "disconnect")


def test_bidirectional_tc_rates_are_required():
    from automation.subscriber_manager.dynamic import tc_rates

    qdiscs = [
        {"kind": "tbf", "handle": "1:", "root": True, "options": {"rate": 3125000}},
        {"kind": "ingress", "handle": "ffff:"},
    ]
    filters = [{"kind": "u32", "options": {"actions": [{"kind": "police", "rate": 625000}]}}]
    assert tc_rates(qdiscs, [], filters) == (3125000, 625000)
    assert tc_rates(qdiscs, [], []) is None
    assert tc_rates(qdiscs, [{"kind": "htb"}], filters) is None
