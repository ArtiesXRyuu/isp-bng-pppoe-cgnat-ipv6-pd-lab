from types import SimpleNamespace

import pytest

from automation.aaa_evidence import acceptance
from automation.runtime import LabError
from automation.subscriber_manager.database import migrations


def policy():
    return migrations()[1][2]


def test_accounting_correlation_uses_admission_and_address():
    sql = policy()
    assert "a.token = token_arg AND a.session_id = sid AND a.username = account" in sql
    assert "c.nas_address = source" in sql
    assert "assigned BETWEEN c.first_ip AND c.last_ip" in sql
    assert "ON CONFLICT (acctuniqueid)" in sql


def test_repeated_and_delayed_events_do_not_sum_or_reopen_sessions():
    sql = policy()
    assert "GREATEST(radacct.acctinputoctets, EXCLUDED.acctinputoctets)" in sql
    assert "COALESCE(radacct.acctstoptime, EXCLUDED.acctstoptime)" in sql
    assert "radacct.acctstoptime IS NULL OR event_kind = 'Start'" in sql


def test_failed_runtime_cannot_be_reported_as_pass(tmp_path):
    def unavailable(_):
        raise LabError("RADIUS unavailable")

    aaa = SimpleNamespace(
        path=tmp_path,
        db=SimpleNamespace(subscriber_state=unavailable),
    )
    fixture = SimpleNamespace(book={"subscribers": ["SUB-001"]})
    with pytest.raises(LabError, match="unavailable"):
        acceptance(aaa, "radius", fixture)
    content = next(tmp_path.glob("aaa-radius-evidence-*/results.json")).read_text()
    assert '"A01": "FAIL"' in content and "PASS" not in content


def test_accounting_upgrade_is_forward_only():
    from hashlib import sha256

    records = migrations()
    old = (
        "3ad6c23526e528641a935876c850753189046426d19e10d4b38ac5eae7d7fa81",
        "38943e30e4eee645be06a8f32180cf95860418150c9876514a547b9ec91af246",
    )
    assert tuple(sha256(row[2].encode()).hexdigest() for row in records[:2]) == old
    assert records[2][0] == "003_accounting_integrity"
    assert "DELETE FROM radacct" not in records[2][2]
