from datetime import UTC, datetime
from types import SimpleNamespace

from automation.ipv6_accounting import lookup
from automation.subscriber_manager.database import migrations


def test_forward_migration_keeps_ipv4_lookup_and_enforces_scope():
    records = [row for row in migrations() if row[0] <= "005_pd_coverage"]
    assert records[-2][0] == "004_pd_evidence"
    original = records[-2][2]
    assert "at_time >= p.activated_at AND at_time < p.confirmed_until" in original
    assert records[-1][0] == "005_pd_coverage"
    statement = records[-1][2]
    assert "lookup_ipv4_allocation" not in statement
    assert "c.starts_at <= earliest AND latest < c.stops_at" in statement
    assert "r.complete" in statement and "p.retired_at" in statement
    assert "TO isp_report" in statement


def test_lookup_is_scoped_and_read_only():
    calls = []

    def psql(sql, role):
        calls.append((sql, role))
        return '{"result":"incomplete-interval","username":null}'

    result = lookup(
        SimpleNamespace(psql=psql),
        "a" * 32,
        "2001:db8:1000::/56",
        datetime(2026, 11, 28, tzinfo=UTC),
    )
    assert result["result"] == "incomplete-interval"
    sql, role = calls[0]
    assert role == "isp_report" and sql.startswith("BEGIN READ ONLY;")
    assert "lookup_ipv6_delegation" in sql and "2001:db8:1000::/56" in sql


def test_lookup_rejects_non_utc_and_out_of_range_uncertainty():
    from datetime import timedelta, timezone

    import pytest

    args = (None, "a" * 32, "2001:db8:1000::/56")
    with pytest.raises(ValueError, match="UTC"):
        lookup(*args, datetime(2026, 11, 28, tzinfo=timezone(timedelta(hours=3))))
    with pytest.raises(ValueError, match="uncertainty"):
        lookup(*args, datetime(2026, 11, 28, tzinfo=UTC), uncertainty=31)
