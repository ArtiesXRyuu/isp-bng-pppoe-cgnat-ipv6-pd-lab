from ipaddress import IPv6Network
from types import SimpleNamespace

import pytest

from automation.ipv6_pd import IPv6PD, grant_seconds, prefix_key, ruleset, valid_lease
from automation.pppoe import device_group
from automation.runtime import LabError


def test_independent_kernel_grant_deadline_and_group():
    token = {"node": "bng-01", "class": "one", "sid": "a", "ifindex": 17}
    group = device_group("instance-a", token)
    assert group == device_group("instance-a", token)
    assert group != device_group("instance-b", token)
    assert group != device_group("instance-a", {**token, "class": "two"})
    nft = ruleset("2001:db8:1000::/56", (17, group), 10, "sub_001")
    assert f"17 . {group} timeout 10s" in nft and "::/56 timeout 10s" in nft
    assert "add element" not in ruleset()
    with pytest.raises(LabError, match="deadline"):
        ruleset("2001:db8:1000::/56", (17, group), 31)


def test_stale_token_and_expired_prefix_cannot_be_renewed():
    event = {
        "token": "new",
        "event": "rebound",
        "server": "test",
        "iaid": 1,
        "observed": 14,
        "valid_until": 35,
        "preferred_until": 28,
        "prefix": "2001:db8:1000::/56",
        "lan": "2001:db8:1000::/64",
        "gateway": "2001:db8:1000::1",
    }
    intent = {"token": "new", "server_duid": "test", "pool": "2001:db8:1000::/49"}
    assert valid_lease(event, intent, 23)
    assert not valid_lease(event, intent, 35)
    assert not valid_lease(event, {**intent, "token": "next"}, 23)
    assert not valid_lease({**event, "lan": "2001:db8:1000:4::/64"}, intent, 23)
    assert prefix_key({"prefix": {"addr": "2001:db8:1000::", "len": 56}}) == IPv6Network(
        event["prefix"]
    )


def test_failed_publish_closes_both_sides_after_durable_pending(tmp_path):
    pd = IPv6PD.__new__(IPv6PD)
    journal = tmp_path / "sessions.json"
    journal.write_text('{"rows": {}, "pending": false, "retired": []}')
    (tmp_path / "duids.json").write_text("{}")
    actions = []
    pd.cfg = lambda: {"generation": "example"}
    pd.journal = lambda _state: journal
    pd.close_all = lambda: actions.append("closed")

    def fail(*args):
        assert '"pending": true' in journal.read_text()
        raise LabError("test gate error")

    pd.reconcile = fail
    with pytest.raises(LabError, match="test gate error"):
        pd.sync(SimpleNamespace())
    assert actions == ["closed"]
    assert '"pending": true' in journal.read_text()


@pytest.mark.parametrize(("deadline", "ttl"), [(120, 30), (80, 24), (57, 1), (56, 0), (49, 0)])
def test_grant_duration_is_bounded_by_remaining_lifetime(deadline, ttl):
    assert grant_seconds(deadline, 50) == ttl
