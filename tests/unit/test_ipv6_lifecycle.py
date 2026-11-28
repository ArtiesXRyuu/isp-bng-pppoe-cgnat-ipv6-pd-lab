from ipaddress import IPv6Network
from types import SimpleNamespace

import pytest

from automation.ipv6_pd import (
    IPv6PD,
    grant_seconds,
    prefix_key,
    ruleset,
    sealed_coverage,
    valid_lease,
)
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
        "duid": "client",
        "iaid": 1,
        "observed": 14,
        "valid_until": 35,
        "preferred_until": 28,
        "prefix": "2001:db8:1000::/56",
        "lan": "2001:db8:1000::/64",
        "gateway": "2001:db8:1000::1",
    }
    intent = {
        "token": "new",
        "server_duid": "test",
        "client_duid": "client",
        "pool": "2001:db8:1000::/49",
    }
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


@pytest.mark.parametrize(("now", "wall"), [(115, 1025), (130, 1030), (101, 1000), (99, 999)])
def test_coverage_discards_expiry_or_clock_discontinuity(now, wall):
    prior = {"monotonic": 100, "deadline": 130, "wall": 1000, "grant_until": 1030, "segment": "a"}
    assert sealed_coverage(prior, 110, 1010) == {
        "segment": "a",
        "starts_at": 1000,
        "stops_at": 1010,
        "grant_until": 1030,
    }
    assert sealed_coverage(prior, now, wall) is None


def test_ipv6_reuse_cleans_both_tuple_directions_and_simulator(monkeypatch):
    calls = []
    pd = IPv6PD.__new__(IPv6PD)
    pd.plan = {"pools": {"bng-01": "2001:db8:1000::/49"}}
    pd.exec = lambda node, *args, **kwargs: calls.append((node, args))
    monkeypatch.setattr(
        "automation.ipv6_pd.scoped_delete",
        lambda execute, filters, family: execute(family, *filters),
    )
    prefix = "2001:db8:1000:100::/56"
    pd.conntrack({"prefix": prefix, "cpe": "cpe-001", "node": "bng-01"})
    assert calls == [
        (node, ("ipv6", direction, prefix))
        for node in ("cpe-001", "bng-01", "edge-01", "upstream-01", "internet-01")
        for direction in ("--orig-src", "--orig-dst", "--reply-src", "--reply-dst")
    ]


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("cleanup_fails", [False, True])
def test_prefix_reassignment_retires_old_grant_before_admission(tmp_path, reverse, cleanup_fails):
    pd = IPv6PD.__new__(IPv6PD)
    old = {
        "subscriber": "old",
        "node": "bng-01",
        "cpe": "old-cpe",
        "sid": "old",
        "ifindex": 3,
        "group": 10,
        "class": "old",
        "prefix": "2001:db8:1000::/56",
    }
    new = {
        "subscriber": "new",
        "node": "bng-01",
        "cpe": "new-cpe",
        "sid": "new",
        "ifindex": 4,
        "cpe_index": 5,
        "class": "new",
        "group": 11,
    }
    order = ("new", "old") if reverse else ("old", "new")
    pd.book = {"subscribers": dict.fromkeys(order)}
    pd.aaa = SimpleNamespace(
        status=lambda: {"ready": True},
        db=SimpleNamespace(subscriber_state=lambda sub: "active" if sub == "new" else "suspended"),
    )
    pd.simulator = lambda: True
    pd.peer = lambda _fixture, sub: new if sub == "new" else None
    pd.process_ready = lambda *args: True
    intent, event = {"token": "new"}, {"prefix": old["prefix"]}
    pd.remote = lambda cpe, name: intent if name == "intent.json" else event
    pd.expected_intent = lambda row: intent
    pd.installed = lambda row, prefix: True
    calls = []
    pd.gate = lambda row: calls.append(("gate", row["subscriber"]))

    def close(row, *, session):
        assert session
        calls.append(("cleanup", row["subscriber"]))
        if cleanup_fails:
            raise LabError("old prefix state remains")

    pd.close = close
    pd.reconcile_one = lambda *args: calls.append(("evaluate", args[-1]["prefix"]))
    book = {"rows": {sub: old if sub == "old" else new for sub in order}, "retired": []}
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("automation.ipv6_pd.valid_lease", lambda *args: True)
        if cleanup_fails:
            with pytest.raises(LabError, match="old prefix state"):
                pd.reconcile(None, {}, book, tmp_path / "book", {})
        else:
            pd.reconcile(None, {}, book, tmp_path / "book", {})
    assert calls[:2] == [("gate", "old"), ("cleanup", "old")]
    assert calls[2:] == ([] if cleanup_fails else [("evaluate", old["prefix"])])
