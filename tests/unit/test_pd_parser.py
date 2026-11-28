from copy import deepcopy

import pytest

from automation.pd_client import eligible, record
from automation.pd_parser import parse_prefixes, ra_lifetimes

POOL = "2001:db8:1000::/49"
PREFIX = "2001:db8:1000:ff0::/56"


def test_pinned_odhcp6c_prefixes_and_exclusion():
    lease = parse_prefixes(
        "2001:db8:1000:f00::/56,120,240,excluded=2001:db8:1000:f01::/64",
        POOL,
        pd_iaid="00000001",
    )
    assert (lease.lan, lease.gateway, lease.iaid) == (
        "2001:db8:1000:f00::/64",
        "2001:db8:1000:f00::1",
        1,
    )
    assert parse_prefixes("2001:db8:1000::/56,0,10,class=00000002", POOL, iaid=2).preferred == 0


@pytest.mark.parametrize(
    "value",
    [
        "",
        f"{PREFIX},120,240",
        "2001:db8:1000::/64,1,10",
        "2001:db8:1000:8000::/56,1,10",
        "2001:db8:1000::/56,10,9",
        "2001:db8:1000::/56,0,0",
        "2001:db8:1000::/56,1,4294967295",
        "2001:db8:1000::/56,1,10,class=000000ff",
        "2001:db8:1000::/56,1,10,excluded=2001:db8:1000::/64",
        "2001:db8:1000::/56,1,10,excluded=2001:db8:1000:100::/64",
        "2001:db8:1000::/56,1,10 2001:db8:1000:100::/56,1,10",
    ],
)
def test_reject_unsafe_lease_inputs(value):
    with pytest.raises(ValueError):
        parse_prefixes(value, POOL, pd_iaid="00000001")


def test_script_event_identity_and_timed_revocation():
    intent = {
        "pool": POOL,
        "token": "test",
        "ifindex": 13,
        "group": 123,
        "server_duid": "0003001b0000000000000001",
        "client_duid": "0004" + "d" * 32,
    }
    link = {"ifname": "ppp-lab", "ifindex": 13, "group": "123", "flags": ["UP"]}
    assert eligible(intent, "ppp-lab", "test", link)
    assert not eligible(intent, "wan0", "test", link)
    assert not eligible(intent, "ppp-lab", "older", link)
    assert not eligible(intent, "ppp-lab", "test", {**link, "ifindex": 14})
    assert not eligible(intent, "ppp-lab", "test", {**link, "group": "124"})
    data = {
        "SERVER": "fe80::1",
        "SERVER_DUID": intent["server_duid"],
        "CLIENT_DUID": intent["client_duid"],
        "PD_IAID": "00000001",
        "PREFIXES": "2001:db8:1000::/56,100,120",
    }
    observed = record(intent, "bound", data, 15)
    assert (observed["preferred_until"], observed["valid_until"]) == (113, 133)
    assert record(intent, "unbound", data, 17)["event"] == "unbound"
    invalid = deepcopy(data)
    invalid["SERVER_DUID"] = "other"
    assert record(intent, "updated", invalid, 15)["event"] == "invalid"
    for field in ("CLIENT_DUID", "PD_IAID", "SERVER", "SERVER_DUID"):
        assert record(intent, "bound", {**data, field: ""}, 15)["event"] == "invalid"
    for field, value in (
        ("PD_IAID", "00000002"),
        ("SERVER", "fe80::2"),
        ("PREFIXES", data["PREFIXES"] + ",class=00000001,class=00000001"),
    ):
        assert record(intent, "bound", {**data, field: value}, 15)["event"] == "invalid"


def test_ra_decrements_preferred_and_valid_independently():
    assert ra_lifetimes(30, 45, 25) == {"preferred": 5, "valid": 20, "rdnss": 12, "router": 18}
    assert ra_lifetimes(30, 45, 33)["preferred"] == 0
    with pytest.raises(ValueError):
        ra_lifetimes(30, 45, 40)


def test_wire_iaid_and_iaprefix_evidence():
    import struct
    from ipaddress import IPv6Address

    from automation.ipv6_evidence import dhcpv6, exchange

    def option(code, value):
        return struct.pack("!HH", code, len(value)) + value

    client = bytes.fromhex("0004" + "b" * 32)
    server = bytes.fromhex("0003001b0000000000000001")
    delegated = "2001:db8:1000::/56"
    prefix = struct.pack("!IIB", 120, 240, 56) + IPv6Address("2001:db8:1000::").packed

    def packet(number, xid, extra=b""):
        data = bytes((number, 0, 0, xid)) + option(1, client)
        reply = number in (2, 7)
        if reply or number in (3, 5):
            data += option(2, server)
        data += option(
            25, struct.pack("!III", 1, 60, 96) + (option(26, prefix) if number != 1 else b"")
        )
        return {
            **dhcpv6(data + extra),
            "src_ip": "fe80::1" if reply else "fe80::11",
            "dst_ip": "fe80::11" if reply else "ff02::1:2",
            "src": "server" if reply else "client",
            "dst": "client" if reply else "server",
            "ports": [547, 546] if reply else [546, 547],
            "sid": 7,
        }

    messages = [packet(*pair) for pair in ((1, 78), (2, 78), (3, 79), (7, 79))]
    args = (client.hex(), server.hex(), delegated)
    assert exchange(messages, *args, sid=7)
    assert not exchange(messages[:-1], *args, sid=7)
    padt = {"protocol": "discovery", "event": "PADT", "sid": 7}
    assert not exchange([*messages[:2], padt, *messages[2:]], *args, sid=7)
    assert not exchange([*messages[:2], messages[-1], messages[-2]], *args, sid=7)
    for field, value in (
        ("sid", 8),
        ("src", "different"),
        ("dst_ip", "fe80::12"),
        ("iaid", 2),
        ("ports", [546, 547]),
        ("statuses", [6]),
        ("t2", 241),
    ):
        assert not exchange([*messages[:-1], {**messages[-1], field: value}], *args, sid=7)
    for request in (5, 6):
        ask, reply = packet(request, 80), packet(7, 80)
        assert exchange([ask, reply], *args, sid=7, request=request)
        assert not exchange([ask, {**reply, "xid": "dd4141"}], *args, sid=7, request=request)
    with pytest.raises(ValueError):
        packet(7, 80, option(1, client))
    with pytest.raises(ValueError):
        packet(7, 80, option(2, server))
    with pytest.raises(ValueError):
        packet(7, 80, option(13, b""))
    with pytest.raises(ValueError):
        packet(7, 80, b"\x00\x01\x00")


def test_ipv6cp_ack_must_match_direction_identifier_and_options():
    from automation.ipv6_evidence import ipv6cp_verified

    def row(src, dst, code, iid, identifier):
        return {
            "protocol": "IPv6CP",
            "sid": 7,
            "src": src,
            "dst": dst,
            "code": code,
            "interface_id": iid,
            "options": iid,
            "identifier": identifier,
        }

    packets = [
        row("client", "server", 1, "::11", 2),
        row("server", "client", 2, "::11", 2),
        row("server", "client", 1, "::1", 3),
        row("client", "server", 2, "::1", 3),
    ]
    assert ipv6cp_verified(packets, 7)
    assert not ipv6cp_verified(packets, 8)
    assert not ipv6cp_verified([*packets[:-1], {**packets[-1], "identifier": 4}], 7)


def test_withdrawal_ra_fields_include_link_local_scope_and_rdnss():
    from automation.ipv6_evidence import advertisement, withdrawal_verified
    from automation.pd_client import withdrawal

    router, network, dns = "fe80::abcd", "2001:db8:1000::/64", "2001:db8:1000::1"
    row = {
        **advertisement(withdrawal(network, dns)),
        "src_ip": router,
        "dst_ip": "ff02::1",
        "hop_limit": 255,
        "icmp_type": 134,
    }
    assert withdrawal_verified(row, router, network, dns)
    for field, invalid in (
        ("hop_limit", 64),
        ("src_ip", "::1"),
        ("router_lifetime", 12),
        ("pio", [(network, 0, 0, 0x40)]),
        ("rdnss_lifetimes", [(dns, 30)]),
    ):
        assert not withdrawal_verified({**row, field: invalid}, router, network, dns)


@pytest.mark.parametrize("fault", ["disk", "intent", "unknown", "lease", "nft", "terminated"])
def test_active_event_failure_cannot_reuse_lease(monkeypatch, tmp_path, capsys, fault):
    import json
    import subprocess

    from automation import pd_client

    intent = {
        "pool": POOL,
        "token": "current",
        "ifindex": 13,
        "group": 123,
        "client_duid": "0004" + "d" * 32,
        "server_duid": "0003001b0000000000000001",
    }
    prior = {"token": "current", "event": "bound", "prefix": "2001:db8:1000::/56", "observed": 23}
    monkeypatch.setattr(pd_client, "RUNTIME", tmp_path)
    monkeypatch.setattr(
        pd_client,
        "link",
        lambda: {
            "ifname": "ppp-lab",
            "ifindex": 13,
            "group": "123",
            "flags": ["UP"],
        },
    )
    for name, data in (("epoch", {"token": "current"}), ("intent", intent), ("lease", prior)):
        (tmp_path / f"{name}.json").write_text(json.dumps(data))
    monkeypatch.setenv("ISP_PD_TOKEN", "retired")
    assert pd_client.receive("ppp-lab", "stopped")
    assert json.loads((tmp_path / "lease.json").read_text()) == prior
    monkeypatch.setenv("ISP_PD_TOKEN", "current")
    calls = []

    def revoke():
        calls.append("revoke")
        if fault == "nft":
            raise subprocess.TimeoutExpired("nft", 3)

    monkeypatch.setattr(pd_client, "revoke", revoke)
    if fault == "disk":

        def full(*args):
            raise OSError("disk full")

        monkeypatch.setattr(pd_client, "atomic_json", full)
    if fault in {"intent", "lease"}:
        (tmp_path / f"{fault}.json").write_text("[broken")
    if fault == "terminated":

        def interrupted(*args):
            raise KeyboardInterrupt()

        monkeypatch.setattr(pd_client, "record", interrupted)
        with pytest.raises(KeyboardInterrupt):
            pd_client.receive("ppp-lab", "unbound")
    else:
        assert not pd_client.receive("ppp-lab", "unknown" if fault == "unknown" else "unbound")
        assert calls and "Authorization refresh is blocked" in capsys.readouterr().err
    lease = tmp_path / "lease.json"
    assert not lease.exists() or json.loads(lease.read_text())["event"] == "fault"


def test_default_iaid_requires_observation():
    with pytest.raises(ValueError, match="missing observed IAID"):
        parse_prefixes("2001:db8:1000::/56,100,120", POOL)
