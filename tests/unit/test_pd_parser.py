from copy import deepcopy

import pytest

from automation.pd_client import eligible, record
from automation.pd_parser import parse_prefixes, ra_lifetimes

POOL = "2001:db8:1000::/49"
PREFIX = "2001:db8:1000:ff0::/56"


def test_pinned_odhcp6c_prefixes_and_exclusion():
    lease = parse_prefixes("2001:db8:1000:f00::/56,120,240,excluded=2001:db8:1000:f01::/64", POOL)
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
        parse_prefixes(value, POOL)


def test_script_event_identity_and_timed_revocation():
    intent = {
        "pool": POOL,
        "token": "test",
        "ifindex": 13,
        "group": 123,
        "server_duid": "0003001b0000000000000001",
    }
    link = {"ifname": "ppp-lab", "ifindex": 13, "group": "123", "flags": ["UP"]}
    assert eligible(intent, "ppp-lab", "test", link)
    assert not eligible(intent, "wan0", "test", link)
    assert not eligible(intent, "ppp-lab", "older", link)
    assert not eligible(intent, "ppp-lab", "test", {**link, "ifindex": 14})
    data = {
        "SERVER": "fe80::1",
        "SERVER_DUID": intent["server_duid"],
        "PREFIXES": "2001:db8:1000::/56,100,120",
    }
    observed = record(intent, "bound", data, 15)
    assert (observed["preferred_until"], observed["valid_until"]) == (113, 133)
    assert record(intent, "unbound", data, 17)["event"] == "unbound"
    invalid = deepcopy(data)
    invalid["SERVER_DUID"] = "other"
    assert record(intent, "updated", invalid, 15)["event"] == "invalid"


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
    messages = []
    for number, xid in ((1, 78), (2, 78), (3, 79), (7, 79)):
        data = bytes((number, 0, 0, xid)) + option(1, client)
        reply = number in (2, 7)
        if reply:
            data += option(2, server)
        data += option(25, struct.pack("!III", 1, 60, 96) + (option(26, prefix) if reply else b""))
        messages.append({**dhcpv6(data), "src_ip": "fe80::1" if reply else "fe80::11"})
    assert exchange(messages, client.hex(), server.hex(), delegated)
    assert not exchange(messages[:-1], client.hex(), server.hex(), delegated)
    with pytest.raises(ValueError):
        dhcpv6(data[:-1])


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
