from ipaddress import ip_address, ip_network

import pytest

from automation.bgp import guard, persistent_routes, state_uses_bgp
from automation.ipam.validate import load_inventory
from automation.ipv4_routes import build_routes
from automation.ipv6_routes import build_routes as native
from automation.nat_allocator.allocator import allocate
from automation.render_bgp import plan, render_router
from automation.topology import make_plan, topology


@pytest.fixture
def inventory():
    return load_inventory()


@pytest.mark.parametrize(("profile", "total"), [("smoke", 1), ("full", 2)])
def test_exact_peer_transport_and_prefix_contract(inventory, profile, total):
    routers = plan(profile, inventory)
    edge, up = (routers[node] for node in ("edge-01", "upstream-01"))
    assert (edge.asn, edge.remote_asn, edge.device, edge.router_id) == (
        65001,
        65002,
        "up0",
        "10.254.0.21",
    )
    assert (up.asn, up.remote_asn, up.device, up.router_id) == (
        65002,
        65001,
        "edge0",
        "10.254.0.22",
    )
    assert [(peer.local, peer.remote) for peer in edge.peers] == [
        ("10.254.0.21", "10.254.0.22"),
        ("2001:db8:ffff:3::1", "2001:db8:ffff:3::2"),
    ]
    assert edge.peers[1].exported == ("2001:db8:1000::/48",)
    assert len(edge.peers[0].exported) == total
    assert up.peers[0].exported == ("203.0.113.0/24",)
    assert up.peers[1].exported == ("2001:db8:dead:1::/64",)
    for router in routers.values():
        text = render_router(router)
        assert "bgp network import-check" in text and "bgp ebgp-requires-policy" in text
        assert "no bgp default ipv4-unicast" in text and "bgp graceful-restart-disable" in text
        assert "redistribute " not in text and " ebgp-multihop " not in text
        assert " ge " not in text and " le " not in text and "permit 0.0.0.0/0" not in text
        for family, peer in zip(("ipv4", "ipv6"), router.peers, strict=True):
            section = text.split(f" address-family {family} unicast", 1)[1].split(
                "exit-address", 1
            )[0]
            assert f"neighbor {peer.remote} activate" in section
            assert f"neighbor {peer.remote} maximum-prefix {len(peer.imported)}" in section
            assert section.count(" activate") == 1
        rules = guard(router)
        assert f'iifname "{router.device}"' in rules
        assert "input tcp dport { 179, 55201 } counter drop" in rules
        assert all(line.count("{") == line.count("}") for line in rules.splitlines())
        assert all(
            f"{chain} {{ type filter hook {chain} priority -175; policy accept; }}" in rules
            for chain in ("input", "output", "forward")
        )


@pytest.mark.parametrize("profile", ["smoke", "full"])
def test_transition_prunes_only_transit_and_preserves_more_specific(inventory, profile, tmp_path):
    v4 = build_routes(inventory, profile, allocate(inventory, profile))["routes"]
    v6 = native(profile, inventory)["routes"]
    assert not state_uses_bgp(tmp_path)
    (tmp_path / "bgp.json").write_text('{"phase":"pending"}')
    assert state_uses_bgp(tmp_path)
    assert persistent_routes(v4, "bng-01", True) == persistent_routes(v4, "bng-01", False)
    assert persistent_routes(v4, "internet-01", True) == persistent_routes(v4, "internet-01", False)
    assert (
        len(persistent_routes(v4, "edge-01", False))
        == len(persistent_routes(v4, "edge-01", True)) + 1
    )
    rows = persistent_routes(v6, "edge-01", True)
    route = max(
        (row for row in rows if ip_address("2001:db8:1000:10::1") in ip_network(row["prefix"])),
        key=lambda row: ip_network(row["prefix"]).prefixlen,
    )
    assert route["gateway"]
    choice = max(
        (row for row in rows if ip_address("2001:db8:1000:8000::1") in ip_network(row["prefix"])),
        key=lambda row: ip_network(row["prefix"]).prefixlen,
    )
    assert bool(choice["gateway"]) is (profile == "full")


def test_stage08_capabilities_and_topology_are_scoped(inventory):
    original = make_plan("full", inventory)
    plain = topology(original)
    candidate = topology({**original, "bgp": True})
    pairs = zip(plain["topology"]["links"], candidate["topology"]["links"], strict=True)
    assert all(first == second for first, second in pairs)
    for name, node in candidate["topology"]["nodes"].items():
        before = plain["topology"]["nodes"][name]
        if name in {"edge-01", "upstream-01"}:
            assert node == {**before, "cap-add": ["NET_ADMIN", "SYS_ADMIN"]}
        else:
            assert node == before


@pytest.mark.parametrize(
    "bad",
    [
        {"dst": "203.0.113.10", "dev": "cgn0", "gateway": "10.254.0.17", "protocol": "196"},
        {"dst": "203.0.113.10", "type": "blackhole", "protocol": "198"},
        {"dst": "203.0.113.0/24", "table": 123, "type": "unreachable", "protocol": "198"},
        {"dst": "203.0.113.0/24", "protocol": "bgp", "nexthops": []},
        {"dst": "10.10.0.0/24", "dev": "bng1", "protocol": "static"},
        {"dst": "default", "dev": "eth0", "protocol": "static"},
        {"dst": "203.0.113.0/24", "dev": "up0", "protocol": "bgp", "from": "100.64.0.0/10"},
    ],
)
def test_kernel_route_allowlist_does_not_let_shadows_hide_bgp(bad):
    from ipaddress import ip_interface

    from automation.bgp_fib import verify_routes
    from automation.runtime import LabError

    expected = {
        ("203.0.113.0/24", "main", "unicast", "up0", "10.254.0.22", "bgp"),
        ("198.51.100.10/32", "main", "unicast", "cgn0", "10.254.0.17", "196"),
    }
    allowed = [
        {"dst": "203.0.113.0/24", "dev": "up0", "gateway": "10.254.0.22", "protocol": "bgp"},
        {"dst": "198.51.100.10", "dev": "cgn0", "gateway": "10.254.0.17", "protocol": "196"},
        {"dst": "10.254.0.16/30", "dev": "cgn0", "protocol": "kernel", "prefsrc": "10.254.0.18"},
        {
            "dst": "10.254.0.18",
            "dev": "cgn0",
            "protocol": "kernel",
            "table": "local",
            "type": "local",
        },
    ]
    addresses = {"cgn0": [(ip_interface("10.254.0.18/30"), "10.254.0.19")]}
    verify_routes(allowed, expected, addresses, 4, {})
    with pytest.raises(LabError):
        verify_routes(allowed + [bad], expected, addresses, 4, {})


def test_forwarded_lookup_and_policy_rules_reject_other_table_and_next_hop():
    from automation.bgp_fib import verify_lookup, verify_rules
    from automation.runtime import LabError

    rules = [
        {"priority": 0, "src": "all", "table": "local"},
        {"priority": 32766, "src": "all", "table": "main"},
    ]
    verify_rules(rules, 6)
    with pytest.raises(LabError):
        verify_rules(rules + [{"priority": 100, "src": "2001:db8:1000::/48", "table": 123}], 6)
    row = {
        "dst": "2001:db8:dead:1::10",
        "from": "2001:db8:1000::1",
        "iif": "bng1",
        "dev": "up0",
        "gateway": "2001:db8:ffff:3::2",
    }
    args = (row["from"], row["dst"], row["iif"], row["gateway"], row["dev"])
    verify_lookup([row], *args)
    with pytest.raises(LabError):
        verify_lookup([{**row, "gateway": "2001:db8:ffff:1::1"}], *args)
