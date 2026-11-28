from ipaddress import IPv6Address, IPv6Network

import pytest

from automation.ipam.validate import load_inventory
from automation.ipv6_routes import Route, build_routes


@pytest.mark.parametrize(("profile", "count"), [("smoke", 6), ("full", 9)])
def test_inventory_routes_and_aggregate_discard(profile, count):
    plan = build_routes(profile, load_inventory())
    assert len(plan["routes"]) == count
    assert plan["simulation"] == "2001:db8:dead:1::10"
    routes = [Route(**row) for row in plan["routes"]]
    for bng, pool in plan["pools"].items():
        default, discard = [route for route in routes if route.node == bng]
        assert default.prefix == "::/0" and default.device == "edge0"
        assert discard.argv()[4:6] == ("blackhole", pool)
        target = IPv6Address(IPv6Network(pool).network_address + 1)
        active = next(IPv6Network(pool).subnets(new_prefix=56))
        assert target in active and active.prefixlen > IPv6Network(discard.prefix).prefixlen
    assert not any(route.node == "cgn-01" or route.device == "eth0" for route in routes)


def test_reject_management_and_alternative_next_hops():
    data = load_inventory()
    data["routing"]["static_routes"].append({"node": "BNG-01", "via": "CGN-01", "prefix": "::/0"})
    with pytest.raises(ValueError, match="bypass"):
        build_routes("smoke", data)
