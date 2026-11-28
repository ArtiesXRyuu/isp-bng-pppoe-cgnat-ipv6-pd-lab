from copy import deepcopy
from ipaddress import IPv6Network

import pytest

from automation.ipam.prefix import belongs, delegations, distinct, inventory_pools, lan_subnet
from automation.ipam.validate import load_inventory


def test_inventory_parent_and_dynamic_pool_boundaries():
    parent, pools = inventory_pools(load_inventory())
    assert parent == IPv6Network("2001:db8:1000::/48")
    first, second = [delegations(pool) for pool in pools.values()]
    assert len(first) == len(second) == 128
    assert len(set(first + second)) == 256
    assert str(first[0]) == "2001:db8:1000::/56"
    assert str(first[-1]) == "2001:db8:1000:7f00::/56"
    assert str(second[0]) == "2001:db8:1000:8000::/56"
    assert str(second[-1]) == "2001:db8:1000:ff00::/56"
    assert tuple(map(str, lan_subnet(first[0]))) == ("2001:db8:1000::/64", "2001:db8:1000::1")
    assert tuple(map(str, lan_subnet(second[0], 255))) == (
        "2001:db8:1000:80ff::/64",
        "2001:db8:1000:80ff::1",
    )
    with pytest.raises(ValueError, match="home BNG"):
        belongs(second[0], pools["BNG-01"])
    with pytest.raises(ValueError, match="overlapping"):
        distinct((first[0], first[0]))


@pytest.mark.parametrize("item", ["2001:db8:1000::1/56", "2001:db8:1000::/64", "fd00::/56"])
def test_reject_invalid_delegation(item):
    with pytest.raises(ValueError):
        lan_subnet(item)


def test_transit_overlap_and_duplicate_pools_are_denied():
    inventory = load_inventory()
    bad = deepcopy(inventory)
    bad["links"][0]["endpoints"][0]["addresses"].append("2001:db8:1000::2/64")
    with pytest.raises(ValueError, match="overlap"):
        inventory_pools(bad)
    inventory["pools"]["per_bng"][1]["ipv6_pd"] = inventory["pools"]["per_bng"][0]["ipv6_pd"]
    with pytest.raises(ValueError, match="overlap"):
        inventory_pools(inventory)
    with pytest.raises(ValueError, match="index"):
        lan_subnet("2001:db8:1000::/56", 256)
