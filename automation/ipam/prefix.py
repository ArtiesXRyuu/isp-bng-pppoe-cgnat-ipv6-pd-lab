"""Validate the inventory's IPv6 delegation plan without assigning live leases."""

from ipaddress import IPv6Address, IPv6Network
from itertools import combinations

DOCUMENTATION = IPv6Network("2001:db8::/32")


def prefix(value, length):
    network = IPv6Network(value, strict=True)
    if network.prefixlen != length or not network.subnet_of(DOCUMENTATION):
        raise ValueError(f"expected a documentation /{length} network")
    return network


def delegations(pool):
    return tuple(prefix(pool, 49).subnets(new_prefix=56))


def belongs(value, pool):
    network = prefix(value, 56)
    if not network.subnet_of(prefix(pool, 49)):
        raise ValueError("delegation is outside the home BNG pool")
    return network


def lan_subnet(delegated, index=0):
    network = prefix(delegated, 56)
    if type(index) is not int or not 0 <= index < 256:
        raise ValueError("LAN subnet index must be in 0–255")
    lan = IPv6Network((int(network.network_address) + (index << 64), 64))
    return lan, IPv6Address(int(lan.network_address) + 1)


def distinct(networks):
    if any(a.overlaps(b) for a, b in combinations(networks, 2)):
        raise ValueError("overlapping or duplicate IPv6 delegations")


def inventory_pools(inventory):
    pools = inventory["pools"]
    flags = pools["ipv6"]
    if (
        flags["ipv6cp"],
        flags["wan_enabled"],
        flags["delegated_prefix_length"],
        flags["lan_prefix_length"],
    ) != ("link-local-only", False, 56, 64):
        raise ValueError("unexpected PPP IPv6 or PD policy")
    networks = {row["id"]: row["prefixes"] for row in inventory["networks"]}
    parent = prefix(networks[pools["pd_parent"]][0], 48)
    wan = prefix(networks[flags["optional_wan_network"]][0], 48)
    transit = [
        IPv6Network(value, strict=False)
        for link in inventory["links"]
        for end in link["endpoints"]
        for value in end["addresses"]
        if ":" in value
    ]
    if parent.overlaps(wan) or any(item.overlaps(parent) or item.overlaps(wan) for item in transit):
        raise ValueError("delegation, WAN and transit networks overlap")
    bngs = {row["bng"]: prefix(row["ipv6_pd"], 49) for row in pools["per_bng"]}
    if len(bngs) != len(pools["per_bng"]):
        raise ValueError("duplicate IPv6 BNG pool")
    distinct(tuple(bngs.values()))
    if set(bngs.values()) != set(parent.subnets(new_prefix=49)):
        raise ValueError("BNG pools must partition the delegation parent")
    for bng, pool in bngs.items():
        if sum(sub["home_bng"] == bng for sub in inventory["subscribers"]) > len(delegations(pool)):
            raise ValueError(f"{bng}: insufficient delegation capacity")
    return parent, bngs
