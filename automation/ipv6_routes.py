"""Resolve native IPv6 routes through owned inventory interfaces."""

from dataclasses import asdict, dataclass
from ipaddress import IPv6Interface, IPv6Network

import yaml

from automation.ipam.prefix import DOCUMENTATION, inventory_pools
from automation.ipv4_routes import endpoint
from automation.stage02 import ROOT
from automation.topology import make_plan

PROTO = "197"


@dataclass(frozen=True)
class Route:
    node: str
    prefix: str
    gateway: str | None = None
    device: str | None = None

    def argv(self):
        path = (
            (self.prefix, "via", self.gateway, "dev", self.device)
            if self.gateway
            else ("blackhole", self.prefix)
        )
        return ("ip", "-6", "route", "replace", *path, "proto", PROTO)


def transit_address(link, node):
    addresses = [
        IPv6Interface(value) for value in endpoint(link, node)["addresses"] if ":" in value
    ]
    if len(addresses) != 1 or addresses[0].ip not in DOCUMENTATION:
        raise ValueError("route endpoint requires one documentation IPv6 address")
    return addresses[0]


def adjacent(link, node, via, destination):
    local, remote = transit_address(link, node), transit_address(link, via)
    dev = endpoint(link, node)["interface"]
    if (
        dev in {"eth0", "mgmt0", "lo"}
        or remote.ip == local.ip
        or (remote.network != local.network or remote.ip == remote.network.network_address)
    ):
        raise ValueError("invalid IPv6 next hop or device")
    return Route(node.lower(), str(IPv6Network(destination)), str(remote.ip), dev)


def build_routes(profile, inventory):
    plan = make_plan(profile, inventory)
    parent, bngs = inventory_pools(inventory)
    links = {link["id"]: link for link in plan["links"]}
    nodes = {row["id"] for row in plan["nodes"].values()}
    pools = {name.lower(): str(net) for name, net in bngs.items() if name in nodes}
    simulation = transit_address(links["upstream-internet"], "INTERNET-01").ip
    destinations = {"simulator": f"{simulation}/128", "delegation": str(parent)}
    routes = []
    for item in inventory["routing"]["static_routes"]:
        if ":" not in item["prefix"] or {item["node"], item["via"]} - nodes:
            continue
        node, via, dest = item["node"], item["via"], item["prefix"]
        valid = (node.lower() in pools and via == "EDGE-01" and dest == "::/0") or (
            node == "EDGE-01" and pools.get(via.lower()) == dest
        )
        if not valid:
            raise ValueError("unexpected IPv6 route or IPv6 CGN bypass")
        matches = [
            link for link in links.values() if {e["node"] for e in link["endpoints"]} == {node, via}
        ]
        if len(matches) != 1:
            raise ValueError("expected one IPv6 transit link")
        routes.append(adjacent(matches[0], node, via, dest))
    for bng, network in pools.items():
        routes.append(Route(bng, network))
    with (ROOT / "configs/routes/ipv6.yml").open() as source:
        for node, via, link, kind in yaml.safe_load(source)["transit"]:
            routes.append(adjacent(links[link], node, via, destinations[kind]))
    if len(routes) != 3 * len(pools) + 3 or len(
        {(r.node, r.prefix, r.device is None) for r in routes}
    ) != len(routes):
        raise ValueError("incomplete IPv6 native route matrix")
    return {
        "routes": [asdict(route) for route in routes],
        "pools": pools,
        "simulation": str(simulation),
        "links": links,
        "parent": str(parent),
    }
