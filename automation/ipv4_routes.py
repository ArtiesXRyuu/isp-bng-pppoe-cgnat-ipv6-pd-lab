"""Build provider routes over explicitly selected inventory links."""

from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

import yaml

from automation.nat_allocator.allocator import MappingError
from automation.stage02 import ROOT
from automation.topology import make_plan

ROUTE_PROTOCOL = "196"


@dataclass(frozen=True)
class Route:
    node: str
    destination: str
    gateway: str
    device: str

    def argv(self, verb="replace"):
        return (
            "ip",
            "-4",
            "route",
            verb,
            self.destination,
            "via",
            self.gateway,
            "dev",
            self.device,
            "proto",
            ROUTE_PROTOCOL,
        )


def endpoint(link, node):
    return next(end for end in link["endpoints"] if end["node"] == node)


def address(end):
    values = [IPv4Interface(value) for value in end["addresses"] if ":" not in value]
    if len(values) != 1:
        raise MappingError("route endpoint requires a single inventory IPv4")
    return values[0]


def direct_route(link, node, destination, management):
    local = endpoint(link, node)
    peer = next(end for end in link["endpoints"] if end["node"] != node)
    via = address(peer)
    network = IPv4Network(destination)
    if (
        via.network != address(local).network
        or via.ip == address(local).ip
        or via.ip in {via.network.network_address, via.network.broadcast_address}
        or via.ip in management
        or local["interface"] in {"eth0", "mgmt0", "lo"}
        or network.prefixlen > 0
        and network.overlaps(management)
    ):
        raise MappingError(f"invalid or management next hop for {node}: {destination}")
    return Route(node.lower(), str(network), str(via.ip), local["interface"])


def build_routes(inventory, profile, mapping):
    plan = make_plan(profile, inventory)
    links = {link["id"]: link for link in plan["links"]}
    selected = {node.upper() for node in plan["nodes"]}
    management = IPv4Network(plan["management"])
    service_address = address(endpoint(links["upstream-internet"], "INTERNET-01")).ip
    if service_address not in IPv4Network("203.0.113.0/24"):
        raise MappingError("refusing an Internet simulator outside TEST-NET-3")
    service = str(service_address)
    external = sorted({f"{b.external_ipv4}/32" for b in mapping.entries})
    recognized = {
        "simulated-service": [f"{service}/32"],
        "external-pool": external,
    }
    routes = []
    for row in inventory["routing"]["static_routes"]:
        node, via, dest = row["node"], row["via"], row["prefix"]
        if ":" in dest or node not in selected or via not in selected:
            continue
        if node == "EDGE-01" and via == "CGN-01" and dest not in external:
            continue
        matches = [
            link
            for link in links.values()
            if {end["node"] for end in link["endpoints"]} == {node, via}
        ]
        if len(matches) != 1 or (
            "EDGE-01" in {node, via} and any(name.startswith("BNG-") for name in (node, via))
        ):
            raise MappingError(f"no safe unambiguous provider link for {node} via {via}")
        routes.append(direct_route(matches[0], node, dest, management))
    rules = yaml.safe_load((ROOT / "configs/routes/ipv4.yml").read_text())["transit"]
    for rule in rules:
        for destination in recognized[rule["destination"]]:
            routes.append(direct_route(links[rule["link"]], rule["node"], destination, management))
    for external_address in external:
        if not any(r.node == "edge-01" and r.destination == external_address for r in routes):
            raise MappingError(f"missing external return route: {external_address}")
    if len({(row.node, row.destination) for row in routes}) != len(routes):
        raise MappingError("duplicate provider route")
    port_plan = yaml.safe_load((ROOT / "configs/cgnat/services.yml").read_text())
    if (
        set(port_plan) != {"http", "udp", "iperf3"}
        or len(set(port_plan.values())) != 3
        or any(type(port) is not int or not 1024 <= port <= 65535 for port in port_plan.values())
    ):
        raise MappingError("invalid simulated service ports")
    return {
        "routes": [
            asdict(row) for row in sorted(routes, key=lambda item: (item.node, item.destination))
        ],
        "simulation": service,
        "external": external,
        "services": port_plan,
        "links": links,
    }


def validate_active_route(rows, route):
    return any(
        (row.get("dst"), row.get("gateway"), row.get("dev"))
        == (
            route.destination if route.destination != "0.0.0.0/0" else "default",
            str(IPv4Address(route.gateway)),
            route.device,
        )
        for row in rows
    )
