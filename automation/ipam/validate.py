"""Validate the Stage 01 inventory without contacting any network service."""

import argparse
import json
import sys
from collections import Counter
from ipaddress import ip_address, ip_interface, ip_network
from itertools import combinations
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from yaml.constructor import ConstructorError

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INVENTORY = ROOT / "topology/inventory.yml"
SCHEMA = ROOT / "schemas/inventory.schema.json"
MANAGEMENT = "management"
PROVIDER = "provider"


class InventoryError(ValueError):
    """An inventory cannot be used for generation."""


class InventoryLoader(yaml.SafeLoader):
    """Reject duplicate mapping keys before they can overwrite inventory data."""

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ConstructorError(
                    None, None, f"invalid or duplicate inventory key {key!r}", key_node.start_mark
                )
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def require(condition, message):
    if not condition:
        raise InventoryError(message)


def indexed(records, field, label):
    result = {}
    for record in records:
        key = record[field]
        require(key not in result, f"duplicate {label}: {key}")
        result[key] = record
    return result


def lookup(records, key, label):
    require(key in records, f"unknown {label}: {key}")
    return records[key]


def parse(parser, value, label, version=None):
    try:
        require("%" not in value, f"{label}: IPv6 zone identifiers are not supported: {value}")
        result = parser(value)
    except ValueError as exc:
        raise InventoryError(f"{label}: {exc}") from exc
    require(
        version is None or result.version == version, f"{label}: expected IPv{version}: {value}"
    )
    return result


def usable(address, network):
    if address not in network:
        return False
    if network.version == 4 and network.prefixlen < 31:
        return address not in (network.network_address, network.broadcast_address)
    return True


class Networks:
    def __init__(self, inventory):
        self.records = indexed(inventory["networks"], "id", "network ID")
        self.prefixes = {}
        self.addresses = {}
        domains = set(inventory["routing_domains"])
        for name, record in self.records.items():
            require(
                record["domain"] in domains, f"{name}: unknown routing domain {record['domain']}"
            )
            families = {}
            for value in record["prefixes"]:
                prefix = parse(ip_network, value, f"network {name}")
                require(prefix.version not in families, f"{name}: duplicate IPv{prefix.version}")
                families[prefix.version] = prefix
            self.prefixes[name] = families

        ancestors = {name: self.ancestors(name) for name in self.records}
        for name, chain in ancestors.items():
            if chain:
                parent = self.prefixes[chain[0]]
                child = self.prefixes[name]
                shared_families = parent.keys() & child.keys()
                require(
                    shared_families
                    and all(
                        child[v] != parent[v] and child[v].subnet_of(parent[v])
                        for v in shared_families
                    ),
                    f"{name}: child subnet must be strictly contained in parent {chain[0]}",
                )

        for left, right in combinations(self.records, 2):
            if self.domain(left) != self.domain(right):
                continue
            for version in self.prefixes[left].keys() & self.prefixes[right].keys():
                if right not in ancestors[left] and left not in ancestors[right]:
                    require(
                        not self.prefixes[left][version].overlaps(self.prefixes[right][version]),
                        f"unauthorized subnet overlap: {left} and {right} (IPv{version})",
                    )

    def ancestors(self, name):
        chain = []
        parent = self.records[name].get("parent")
        while parent is not None:
            record = lookup(self.records, parent, "parent network")
            require(parent != name and parent not in chain, f"{name}: network parent cycle")
            require(record["domain"] == self.domain(name), f"{name}: parent in another domain")
            chain.append(parent)
            parent = record.get("parent")
        return chain

    def domain(self, name):
        return lookup(self.records, name, "network")["domain"]

    def prefix(self, name, version):
        families = lookup(self.prefixes, name, "network")
        return lookup(families, version, f"IPv{version} prefix for {name}")

    def reserve(self, domain, address, label):
        key = (domain, address)
        require(
            key not in self.addresses,
            f"duplicate IP {address} in {domain}: {label} and {self.addresses.get(key)}",
        )
        self.addresses[key] = label


def validate_nodes(records, networks):
    nodes = indexed(records, "id", "node ID")
    management = networks.prefix(MANAGEMENT, 4)
    require(networks.domain(MANAGEMENT) == MANAGEMENT, "management network needs its own domain")
    for name, node in nodes.items():
        interfaces = node["interfaces"]
        require(len(set(interfaces)) == len(interfaces), f"duplicate interface on {name}")
        require("mgmt0" in interfaces, f"{name}: missing management interface mgmt0")
        for dependency in node["requires"]:
            lookup(nodes, dependency, f"dependency of {name}")
            require(dependency != name, f"{name}: self dependency")
        address = parse(ip_address, node["management_ip"], f"{name} management", 4)
        require(
            usable(address, management),
            f"{name}: management IP {address} outside usable addresses of {management}",
        )
        networks.reserve(MANAGEMENT, address, name)
    return nodes


def validate_links(records, nodes, networks):
    links = indexed(records, "id", "link ID")
    used = set()
    used_networks = set()
    roles = {
        "access": {frozenset(("cpe", "access-switch"))},
        "qinq": {frozenset(("access-switch", "aggregation")), frozenset(("aggregation", "bng"))},
        "subscriber-lan": {frozenset(("cpe", "host"))},
        "transit": {
            frozenset(("bng", "cgnat")),
            frozenset(("bng", "edge")),
            frozenset(("cgnat", "edge")),
            frozenset(("edge", "upstream")),
            frozenset(("upstream", "internet")),
        },
    }
    for name, link in links.items():
        kind, network = link["kind"], link["network"]
        routed = kind in {"transit", "subscriber-lan"}
        require(routed == (network is not None), f"{name}: unexpected or missing link network")
        prefixes = lookup(networks.prefixes, network, "link network") if routed else {}
        if routed:
            domain = networks.domain(network)
            require(
                domain != MANAGEMENT and (domain == PROVIDER) == (kind == "transit"),
                f"{name}: incorrect routing domain {domain}",
            )
            require(network not in used_networks, f"{name}: link subnet reused: {network}")
            used_networks.add(network)
        link_roles = set()
        for endpoint in link["endpoints"]:
            node, interface = endpoint["node"], endpoint["interface"]
            link_roles.add(lookup(nodes, node, "link node")["role"])
            require(
                interface in nodes[node]["interfaces"],
                f"{name}: unknown interface {node}:{interface}",
            )
            require(interface != "mgmt0", f"{name}: management interface cannot carry data plane")
            require(
                (node, interface) not in used, f"{name}: link endpoint {node}:{interface} reused"
            )
            used.add((node, interface))
            addresses = set()
            for value in endpoint["addresses"]:
                address = parse(ip_interface, value, f"{name} {node}:{interface}")
                family = address.version
                require(
                    family not in addresses and address.network == prefixes.get(family),
                    f"{name} {node}:{interface}: link endpoint subnet mismatch ({value})",
                )
                require(
                    usable(address.ip, address.network),
                    f"{name} {node}:{interface}: unusable network/broadcast address {value}",
                )
                addresses.add(family)
                networks.reserve(domain, address.ip, f"{name} {node}:{interface}")
            require(
                addresses == prefixes.keys(), f"{name}: missing endpoint address family on {node}"
            )
        require(frozenset(link_roles) in roles[kind], f"{name}: invalid endpoint roles for {kind}")
    return links


def endpoints(link):
    return {endpoint["node"] for endpoint in link["endpoints"]}


def validate_subscribers(inventory, nodes, links):
    subscribers = indexed(inventory["subscribers"], "id", "subscriber ID")
    vlans = inventory["vlans"]
    service_tags = indexed(vlans["service_tags"], "switch", "S-VLAN switch")
    customer_tags = indexed(vlans["access"], "subscriber", "C-VLAN subscriber")
    switches = {name for name, node in nodes.items() if node["role"] == "access-switch"}
    require(service_tags.keys() == switches, "S-VLAN mappings must cover each access switch")
    require(
        customer_tags.keys() == subscribers.keys(), "C-VLAN mappings must cover each subscriber"
    )
    tags = [row["s_vlan"] for row in service_tags.values()]
    require(len(set(tags)) == len(tags), "duplicate S-VLAN in aggregation fabric")
    aggregations = {}
    for switch, row in service_tags.items():
        uplink = lookup(links, row["uplink"], "S-VLAN uplink")
        require(
            uplink["kind"] == "qinq" and switch in endpoints(uplink),
            f"{switch}: invalid S-VLAN uplink mapping",
        )
        aggregations[switch] = next(iter(endpoints(uplink) - {switch}))

    used_tags, used_nodes = set(), set()
    for name, subscriber in subscribers.items():
        for key, expected in (
            ("cpe", "cpe"),
            ("host", "host"),
            ("access_switch", "access-switch"),
            ("home_bng", "bng"),
        ):
            node = subscriber[key]
            require(
                lookup(nodes, node, key)["role"] == expected,
                f"{name}: invalid node role for {key}: {node}",
            )
        lookup(inventory["service_profiles"], subscriber["service_profile"], "service profile")
        cpe, host = subscriber["cpe"], subscriber["host"]
        require(not {cpe, host} & used_nodes, f"{name}: CPE or HOST already assigned")
        used_nodes.update((cpe, host))
        access = customer_tags[name]
        circuit = lookup(links, access["link"], "C-VLAN access link")
        switch = subscriber["access_switch"]
        tag = (switch, access["c_vlan"])
        require(tag not in used_tags, f"{name}: duplicate C-VLAN {tag[1]} on {switch}")
        used_tags.add(tag)
        require(
            circuit["kind"] == "access" and endpoints(circuit) == {cpe, switch},
            f"{name}: invalid C-VLAN access mapping",
        )
        for kind, pair in (
            ("subscriber-lan", {cpe, host}),
            ("qinq", {aggregations[switch], subscriber["home_bng"]}),
        ):
            require(
                any(link["kind"] == kind and endpoints(link) == pair for link in links.values()),
                f"{name}: missing {kind} link for {', '.join(sorted(pair))}",
            )
    for name, fixture in indexed(inventory["auth_fixtures"], "id", "auth fixture ID").items():
        subscriber = lookup(subscribers, fixture["subscriber"], "auth fixture subscriber")
        accept = subscriber["account_status"] == "active" and fixture["credential"] == (
            "runtime-generated"
        )
        require((fixture["expected"] == "accept") == accept, f"{name}: invalid auth expectation")
    return subscribers


def session_demand(profiles, nodes, subscribers, bngs):
    demand = dict.fromkeys(bngs, max(profiles["scale"]["session_targets"]))
    required_roles = {
        "cpe",
        "host",
        "access-switch",
        "aggregation",
        "bng",
        "aaa",
        "database",
        "cgnat",
        "edge",
        "upstream",
        "internet",
    }
    for name in ("smoke", "full"):
        profile = profiles[name]
        selected, selected_subs = set(profile["nodes"]), set(profile["subscribers"])
        for node in selected:
            dependencies = lookup(nodes, node, f"{name} profile node")["requires"]
            missing = set(dependencies) - selected
            require(not missing, f"{name}: {node} missing dependencies {sorted(missing)}")
        roles = Counter(nodes[node]["role"] for node in selected)
        require(
            required_roles <= roles.keys(),
            f"{name}: missing roles {sorted(required_roles - roles.keys())}",
        )
        actual = Counter()
        for sub_id in selected_subs:
            sub = lookup(subscribers, sub_id, f"{name} profile subscriber")
            missing = {sub[k] for k in ("cpe", "host", "access_switch", "home_bng")} - selected
            require(not missing, f"{name}: {sub_id} missing dependencies {sorted(missing)}")
            actual[sub["home_bng"]] += 1
        for bng, count in profile["sessions"].items():
            lookup(bngs, bng, f"{name} session BNG")
            require(
                bng in selected and count >= actual[bng],
                f"{name}: invalid session reservation for {bng}",
            )
            demand[bng] = max(demand[bng], count)
        require(
            actual.keys() <= profile["sessions"].keys(), f"{name}: missing BNG session reservation"
        )
        if name == "full":
            require(
                selected == nodes.keys() and selected_subs == subscribers.keys(),
                "full profile must include all nodes and subscribers",
            )
        else:
            require(
                len(selected_subs) == 2
                and all(
                    roles[role] == count
                    for role, count in {
                        "cpe": 2,
                        "host": 2,
                        "access-switch": 1,
                        "aggregation": 1,
                        "bng": 1,
                    }.items()
                ),
                "smoke profile must include two subscriber pairs and one access path",
            )
    return demand


def validate_pools(inventory, nodes, subscribers, networks):
    config = inventory["pools"]
    pools = indexed(config["per_bng"], "bng", "BNG pool")
    require(
        pools.keys() == {n for n, row in nodes.items() if row["role"] == "bng"},
        "address pools must cover exactly the BNG nodes",
    )
    demand = session_demand(inventory["profiles"], nodes, subscribers, pools)
    ipv6 = config["ipv6"]
    pool_networks = (
        (config["ipv4_parent"], 4),
        (config["pd_parent"], 6),
        (config["cgn_parent"], 4),
        (ipv6["optional_wan_network"], 6),
    )
    for name, _ in pool_networks:
        require(networks.domain(name) == PROVIDER, f"{name}: pool must be in the provider domain")
    parent4, parent6, external, wan = [
        networks.prefix(name, family) for name, family in pool_networks
    ]
    require(not wan.overlaps(parent6), "optional IPv6 WAN pool overlaps delegation pool")
    length = ipv6["delegated_prefix_length"]
    require(length <= ipv6["lan_prefix_length"] == 64, "invalid IPv6 PD/LAN prefix length")
    cgn = config["cgn"]
    require(1024 <= cgn["usable_start"] <= cgn["usable_end"], "invalid CGNAT usable port range")
    parsed = {}
    for bng, pool in pools.items():
        subnet = parse(ip_network, pool["ipv4_subnet"], f"{bng} IPv4 pool subnet", 4)
        pd = parse(ip_network, pool["ipv6_pd"], f"{bng} IPv6 PD pool", 6)
        start, end, peer, public = [
            parse(ip_address, pool[key], f"{bng} {key}", 4)
            for key in ("ipv4_start", "ipv4_end", "ipv4_peer", "cgn_external")
        ]
        require(
            subnet != parent4 and subnet.subnet_of(parent4),
            f"{bng}: IPv4 subnet outside assigned parent {parent4} or not a strict child",
        )
        require(
            all(usable(ip, subnet) for ip in (start, end, peer)),
            f"{bng}: IPv4 peer or pool endpoint outside usable addresses of {subnet}",
        )
        require(
            start <= end and not start <= peer <= end, f"{bng}: invalid IPv4 range or peer conflict"
        )
        for domain, address in networks.addresses:
            require(
                domain != PROVIDER or address.version != 4 or not start <= address <= end,
                f"{bng}: static IP {address} conflicts with the IPv4 subscriber range",
            )
        networks.reserve(PROVIDER, peer, f"{bng} PPP peer")
        ipv4_capacity = int(end) - int(start) + 1
        require(ipv4_capacity >= demand[bng], f"{bng}: insufficient IPv4 pool capacity")
        require(
            pd != parent6 and pd.subnet_of(parent6) and pd.prefixlen <= length,
            f"{bng}: invalid IPv6 PD pool or delegation length",
        )
        require(
            2 ** (length - pd.prefixlen) >= demand[bng], f"{bng}: insufficient IPv6 PD capacity"
        )
        require(usable(public, external), f"{bng}: CGNAT external IP outside usable {external}")
        require(
            (PROVIDER, public) not in networks.addresses,
            f"{bng}: CGNAT external IP {public} conflicts with a static provider IP",
        )
        port_start, port_end = pool["port_start"], pool["port_end"]
        require(
            cgn["usable_start"] <= port_start <= port_end <= cgn["usable_end"],
            f"{bng}: CGNAT port range outside usable ports or reversed",
        )
        require(
            (port_start - cgn["usable_start"]) % cgn["block_size"] == 0,
            f"{bng}: CGNAT port range does not start at a block boundary",
        )
        require(
            (port_end - port_start + 1) // cgn["block_size"] >= ipv4_capacity,
            f"{bng}: insufficient CGNAT port-block capacity for all IPv4 leases",
        )
        parsed[bng] = (subnet, pd, public, port_start, port_end, start, end)
    for left, right in combinations(parsed, 2):
        subnet1, pd1, ip1, lo1, hi1, _, _ = parsed[left]
        subnet2, pd2, ip2, lo2, hi2, _, _ = parsed[right]
        require(not subnet1.overlaps(subnet2), f"{left} and {right}: overlapping IPv4 pools")
        require(not pd1.overlaps(pd2), f"{left} and {right}: overlapping IPv6 PD pools")
        require(
            ip1 != ip2 or max(lo1, lo2) > min(hi1, hi2),
            f"{left} and {right}: conflicting CGNAT external IP and port ranges",
        )

    for kind in ("ipv4_assignments", "pd_assignments"):
        assigned = set()
        for name, row in indexed(inventory["ipam"][kind], "subscriber", kind).items():
            bng = lookup(subscribers, name, "IPAM subscriber")["home_bng"]
            _, pd, _, _, _, start, end = parsed[bng]
            if kind == "ipv4_assignments":
                value = parse(ip_address, row["value"], f"{name} IPv4 assignment", 4)
                in_pool = start <= value <= end
            else:
                value = parse(ip_network, row["value"], f"{name} IPv6 PD assignment", 6)
                in_pool = value.prefixlen == length and value.subnet_of(pd)
            require(
                in_pool, f"{name}: assignment {value} outside its assigned pool or prefix length"
            )
            require(value not in assigned, f"{name}: conflicting {kind} allocation {value}")
            assigned.add(value)

    return {bng: (subnet, pd, public) for bng, (subnet, pd, public, *_) in parsed.items()}


def validate_routes(routing, nodes, links, pools):
    asns = routing["asns"]
    require(
        asns.keys() == {n for n, node in nodes.items() if node["role"] in {"edge", "upstream"}},
        "routing ASNs must cover exactly the edge and upstream nodes",
    )
    require(len(set(asns.values())) == len(asns), "edge and upstream must have distinct ASNs")
    adjacencies = {}
    for link in links.values():
        if link["kind"] == "transit":
            pair = frozenset(endpoints(link))
            families = adjacencies.setdefault(pair, set())
            families.update(
                ip_interface(value).version for value in link["endpoints"][0]["addresses"]
            )
    routes = {}
    for row in routing["static_routes"]:
        node, via = row["node"], row["via"]
        lookup(nodes, node, "route node")
        lookup(nodes, via, "route next hop")
        prefix = parse(ip_network, row["prefix"], f"{node} route via {via}")
        require(
            prefix.version in adjacencies.get(frozenset((node, via)), ()),
            f"{node}: route via {via} lacks IPv{prefix.version} transit adjacency",
        )
        require((node, prefix) not in routes, f"{node}: conflicting route for {prefix}")
        routes[node, prefix] = via

    core = {}
    for role in ("edge", "upstream", "cgnat", "internet"):
        matches = [name for name, node in nodes.items() if node["role"] == role]
        require(len(matches) == 1, f"expected one {role} node")
        core[role] = matches[0]
    edge, upstream, cgn, internet = (
        core[role] for role in ("edge", "upstream", "cgnat", "internet")
    )
    for left, right in ((edge, upstream), (upstream, internet)):
        require(
            adjacencies.get(frozenset((left, right))) == {4, 6},
            f"{left} and {right}: missing dual-stack transit link",
        )
    default4, default6 = ip_network("0.0.0.0/0"), ip_network("::/0")
    required = {(cgn, default4): edge}
    for bng, (subnet, pd, public) in pools.items():
        required.update(
            {
                (bng, default4): cgn,
                (bng, default6): edge,
                (cgn, subnet): bng,
                (edge, ip_network(f"{public}/32")): cgn,
                (edge, pd): bng,
            }
        )
    for (node, prefix), via in required.items():
        require(routes.get((node, prefix)) == via, f"{node}: missing route for {prefix} via {via}")


def load_inventory(path=DEFAULT_INVENTORY):
    try:
        data = yaml.load(Path(path).read_text(encoding="utf-8"), Loader=InventoryLoader)
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        error = next(Draft202012Validator(schema).iter_errors(data), None)
        if error is not None:
            raise InventoryError(f"schema {error.json_path}: {error.message}")
        networks = Networks(data)
        nodes = validate_nodes(data["nodes"], networks)
        links = validate_links(data["links"], nodes, networks)
        subscribers = validate_subscribers(data, nodes, links)
        pools = validate_pools(data, nodes, subscribers, networks)
        validate_routes(data["routing"], nodes, links, pools)
    except (OSError, UnicodeError, yaml.YAMLError, json.JSONDecodeError, RecursionError) as exc:
        raise InventoryError(f"could not load inventory: {exc}") from exc
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path, nargs="?", default=DEFAULT_INVENTORY)
    args = parser.parse_args()
    try:
        data = load_inventory(args.inventory)
    except InventoryError as exc:
        print(f"Inventory invalid: {exc}", file=sys.stderr)
        return 1
    print(
        f"Inventory valid: {len(data['nodes'])} nodes, {len(data['subscribers'])} subscribers, "
        f"{len(data['links'])} links"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
