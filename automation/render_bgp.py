"""Render exact dual-stack eBGP policy for the owned EDGE–UPSTREAM link."""

import argparse
import json
from dataclasses import asdict, dataclass
from ipaddress import ip_network
from string import Template

import yaml

from automation.ipam.validate import DEFAULT_INVENTORY, load_inventory
from automation.ipv4_routes import address, build_routes, endpoint
from automation.ipv6_routes import build_routes as native_routes
from automation.ipv6_routes import transit_address
from automation.nat_allocator.allocator import allocate
from automation.stage02 import ROOT
from automation.topology import PROFILES

NODES = ("edge-01", "upstream-01")
FAMILIES = {4: "ipv4", 6: "ipv6"}


@dataclass(frozen=True)
class Peer:
    family: int
    local: str
    remote: str
    network: str
    device: str
    imported: tuple[str, ...]
    exported: tuple[str, ...]


@dataclass(frozen=True)
class Router:
    node: str
    asn: int
    remote_asn: int
    peers: tuple[Peer, ...]

    @property
    def router_id(self):
        return self.peers[0].local

    @property
    def device(self):
        return self.peers[0].device


def plan(profile, inventory):
    config = yaml.safe_load((ROOT / "configs/routing/policies.yml").read_text())
    asns = config["routers"]
    if config["transit"] != "edge-upstream" or asns != {"EDGE-01": 65001, "UPSTREAM-01": 65002}:
        raise ValueError("BGP policy must use the owned transit and lab ASNs")
    v4 = build_routes(inventory, profile, allocate(inventory, profile))
    v6 = native_routes(profile, inventory)
    edge, upstream = [node.upper() for node in NODES]
    origins = {
        edge: {4: tuple(v4["external"]), 6: (v6["parent"],)},
        upstream: {
            4: (str(address(endpoint(v4["links"]["upstream-internet"], upstream)).network),),
            6: (str(transit_address(v6["links"]["upstream-internet"], upstream).network),),
        },
    }
    if (
        set(origins[edge][4])
        != (
            {"198.51.100.10/32"} if profile == "smoke" else {"198.51.100.10/32", "198.51.100.11/32"}
        )
        or origins[edge][6] != ("2001:db8:1000::/48",)
        or origins[upstream] != {4: ("203.0.113.0/24",), 6: ("2001:db8:dead:1::/64",)}
    ):
        raise ValueError("BGP origins differ from the authorized lab prefix set")
    transit = v4["links"][config["transit"]]
    if transit["kind"] != "transit" or {e["node"] for e in transit["endpoints"]} != set(asns):
        raise ValueError("unexpected BGP transport link")
    routers = {}
    for local, remote in ((edge, upstream), (upstream, edge)):
        local_end, remote_end = endpoint(transit, local), endpoint(transit, remote)
        transports = (
            (4, address(local_end), address(remote_end)),
            (6, transit_address(transit, local), transit_address(transit, remote)),
        )
        device = local_end["interface"]
        if device in {"lo", "eth0", "mgmt0"}:
            raise ValueError("BGP cannot use a management device")
        peers = []
        for family, source, neighbor in transports:
            if source.ip == neighbor.ip or source.network != neighbor.network:
                raise ValueError("BGP requires directly connected unicast transport addresses")
            peers.append(
                Peer(
                    family,
                    str(source.ip),
                    str(neighbor.ip),
                    str(source.network),
                    device,
                    origins[remote][family],
                    origins[local][family],
                )
            )
        routers[local.lower()] = Router(local.lower(), asns[local], asns[remote], tuple(peers))
    return routers


def render_router(router):
    policy = [f"bgp as-path access-list lab-direct-origin permit ^{router.remote_asn}$"]
    neighbors, families = [], []
    for peer in router.peers:
        af = FAMILIES[peer.family]
        prefix_command = "ip" if peer.family == 4 else "ipv6"
        names = {}
        for direction, values in (("in", peer.imported), ("out", peer.exported)):
            name = f"lab-{af}-{direction}"
            names[direction] = name
            for index, prefix in enumerate(values, start=1):
                if ip_network(prefix).version != peer.family:
                    raise ValueError("wrong family in BGP prefix policy")
                policy.append(
                    f"{prefix_command} prefix-list {name} seq {index * 10} permit {prefix}"
                )
            policy += [
                f"route-map {name} permit 10",
                f" match {prefix_command} address prefix-list {name}",
            ]
            if direction == "in":
                policy.append(" match as-path lab-direct-origin")
            if direction == "in" and peer.family == 6:
                policy.append(" set ipv6 next-hop prefer-global")
            policy.extend((f"route-map {name} deny 100", "!"))
        neighbors.extend(
            (
                f" neighbor {peer.remote} remote-as {router.remote_asn}",
                f" neighbor {peer.remote} update-source {peer.local}",
                f" neighbor {peer.remote} timers 3 9",
            )
        )
        families.extend(
            (
                f" address-family {af} unicast",
                *(f"  network {network}" for network in peer.exported),
                f"  neighbor {peer.remote} activate",
                f"  neighbor {peer.remote} route-map {names['in']} in",
                f"  neighbor {peer.remote} route-map {names['out']} out",
                f"  neighbor {peer.remote} maximum-prefix {len(peer.imported)}",
                " exit-address-family",
                " !",
            )
        )
    source = ROOT / "configs/frr" / router.node.split("-")[0] / "frr.conf.j2"
    return Template(source.read_text()).substitute(
        hostname=router.node,
        asn=router.asn,
        router_id=router.router_id,
        policy="\n".join(policy),
        neighbors="\n".join(neighbors),
        families="\n".join(families),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--inventory", default=DEFAULT_INVENTORY, type=type(DEFAULT_INVENTORY))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    inventory = load_inventory(args.inventory)
    for profile in PROFILES if args.check else (args.profile,):
        routers = plan(profile, inventory)
        files = {f"{name}.conf": render_router(router) for name, router in routers.items()}
        files["routes.json"] = (
            json.dumps({name: asdict(router) for name, router in routers.items()}, indent=2) + "\n"
        )
        if args.check:
            if routers != plan(profile, inventory):
                raise ValueError("nondeterministic BGP plan")
        else:
            out = ROOT / "generated" / "bgp" / profile
            out.mkdir(parents=True, exist_ok=True)
            for name, content in files.items():
                (out / name).write_text(content)
        print(
            f"{profile} "
            + ", ".join(
                f"{name} exports {len(router.peers[0].exported)} IPv4/"
                f"{len(router.peers[1].exported)} IPv6"
                for name, router in routers.items()
            )
        )


if __name__ == "__main__":
    main()
