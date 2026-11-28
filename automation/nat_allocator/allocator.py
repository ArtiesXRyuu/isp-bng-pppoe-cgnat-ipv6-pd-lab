"""Allocate inventory-backed TCP and UDP port ranges."""

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address, IPv4Network

VERSION = 1
SHARED = IPv4Network("100.64.0.0/10")
DOCUMENTATION = IPv4Network("198.51.100.0/24")
PROTOCOLS = ("tcp", "udp")


class MappingError(ValueError):
    pass


@dataclass(frozen=True)
class Block:
    inside_ipv4: str
    external_ipv4: str
    bng: str
    ingress: str
    protocol: str
    block_id: int
    port_start: int
    port_end: int


@dataclass(frozen=True)
class Mapping:
    profile: str
    entries: tuple[Block, ...]

    def __post_init__(self):
        addresses, ranges, owners, slots, paired = {}, {}, {}, {}, {}
        for entry in self.entries:
            if not re.fullmatch(r"bng-[0-9]{2}", entry.bng) or not re.fullmatch(
                r"[a-zA-Z0-9_-]{1,15}", entry.ingress
            ):
                raise MappingError("invalid BNG or ingress")
            if IPv4Address(entry.inside_ipv4) not in SHARED or (
                IPv4Address(entry.external_ipv4) not in DOCUMENTATION
            ):
                raise MappingError("unexpected shared or lab external network")
            if (
                entry.protocol not in PROTOCOLS
                or not 1024 <= entry.port_start <= entry.port_end <= 65535
            ):
                raise MappingError("invalid protocol or port range")
            if not 1 <= entry.block_id <= 511:
                raise MappingError("block ID exceeds the conntrack mark's slot field")
            owner = (entry.bng, entry.ingress)
            if owners.setdefault(entry.external_ipv4, owner) != owner:
                raise MappingError("duplicate external IPv4 ownership")
            block_key = (entry.inside_ipv4, entry.external_ipv4, entry.port_start, entry.port_end)
            if slots.setdefault(entry.block_id, block_key) != block_key:
                raise MappingError("duplicate block ID")
            proto_address = entry.protocol, entry.inside_ipv4
            if proto_address in addresses:
                raise MappingError("duplicate inside IPv4")
            addresses[proto_address] = entry
            paired.setdefault(entry.block_id, set()).add(entry.protocol)
            ranges.setdefault((entry.protocol, entry.external_ipv4), []).append(
                (entry.port_start, entry.port_end)
            )
        if (
            self.profile not in {"smoke", "full"}
            or not self.entries
            or any(pair != set(PROTOCOLS) for pair in paired.values())
        ):
            raise MappingError("incomplete mapping profile")
        for blocks in ranges.values():
            ordered = sorted(blocks)
            if any(a[1] >= b[0] for a, b in zip(ordered, ordered[1:], strict=False)):
                raise MappingError("overlapping port blocks")

    def payload(self):
        return {
            "mapping_version": VERSION,
            "profile": self.profile,
            "entries": [asdict(row) for row in self.entries],
        }

    @property
    def digest(self):
        canonical = json.dumps(
            self.payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        )
        return hashlib.sha256(canonical.encode()).hexdigest()

    def forward(self, address, protocol):
        ip = str(IPv4Address(address))
        return next(
            (b for b in self.entries if (b.inside_ipv4, b.protocol) == (ip, protocol)), None
        )

    def reverse(self, address, port, protocol):
        ip = str(IPv4Address(address))
        if type(port) is not int or not 0 <= port <= 65535 or protocol not in PROTOCOLS:
            raise MappingError("invalid external port or protocol")
        return next(
            (
                b
                for b in self.entries
                if (b.external_ipv4, b.protocol) == (ip, protocol)
                and b.port_start <= port <= b.port_end
            ),
            None,
        )

    @classmethod
    def load(cls, artifact):
        if (
            type(artifact.get("mapping_version")) is not int
            or artifact["mapping_version"] != VERSION
        ):
            raise MappingError("unsupported mapping version")
        entries = []
        for raw in artifact["entries"]:
            block = dict(raw)
            if block.pop("mapping_version") != VERSION:
                raise MappingError("inconsistent mapping row version")
            if block.pop("mapping_sha256") != artifact.get("mapping_sha256"):
                raise MappingError("inconsistent mapping row SHA-256")
            entries.append(Block(**block))
        result = cls(artifact["profile"], tuple(entries))
        if result.digest != artifact.get("mapping_sha256"):
            raise MappingError("mapping SHA-256 mismatch")
        return result


def inbound_links(inventory):
    result = {}
    for link in inventory["links"]:
        left, right = link["endpoints"]
        for bng, cgn in ((left, right), (right, left)):
            if bng["node"].startswith("BNG-") and cgn["node"] == "CGN-01":
                if bng["node"] in result:
                    raise MappingError("more than one BNG-to-CGN link")
                result[bng["node"]] = cgn["interface"]
    return result


def allocate(inventory, profile):
    pools = inventory["pools"]
    spec = pools["cgn"]
    selected = set(inventory["profiles"][profile]["nodes"])
    ingress = inbound_links(inventory)
    external_parent = next(
        IPv4Network(network["prefixes"][0])
        for network in inventory["networks"]
        if network["id"] == pools["cgn_parent"]
    )
    if not external_parent.subnet_of(DOCUMENTATION):
        raise MappingError("external addresses must belong to the documentation network")
    start, end, width = spec["usable_start"], spec["usable_end"], spec["block_size"]
    if any(type(v) is not int for v in (start, end, width)) or not 1024 <= start <= end <= 65535:
        raise MappingError("invalid usable port range")
    if width < 1 or width & (width - 1) or width > end - start + 1:
        raise MappingError("invalid port block size")
    if spec["mapping"] != "ipv4-pool-offset" or sorted(spec["protocols"]) != sorted(PROTOCOLS):
        raise MappingError("unsupported allocation model or protocol")
    entries, slot = [], 0
    for pool in sorted(pools["per_bng"], key=lambda item: item["bng"]):
        name = pool["bng"]
        if name not in selected:
            continue
        subnet = IPv4Network(pool["ipv4_subnet"])
        low, high, peer, external = (
            IPv4Address(pool[key])
            for key in ("ipv4_start", "ipv4_end", "ipv4_peer", "cgn_external")
        )
        if not (
            subnet.subnet_of(SHARED)
            and subnet.network_address < low <= high < subnet.broadcast_address
        ):
            raise MappingError("invalid subscriber pool boundary")
        if not subnet.network_address < peer < subnet.broadcast_address or low <= peer <= high:
            raise MappingError("pool includes PPP peer or reserved address")
        if not external_parent.network_address < external < external_parent.broadcast_address:
            raise MappingError("external IPv4 outside usable lab pool")
        low_port, high_port = pool["port_start"], pool["port_end"]
        if not (start <= low_port <= high_port <= end and (low_port - start) % width == 0):
            raise MappingError("invalid per-BNG port range")
        capacity = (high_port - low_port + 1) // width
        if int(high) - int(low) + 1 > capacity:
            raise MappingError("deterministic block capacity exhausted")
        for offset, number in enumerate(range(int(low), int(high) + 1)):
            port = low_port + offset * width
            slot += 1
            for protocol in PROTOCOLS:
                entries.append(
                    Block(
                        str(IPv4Address(number)),
                        str(external),
                        name.lower(),
                        ingress[name],
                        protocol,
                        slot,
                        port,
                        port + width - 1,
                    )
                )
    return Mapping(profile, tuple(entries))
