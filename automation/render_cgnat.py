"""Generate provider IPv4 policy, deterministic SNAT, and evidence metadata."""

import argparse
import json
from pathlib import Path
from string import Template

from automation.ipam.validate import DEFAULT_INVENTORY, load_inventory
from automation.ipv4_routes import build_routes, endpoint
from automation.nat_allocator.allocator import allocate
from automation.nat_allocator.render import render as render_mapping
from automation.stage02 import ROOT
from automation.topology import PROFILES

TABLE = "inet isp_bng_baseline"
MARK_MASK = 0x1FF
LEASE_SECONDS = 30
RUNTIME_DIR = "/run/isp-cgnat"
EVIDENCE_DIR = "/var/lib/isp-nat"
RELATED = "icmp type { destination-unreachable, time-exceeded, parameter-problem }"


def rule(chain, expression):
    return f"add rule {TABLE} {chain} {expression}"


def protocols(service, ports):
    transports = ("tcp", "udp")
    test_ports = (ports["http"], ports["udp"])
    return (
        *(
            f"ip daddr {service} {transport} dport {{ "
            f"{min(test_port, ports['iperf3'])}, {max(test_port, ports['iperf3'])} }}"
            for transport, test_port in zip(transports, test_ports, strict=True)
        ),
        f"ip daddr {service} icmp type echo-request",
    )


def cgn_policy(mapping, plan):
    device = endpoint(plan["links"]["cgn-edge"], "CGN-01")["interface"]
    service, ports = plan["simulation"], plan["services"]
    by_ingress = sorted({entry.ingress for entry in mapping.entries})
    lines = ["# Runtime grants start empty."]
    for ingress in by_ingress:
        lines += [
            f"add map {TABLE} cgnat_{ingress} {{ type ipv4_addr : mark; flags timeout; }}",
            f"add set {TABLE} cgnat_src_{ingress} {{ type ipv4_addr; flags timeout; }}",
            f"add set {TABLE} cgnat_live_{ingress} {{ type ipv4_addr . mark; flags timeout; }}",
        ]
    iface_set = ", ".join(f'"{iface}"' for iface in (device, *by_ingress))
    lines.append(
        rule(
            "cgnat_fragments",
            f"iifname {{ {iface_set} }} ip frag-off & 0x3fff != 0 "
            "counter name cgnat_fragment_drop drop",
        )
    )
    lines.append(rule("cgnat_forward", "ct state invalid counter name cgnat_forward_drop drop"))
    for ingress in by_ingress:
        outbound = f'iifname "{ingress}" oifname "{device}" ip saddr @cgnat_src_{ingress}'
        inbound = (
            f'iifname "{device}" oifname "{ingress}" ct status snat '
            f"ct original ip saddr . ct mark @cgnat_live_{ingress} "
            "ct direction reply"
        )
        for match in protocols(service, ports):
            lines.append(
                rule(
                    "cgnat_forward",
                    f"{outbound} {match} ct direction original ct state new ct mark 0 "
                    f"ct mark set ip saddr map @cgnat_{ingress} counter accept",
                )
            )
            lines.append(
                rule(
                    "cgnat_forward",
                    f"{outbound} {match} ct direction original "
                    f"ct state {{ new, established }} ip saddr . ct mark @cgnat_live_{ingress} "
                    "counter accept",
                )
            )
        lines.append(
            rule(
                "cgnat_forward",
                f"{inbound} ip saddr {service} ct state established counter accept",
            )
        )
        lines.append(rule("cgnat_forward", f"{inbound} {RELATED} ct state related counter accept"))
    lines.append(rule("cgnat_forward", "counter name cgnat_forward_drop drop"))
    for entry in mapping.entries:
        # Forwarding already verified the input device. Postrouting receives only
        # an output hook device, so recover the home ingress from the exact lease.
        conn = (
            "ct direction original "
            f"ct original ip saddr . ct mark @cgnat_live_{entry.ingress} "
            f"ct mark & {MARK_MASK:#x} == {entry.block_id}"
        )
        ext = f"{entry.external_ipv4}:{entry.port_start}-{entry.port_end}"
        lines.append(
            rule(
                "cgnat_snat",
                f'oifname "{device}" {conn} ip saddr {entry.inside_ipv4} '
                f"ip daddr {service} meta l4proto {entry.protocol} counter snat ip to {ext}",
            )
        )
        lines.append(
            rule(
                "cgnat_egress",
                f'oifname "{device}" {conn} ip saddr {entry.external_ipv4} '
                f"ip daddr {service} ct status snat {entry.protocol} sport "
                f"{entry.port_start}-{entry.port_end} counter accept",
            )
        )
        if entry.protocol == "tcp":
            lines.extend(
                (
                    rule(
                        "cgnat_snat",
                        f'oifname "{device}" {conn} ip saddr {entry.inside_ipv4} '
                        f"ip daddr {service} ip protocol icmp icmp type echo-request "
                        f"counter snat ip to {entry.external_ipv4}",
                    ),
                    rule(
                        "cgnat_egress",
                        f'oifname "{device}" {conn} ip saddr {entry.external_ipv4} '
                        f"ip daddr {service} ct status snat ip protocol icmp "
                        "icmp type echo-request counter accept",
                    ),
                )
            )
    lines.append(
        rule(
            "cgnat_egress",
            f'oifname "{device}" ip saddr 100.64.0.0/10 counter name cgnat_egress_drop drop',
        )
    )
    lines.append(
        rule(
            "cgnat_egress",
            f'oifname "{device}" ip daddr {service} counter name cgnat_egress_drop drop',
        )
    )
    template = Template((ROOT / "configs/cgnat/nftables.conf.in").read_text())
    return template.substitute(rules="\n".join(lines))


def provider_policy(node, plan):
    service, ports = plan["simulation"], plan["services"]
    clean = [
        f"add chain {TABLE} cgnat_forward",
        rule("forward", "jump cgnat_forward"),
        f"add counter {TABLE} cgnat_forward_drop",
        rule("cgnat_forward", "ct state invalid counter name cgnat_forward_drop drop"),
    ]
    if node.startswith("bng-"):
        peer_link = next(row for row in plan["routes"] if row["node"] == node)
        dev = peer_link["device"]
        clean += [
            f"add set {TABLE} cgnat_ppp "
            "{ type iface_index . ipv4_addr . devgroup; flags timeout; }"
        ]
        for match in protocols(service, ports):
            clean.append(
                rule(
                    "cgnat_forward",
                    f'oifname "{dev}" meta iif . ip saddr . meta iifgroup @cgnat_ppp '
                    f"{match} ct direction original ct state {{ new, established }} counter accept",
                )
            )
        path = f'iifname "{dev}" meta oif . ip daddr . meta oifgroup @cgnat_ppp ct direction reply'
        clean.append(
            rule("cgnat_forward", f"{path} ip saddr {service} ct state established accept")
        )
        clean.append(rule("cgnat_forward", f"{path} {RELATED} ct state related accept"))
    else:
        sides = {
            "edge-01": ("cgn-edge", "edge-upstream"),
            "upstream-01": ("edge-upstream", "upstream-internet"),
        }
        inside, outside = (
            endpoint(plan["links"][edge], node.upper())["interface"] for edge in sides[node]
        )
        external = ", ".join(address.split("/")[0] for address in plan["external"])
        for match in protocols(service, ports):
            clean.append(
                rule(
                    "cgnat_forward",
                    f'iifname "{inside}" oifname "{outside}" ip saddr {{ {external} }} '
                    f"{match} ct state {{ new, established }} counter accept",
                )
            )
        path = (
            f'iifname "{outside}" oifname "{inside}" ip daddr {{ {external} }} ct direction reply'
        )
        clean.append(
            rule("cgnat_forward", f"{path} ip saddr {service} ct state established accept")
        )
        clean.append(rule("cgnat_forward", f"{path} {RELATED} ct state related accept"))
    return "\n".join([*clean, rule("cgnat_forward", "counter name cgnat_forward_drop drop"), ""])


def endpoint_policy(plan):
    service, ports = plan["simulation"], plan["services"]
    external = ", ".join(address.split("/")[0] for address in plan["external"])
    interface = endpoint(plan["links"]["upstream-internet"], "INTERNET-01")["interface"]
    rules = [
        f"add chain {TABLE} cgnat_simulator "
        "{ type filter hook input priority -10; policy accept; }",
        rule(
            "cgnat_simulator",
            f'ip daddr {service} iifname "{interface}" ct state established,related accept',
        ),
    ]
    for match in protocols(service, ports):
        rules.append(
            rule(
                "cgnat_simulator", f'iifname "{interface}" ip saddr {{ {external} }} {match} accept'
            )
        )
    # Keep existing link-health pings but never expose the services on eth0.
    local = str(next(r["gateway"] for r in plan["routes"] if r["node"] == "internet-01"))
    rules += [
        rule(
            "cgnat_simulator",
            f'iifname "{interface}" ip saddr {local} ip daddr {service} '
            "ip protocol icmp icmp type echo-request accept",
        ),
        rule("cgnat_simulator", f"tcp dport {{ {ports['http']}, {ports['iperf3']} }} counter drop"),
        rule("cgnat_simulator", f"udp dport {{ {ports['udp']}, {ports['iperf3']} }} counter drop"),
        rule("cgnat_simulator", f'ip daddr {service} iifname "{interface}" counter drop'),
    ]
    return "\n".join([*rules, ""])


def render(profile, inventory):
    mapping = allocate(inventory, profile)
    plan = build_routes(inventory, profile, mapping)
    mapped_json, csv = render_mapping(mapping)
    files = {
        "mapping.json": mapped_json,
        "mapping.csv": csv,
        "ipv4.json": json.dumps(plan, indent=2) + "\n",
        "cgn-01.nft": cgn_policy(mapping, plan),
        "internet-01.nft": endpoint_policy(plan),
    }
    for node in sorted({b.bng for b in mapping.entries} | {"edge-01", "upstream-01"}):
        files[f"{node}.nft"] = provider_policy(node, plan)
    return mapping, plan, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--routes-only", action="store_true")
    args = parser.parse_args()
    inventory = load_inventory(args.inventory)
    for profile in PROFILES if args.check else (args.profile,):
        mapping, plan, files = render(profile, inventory)
        if args.check:
            if files != render(profile, load_inventory(args.inventory))[2]:
                raise SystemExit("nondeterministic CGNAT render")
        else:
            directory = ROOT / "generated" / "cgnat" / profile
            directory.mkdir(parents=True, exist_ok=True)
            for name, data in files.items():
                (directory / name).write_text(data)
        if args.routes_only:
            print(f"{profile}: {len(plan['routes'])} inventory-validated IPv4 routes")
        else:
            print(f"{profile}: {len(mapping.entries)} protocol mappings, SHA-256 {mapping.digest}")


if __name__ == "__main__":
    main()
