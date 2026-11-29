"""Render Stage 07 IPv6 routes, dynamic PD and family-specific firewall policy."""

import argparse
import json
from pathlib import Path

from automation.ipam.validate import DEFAULT_INVENTORY, load_inventory
from automation.ipv4_routes import endpoint
from automation.ipv6_routes import build_routes
from automation.render_pppoe import PPP_DEVICE, bng_config, cpe_config, pppoe_plan
from automation.stage02 import ROOT
from automation.topology import PROFILES

TABLE = "inet isp_bng_baseline"
MSS = 1432
ECHO_PAYLOAD = 1444
ERRORS = "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem }"
ND = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255"
DAD = "icmpv6 type nd-neighbor-solicit ip6 hoplimit 255 ip6 saddr :: ip6 daddr ff02::1:ff00:0/104"
MLD = (
    "icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, "
    "mld2-listener-report } ip6 hoplimit 1"
)
V6_JUMP = [
    {"match": {"op": "==", "left": {"meta": {"key": "nfproto"}}, "right": "ipv6"}},
    {"jump": {"target": "ipv6_forward"}},
]


def rule(chain, expr, operation="add"):
    return f"{operation} rule {TABLE} {chain} {expr}"


def family_chain():
    return [
        f"add chain {TABLE} ipv6_forward",
        rule("forward", "meta nfproto ipv6 jump ipv6_forward", "insert"),
        f"add counter {TABLE} ipv6_forward_drop",
        rule("ipv6_forward", "ct state invalid counter name ipv6_forward_drop drop"),
    ]


def fragment_guard():
    return [
        f"add chain {TABLE} ipv6_fragments "
        "{ type filter hook prerouting priority -460; policy accept; }",
        f"add counter {TABLE} ipv6_fragment_drop",
        rule(
            "ipv6_fragments",
            "meta nfproto ipv6 exthdr frag exists counter name ipv6_fragment_drop drop",
        ),
    ]


def services(simulator):
    destination = f"ip6 daddr {simulator}"
    return (
        f"{destination} tcp dport {{ 53, 5201, 8080 }}",
        f"{destination} udp dport {{ 53, 5201, 9000 }}",
        f"{destination} icmpv6 type echo-request",
    )


def finish(rules):
    return "\n".join([*rules, rule("ipv6_forward", "counter name ipv6_forward_drop drop"), ""])


def transit_rules(plan, outward, return_path, *, mss=False):
    simulator = plan["simulation"]
    result = []
    if mss:
        for path in (outward, return_path):
            result.append(
                rule(
                    "ipv6_forward",
                    f"{path} tcp flags & syn == syn tcp option maxseg size "
                    f"> {MSS} tcp option maxseg size set {MSS}",
                )
            )
    for match in services(simulator):
        result.append(
            rule(
                "ipv6_forward",
                f"{outward} {match} ct direction original "
                "ct state { new, established } counter accept",
            )
        )
    result += [
        rule(
            "ipv6_forward",
            f"{return_path} ip6 saddr {simulator} "
            "ct state established ct direction reply counter accept",
        ),
        rule(
            "ipv6_forward",
            f"{return_path} {ERRORS} ct state related "
            f"ct original ip6 daddr {simulator} counter accept",
        ),
        rule(
            "ipv6_forward",
            f"{outward} {ERRORS} ct state related ct original ip6 daddr {simulator} counter accept",
        ),
    ]
    return result


def control(chains, interface):
    for chain, direction in chains:
        yield rule(
            chain,
            f'{direction}name "{interface}" {ND} ip6 saddr {{ fe80::/10, 2001:db8::/32 }} accept',
        )
        yield rule(chain, f'{direction}name "{interface}" {DAD} accept')
        yield rule(
            chain, f'{direction}name "{interface}" {MLD} ip6 saddr {{ fe80::/10, :: }} accept'
        )


def ppp_controls(interface, *, server):
    # The device group is set only after comparing NAS, circuit, accounting and PPP identity.
    active = " != 0"
    local, remote = (547, 546) if server else (546, 547)
    rules = []
    for chain, direction, sport, dport in (
        ("pd_input", "iif", remote, local),
        ("pd_output", "oif", local, remote),
    ):
        path = f'{direction}name "{interface}"'
        rules += [
            rule(chain, f"{path} {ND} ip6 saddr fe80::/10 accept"),
            rule(chain, f"{path} {DAD} accept"),
            rule(chain, f"{path} {MLD} ip6 saddr {{ fe80::/10, :: }} accept"),
            rule(
                chain,
                f"{path} meta {direction}group{active} ip6 saddr fe80::/10 "
                f"ip6 daddr {{ fe80::/10, ff02::1:2 }} udp sport {sport} udp dport {dport} accept",
            ),
        ]
    return rules


def endpoint_chains():
    return [
        f"add chain {TABLE} pd_input",
        f"add chain {TABLE} pd_output",
        rule("input", "meta nfproto ipv6 jump pd_input", "insert"),
        rule("output", "meta nfproto ipv6 jump pd_output", "insert"),
        f"add counter {TABLE} ipv6_control_drop",
    ]


def lease_sets(key):
    return [
        f"add set {TABLE} pd_dev_{key} {{ type iface_index . devgroup; flags timeout; }}",
        f"add set {TABLE} pd_net_{key} {{ type ipv6_addr; flags interval,timeout; }}",
    ]


def lease_key(subscriber):
    return subscriber.lower().replace("-", "_")


def bng_policy(plan, node, circuits):
    rules = [
        *family_chain(),
        *fragment_guard(),
        *endpoint_chains(),
        *ppp_controls("ppp*", server=True),
    ]
    rules += [
        rule(chain, f'{direction}name "ppp*" counter name ipv6_control_drop drop')
        for chain, direction in (("pd_input", "iif"), ("pd_output", "oif"))
    ]
    edge = next(row["device"] for row in plan["routes"] if row["node"] == node and row["gateway"])
    for sub in sorted(circuits):
        key = lease_key(sub)
        rules += lease_sets(key)
        up = f'oifname "{edge}" meta iif . meta iifgroup @pd_dev_{key} ip6 saddr @pd_net_{key}'
        down = f'iifname "{edge}" meta oif . meta oifgroup @pd_dev_{key} ip6 daddr @pd_net_{key}'
        rules += transit_rules(plan, up, down)
    return finish(rules)


def cpe_policy(plan, circuit):
    lan, ppp = circuit["lan"], PPP_DEVICE
    rules = [
        *family_chain(),
        *fragment_guard(),
        *endpoint_chains(),
        *lease_sets("lan"),
        *ppp_controls(ppp, server=False),
        *control((("pd_input", "iif"), ("pd_output", "oif")), lan),
    ]
    rules += [
        rule(
            "pd_input",
            f'iifname "{lan}" icmpv6 type nd-router-solicit '
            "ip6 hoplimit 255 ip6 saddr { fe80::/10, :: } accept",
        ),
        rule(
            "pd_output",
            f'oifname "{lan}" icmpv6 type nd-router-advert '
            "ip6 hoplimit 255 ip6 saddr fe80::/10 accept",
        ),
        rule("pd_input", f'iifname "{lan}" ip6 saddr @pd_net_lan udp dport 53 accept'),
        rule("pd_input", f'iifname "{lan}" ip6 saddr @pd_net_lan tcp dport 53 accept'),
        rule("pd_input", f'iifname "{lan}" counter name ipv6_control_drop drop'),
        rule(
            "pd_input",
            f'iifname "{ppp}" meta iif . meta iifgroup @pd_dev_lan '
            f"ip6 saddr {plan['simulation']} ip6 daddr @pd_net_lan ct state established accept",
        ),
        rule(
            "pd_input",
            f'iifname "{ppp}" meta iif . meta iifgroup @pd_dev_lan '
            f"ip6 daddr @pd_net_lan {ERRORS} ct state related accept",
        ),
        rule(
            "pd_output",
            f'oifname "{ppp}" meta oif . meta oifgroup @pd_dev_lan '
            f"ip6 saddr @pd_net_lan ip6 daddr {plan['simulation']} "
            "meta l4proto { tcp, udp } th dport 53 accept",
        ),
        rule("pd_input", f'iifname "{ppp}" counter name ipv6_control_drop drop'),
        rule("pd_output", f'oifname "{ppp}" counter name ipv6_control_drop drop'),
    ]
    rules += transit_rules(
        plan,
        f'iifname "{lan}" meta oif . meta oifgroup @pd_dev_lan ip6 saddr @pd_net_lan',
        f'oifname "{lan}" meta iif . meta iifgroup @pd_dev_lan ip6 daddr @pd_net_lan',
        mss=True,
    )
    return finish(rules)


def provider_policy(plan, node):
    rules = [*family_chain(), *fragment_guard()]
    outside = "up0" if node == "edge-01" else "internet0"
    sources = [
        (route["device"], network)
        for network in plan["pools"].values()
        for route in plan["routes"]
        if route["node"] == node and route["prefix"] == network
    ]
    if node == "upstream-01":
        sources = [("edge0", plan["parent"])]
    for interface, network in sources:
        rules += transit_rules(
            plan,
            f'iifname "{interface}" oifname "{outside}" ip6 saddr {network}',
            f'iifname "{outside}" oifname "{interface}" ip6 daddr {network}',
        )
    return finish(rules)


def endpoint_policy(plan):
    simulator = plan["simulation"]
    source = plan["parent"]
    incoming = endpoint(plan["links"]["upstream-internet"], "INTERNET-01")["interface"]
    rows = [*fragment_guard(), *endpoint_chains()]
    for match in services(simulator):
        rows.append(rule("pd_input", f'iifname "{incoming}" ip6 saddr {source} {match} accept'))
    upstream = endpoint(plan["links"]["upstream-internet"], "UPSTREAM-01")["addresses"]
    peer = next(address.split("/")[0] for address in upstream if ":" in address)
    rows += [
        rule("pd_input", f'iifname "{incoming}" ip6 saddr {peer} icmpv6 type echo-request accept'),
        *control((("pd_input", "iif"),), incoming),
        rule("pd_input", f'iifname "{incoming}" {ERRORS} ct state related accept'),
        rule("pd_input", f"ip6 daddr {simulator} counter name ipv6_control_drop drop"),
    ]
    return "\n".join([*rows, ""])


def host_policy(circuit, lan, router):
    rows = [*fragment_guard(), *endpoint_chains()]
    rows += [
        rule(
            "pd_input",
            f'iifname "{lan}" ip6 saddr {router} ip6 hoplimit 255 '
            "icmpv6 type nd-router-advert accept",
        ),
        rule("pd_input", "icmpv6 type nd-router-advert counter name ipv6_control_drop drop"),
        rule("pd_input", "udp sport 547 counter name ipv6_control_drop drop"),
    ]
    if circuit["host"] == circuit["cpe"]:
        raise ValueError("host and CPE must be distinct")
    return "\n".join([*rows, ""])


def render(profile, inventory):
    plan = build_routes(profile, inventory)
    book = pppoe_plan(profile, inventory)
    files = {"ipv6.json": json.dumps(plan["routes"], indent=2) + "\n"}
    for node, bng in book["bngs"].items():
        pool = plan["pools"][node]
        # All inventory-approved terminals have empty gates on both full-profile
        # BNGs. Runtime ownership and Class still determine which may open.
        files[f"{node}.nft"] = bng_policy(plan, node, book["subscribers"])
        files[f"{node}.conf"] = bng_config(bng, ipv6_pool=pool)
    for sub, circuit in book["subscribers"].items():
        files[f"{circuit['cpe']}.nft"] = cpe_policy(plan, circuit)
        files[f"{circuit['cpe']}.peer"] = cpe_config(
            {**circuit, "subscriber": sub},
            book["bngs"][circuit["home"]],
            ipv6=True,
        )
    files.update(
        {f"{node}.nft": provider_policy(plan, node) for node in ("edge-01", "upstream-01")}
    )
    files["internet-01.nft"] = endpoint_policy(plan)
    return plan, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--routes-only", action="store_true")
    args = parser.parse_args()
    for profile in PROFILES if args.check else (args.profile,):
        inventory = load_inventory(args.inventory)
        plan, files = render(profile, inventory)
        if args.check:
            if (plan, files) != render(profile, load_inventory(args.inventory)):
                raise ValueError("IPv6 render is nondeterministic")
        else:
            output = ROOT / "generated" / "ipv6" / profile
            output.mkdir(parents=True, exist_ok=True)
            for name, body in files.items():
                (output / name).write_text(body)
        print(
            f"{profile}: {len(plan['pools'])} pools, {len(plan['routes'])} routes"
            + ("" if args.routes_only else f", {len(files)} artifacts")
        )


if __name__ == "__main__":
    main()
