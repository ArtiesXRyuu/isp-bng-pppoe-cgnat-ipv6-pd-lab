"""Compile a validated inventory into one deterministic Stage 03 access plan."""

import argparse
import hashlib
import re

from automation.ipam.validate import DEFAULT_INVENTORY, InventoryError, load_inventory
from automation.stage02 import ROOT
from automation.topology import PROFILES, dump_yaml, make_plan

C_MTU = 1500
TAG_BYTES = 4
S_MTU = C_MTU + TAG_BYTES
TRUNK_MTU = S_MTU + TAG_BYTES
PPP_OVERHEAD = 8
PPP_IP_MTU = C_MTU - PPP_OVERHEAD
AGG_BRIDGE = "sbr"
ACCESS_BRIDGE = "cbr"
RESERVED = {"lo", "eth0", "mgmt0"}


def require(condition, message):
    if not condition:
        raise InventoryError(message)


def interface_name(value):
    require(
        re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,14}", value) and value not in RESERVED,
        f"invalid or reserved access interface: {value}",
    )
    return value


def wan_mac(cpe, override=None):
    digest = hashlib.sha256(cpe.encode()).digest()[:5]
    value = override if override is not None else "02:" + digest.hex(":")
    require(
        re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}", value) and int(value[:2], 16) & 3 == 2,
        f"{cpe}: WAN MAC must be locally administered unicast",
    )
    return value


def name_map(links):
    return {
        link["id"]: {
            end["node"].lower(): interface_name(end["interface"]) for end in link["endpoints"]
        }
        for link in links
        if link["kind"] in {"qinq", "access"}
    }


def make_access_plan(profile, inventory):
    plan = make_plan(profile, inventory)
    links = name_map(plan["links"])
    roles = {name: node["role"] for name, node in plan["nodes"].items()}
    aggs = [name for name, role in roles.items() if role == "aggregation"]
    require(len(aggs) == 1, "the access fabric must have exactly one aggregation bridge")
    agg = aggs[0]
    bngs = sorted(name for name, role in roles.items() if role == "bng")
    by_sub = {row["id"]: row for row in inventory["subscribers"]}
    assignments = {row["subscriber"]: row for row in inventory["vlans"]["access"]}
    services = {row["switch"].lower(): row for row in inventory["vlans"]["service_tags"]}
    macs = [
        wan_mac(row["cpe"], assignments[row["id"]].get("wan_mac"))
        for row in inventory["subscribers"]
    ]
    require(len(set(macs)) == len(macs), "duplicate subscriber WAN MAC")

    switches, circuits, traces = {}, [], []
    terminals = {name: {} for name in bngs}
    agg_ports = {}
    remaining = set(links)
    customer_ports = set()
    for sub_id in sorted(plan["subscribers"]):
        sub = by_sub[sub_id]
        item = assignments[sub_id]
        cpe, switch, home = (sub[k].lower() for k in ("cpe", "access_switch", "home_bng"))
        service = services[switch]
        cvid, svid = item["c_vlan"], service["s_vlan"]
        require(
            all(
                isinstance(tag, int) and not isinstance(tag, bool) and 2 <= tag <= 4094
                for tag in (cvid, svid)
            )
            and cvid != svid,
            f"{sub_id}: invalid S/C VLAN combination; VLAN 1 and identical tags are reserved",
        )
        access, uplink = links.get(item["link"], {}), links.get(service["uplink"], {})
        require(
            access.keys() == {cpe, switch} and uplink.keys() == {switch, agg},
            f"{sub_id}: incomplete access or aggregation trunk",
        )
        require(home in bngs, f"{sub_id}: home BNG missing")
        require((switch, access[switch]) not in customer_ports, f"{sub_id}: duplicate access port")
        customer_ports.add((switch, access[switch]))
        remaining.discard(item["link"])
        remaining.discard(service["uplink"])
        sw = switches.setdefault(
            switch,
            {
                "uplink": uplink[switch],
                "outer": f"s{svid}",
                "s_vlan": svid,
                "bridge": ACCESS_BRIDGE,
                "customers": {},
            },
        )
        require(
            all(v["c_vlan"] != cvid for v in sw["customers"].values()),
            f"{sub_id}: duplicate C-VLAN in {switch}",
        )
        tag = (svid, cvid)
        tags = agg_ports.setdefault(uplink[agg], [])
        require(tag not in tags, f"{sub_id}: duplicate S/C pair")
        tags.append(tag)
        customer = {
            "subscriber": sub_id,
            "cpe": cpe,
            "wan": access[cpe],
            "switch": switch,
            "port": access[switch],
            "home": home,
            "s_vlan": svid,
            "c_vlan": cvid,
            "mac": wan_mac(sub["cpe"], item.get("wan_mac")),
            "agg_port": uplink[agg],
        }
        sw["customers"][access[switch]] = customer
        circuits.append(customer)

    all_tags = sorted(tag for tags in agg_ports.values() for tag in tags)
    for bng in bngs:
        trunks = [(key, links[key]) for key in remaining if links[key].keys() == {agg, bng}]
        require(len(trunks) == 1, f"{bng}: expected exactly one aggregation trunk")
        key, trunk = trunks[0]
        remaining.remove(key)
        require(trunk[bng] == "access0", f"{bng}: expected access0")
        require(trunk[agg] not in agg_ports, f"{bng}: duplicate aggregation port")
        agg_ports[trunk[agg]] = all_tags
        for circuit in circuits:
            svid, cvid = circuit["s_vlan"], circuit["c_vlan"]
            outer, inner = f"s{svid}", f"s{svid}c{cvid}"
            terminals[bng][circuit["subscriber"]] = {
                "subscriber": circuit["subscriber"],
                "access_switch": circuit["switch"],
                "customer_port": circuit["port"],
                "s_vlan": svid,
                "c_vlan": cvid,
                "bng": bng,
                "role": "home" if bng == circuit["home"] else "standby",
                "outer": outer,
                "inner": inner,
                "profile": profile,
                "trunk": trunk[bng],
                "agg_port": trunk[agg],
            }
            traces.append(terminals[bng][circuit["subscriber"]])
    require(
        not remaining, f"unexpected access fabric links (no redundant Layer 2 paths): {remaining}"
    )
    require(
        len(circuits) == (2 if profile == "smoke" else 6),
        f"{profile}: incomplete subscriber access plan",
    )

    for name, virtual in [
        (agg, [AGG_BRIDGE]),
        *((sw, [v["bridge"], v["outer"]]) for sw, v in switches.items()),
        *(
            (bng, {v[field] for v in vals.values() for field in ("outer", "inner")})
            for bng, vals in terminals.items()
        ),
    ]:
        for interface in virtual:
            interface_name(interface)
            require(
                interface not in plan["nodes"][name]["interfaces"],
                f"{name}: generated interface {interface} conflicts with inventory",
            )

    return {
        "profile": profile,
        "circuits": circuits,
        "switches": switches,
        "aggregation": {"node": agg, "bridge": AGG_BRIDGE, "ports": agg_ports},
        "bngs": terminals,
        "termination": traces,
        "mtu": {
            "customer": C_MTU,
            "inner": C_MTU,
            "outer": S_MTU,
            "trunk": TRUNK_MTU,
            "ppp_ip_target": PPP_IP_MTU,
        },
    }


def render(profile, inventory):
    access = make_access_plan(profile, inventory)
    # Use lists on disk, independent of Python set/tuple representation.
    access["aggregation"]["ports"] = {
        port: [list(tag) for tag in tags] for port, tags in access["aggregation"]["ports"].items()
    }
    return dump_yaml(access), dump_yaml({"termination": access["termination"]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--inventory", type=type(DEFAULT_INVENTORY), default=DEFAULT_INVENTORY)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        inventory = load_inventory(args.inventory)
        for profile in PROFILES if args.check else (args.profile,):
            plan, termination = render(profile, inventory)
            if args.check:
                if (plan, termination) != render(profile, load_inventory(args.inventory)):
                    raise InventoryError("nondeterministic access render")
            else:
                output = ROOT / "generated" / profile
                (output / "bng").mkdir(parents=True, exist_ok=True)
                (output / "access.yml").write_text(plan)
                (output / "bng/vlan-map.yml").write_text(termination)
            count = len(make_access_plan(profile, inventory)["circuits"])
            print(f"{profile}: {count} active access circuits; static validation complete")
    except (InventoryError, OSError, KeyError, ValueError) as exc:
        parser.exit(1, f"Access configuration failed: {exc}\n")


if __name__ == "__main__":
    main()
