"""Render inventory-driven, secret-free BNG and CPE profiles."""

import argparse
import json
import re
from ipaddress import IPv4Address, IPv4Network, ip_interface
from pathlib import Path
from string import Template

from automation.ipam.validate import DEFAULT_INVENTORY, InventoryError, load_inventory
from automation.render_access import PPP_IP_MTU, make_access_plan
from automation.stage02 import ROOT
from automation.topology import PROFILES

SERVICE = "isp-broadband"
PPP_DEVICE = "ppp-lab"
TCP_MSS = PPP_IP_MTU - 40
ICMP_PAYLOAD = PPP_IP_MTU - 28
RUN_DIR = "/run/isp-pppoe"
BNG_BINARY = "/opt/accel-ppp/sbin/accel-pppd"
MODULE_DIR = "/opt/accel-ppp/lib/accel-ppp"
IPV6_MODULES = ("ipv6pool", "ipv6_nd", "ipv6_dhcp")
MODULES = ("log_file", "pppoe", "auth_chap_md5", "auth_pap", "radius", "shaper", "ippool")


def template(name, **values):
    return Template((ROOT / "configs" / name).read_text()).substitute(values)


def validate_pool(pool):
    subnet = IPv4Network(pool["ipv4_subnet"])
    peer, start, end = (IPv4Address(pool[f"ipv4_{field}"]) for field in ("peer", "start", "end"))
    if not subnet.network_address < start <= end < subnet.broadcast_address or not (
        subnet.network_address < peer < subnet.broadcast_address and not start <= peer <= end
    ):
        raise InventoryError("invalid IPCP pool bounds or local peer overlap")
    return peer, start, end


def pppoe_plan(profile, inventory):
    access = make_access_plan(profile, inventory)
    by_id = {s["id"]: s for s in inventory["subscribers"]}
    addresses = {row["id"].lower(): row["management_ip"] for row in inventory["nodes"]}
    pools = {p["bng"].lower(): p for p in inventory["pools"]["per_bng"]}
    subscribers = {}
    bngs = {}
    for name, entries in access["bngs"].items():
        home = {sub: row["inner"] for sub, row in entries.items() if row["role"] == "home"}
        peer, start, end = validate_pool(pools[name])
        if not home or int(end) - int(start) + 1 < len(home):
            raise InventoryError(f"{name}: insufficient IPCP pool capacity")
        bngs[name] = {
            "ac": f"isp-{name}",
            "address": addresses[name],
            "aaa": addresses["aaa-01"],
            "peer": str(peer),
            "start": str(start),
            "end": str(end),
            "interfaces": home,
        }
    for row in access["circuits"]:
        key = row["subscriber"]
        cpe = row["cpe"]
        links = [
            link
            for link in inventory["links"]
            if link["kind"] == "subscriber-lan"
            and any(e["node"].lower() == cpe for e in link["endpoints"])
        ]
        if len(links) != 1 or row["wan"] != "wan0":
            raise InventoryError(f"{key}: expected one LAN and wan0")
        ends = links[0]["endpoints"]
        local = next(e for e in ends if e["node"].lower() == cpe)
        host = next(e for e in ends if e != local)
        subscribers[key] = {
            **row,
            "account_status": by_id[key]["account_status"],
            "lan": local["interface"],
            "lan_local": str(ip_interface(local["addresses"][0]).ip),
            "host": host["node"].lower(),
            "host_ip": str(ip_interface(host["addresses"][0]).ip),
        }
    if sum(len(row["interfaces"]) for row in bngs.values()) != len(subscribers):
        raise InventoryError("each subscriber needs exactly one home PPPoE listener")
    return {"profile": profile, "bngs": bngs, "subscribers": subscribers}


def bng_config(
    bng,
    pap=False,
    pool_cap=None,
    *,
    radius_key="@INSTANCE_RADIUS@",
    dae_key="@INSTANCE_DAE@",
    ipv6_pool=None,
):
    tail = bng["end"] if pool_cap is None else str(IPv4Address(bng["start"]) + pool_cap - 1)
    if not IPv4Address(bng["start"]) <= IPv4Address(tail) <= IPv4Address(bng["end"]):
        raise InventoryError("test pool exceeds the inventory range")
    if any(not re.fullmatch(r"s[0-9]+c[0-9]+", name) for name in bng["interfaces"].values()):
        raise InventoryError("PPPoE requires home terminal VLAN interfaces")
    return template(
        "bng/accel-ppp.conf.in",
        auth_module="auth_pap" if pap else "auth_chap_md5",
        limit=bng.get("session_limit", max(1, len(bng["interfaces"]))),
        ac=bng["ac"],
        service=SERVICE,
        peer=bng["peer"],
        interfaces="\n".join(f"interface={name}" for name in bng["interfaces"].values()),
        range=f"{bng['start']}-{tail.rsplit('.', 1)[1]}",
        address=bng["address"],
        aaa=bng["aaa"],
        radius_key=radius_key,
        dae_key=dae_key,
        ipv6_modules="\n".join(IPV6_MODULES) + "\n" if ipv6_pool else "",
        ipv6_ppp=(
            "ipv6=allow\nipv6-intf-id=0:0:0:1\nipv6-accept-peer-intf-id=1"
            if ipv6_pool
            else "ipv6=deny"
        ),
        ipv6_config=(
            template("bng/ipv6-pool.conf.in", pool=ipv6_pool)
            + "\n"
            + template("bng/ipv6-dhcp.conf.in", server=bng["ac"].split("-")[-1])
            if ipv6_pool
            else ""
        ),
    )


def cpe_config(
    circuit,
    bng,
    generation="render-only",
    *,
    service=SERVICE,
    user=None,
    pap=False,
    once=False,
    ipv6=False,
):
    return template(
        "cpe/peers/subscriber.in",
        wan=circuit["wan"],
        service=service,
        ac=bng["ac"],
        subscriber=user or circuit["subscriber"],
        hostuniq=generation if generation != "render-only" else "000000000000000000000000",
        generation=generation,
        ipv6_options=(
            f"ipv6 ::{int(circuit['subscriber'].split('-')[-1]) + 16:x},::1" if ipv6 else "noipv6"
        ),
        auth_options="refuse-chap" if pap else "refuse-pap",
        retry_options="nopersist\nmaxfail 1" if once else "persist\nholdoff 3\nmaxfail 2",
    )


def render(profile, inventory):
    plan = pppoe_plan(profile, inventory)
    return {
        "plan.json": json.dumps(plan, indent=2) + "\n",
        **{f"bng/{name}.conf": bng_config(bng) for name, bng in plan["bngs"].items()},
        **{
            f"cpe/{row['cpe']}.peer": cpe_config(row, plan["bngs"][row["home"]])
            for row in plan["subscribers"].values()
        },
        **{
            f"cpe/{row['cpe']}.dnsmasq": template(
                "cpe/dnsmasq.conf.in",
                lan_interface=row["lan"],
                lan_address=row["lan_local"],
            )
            for row in plan["subscribers"].values()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    try:
        for profile in PROFILES if args.check else (args.profile,):
            files = render(profile, load_inventory(args.inventory))
            if args.check:
                if files != render(profile, load_inventory(args.inventory)):
                    raise InventoryError("PPPoE rendering is nondeterministic")
            else:
                for name, content in files.items():
                    path = ROOT / "generated" / profile / "pppoe" / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(content)
            print(f"{profile}: {len(files)} secret-free PPPoE configuration files verified")
    except (InventoryError, OSError, ValueError) as exc:
        parser.exit(1, f"PPPoE rendering failed: {exc}\n")


if __name__ == "__main__":
    main()
