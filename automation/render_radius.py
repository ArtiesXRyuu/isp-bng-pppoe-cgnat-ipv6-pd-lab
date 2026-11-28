"""Render deterministic Stage 05 configuration from the saved inventory."""

import argparse
import json
from ipaddress import IPv4Address
from pathlib import Path
from string import Template

import yaml

from automation.ipam.validate import DEFAULT_INVENTORY, InventoryError, load_inventory
from automation.render_pppoe import pppoe_plan
from automation.stage02 import ROOT
from automation.topology import PROFILES, make_plan

CONFIG = ROOT / "configs/radius"
DATABASE = ROOT / "database"
RADIUS_DIR = "/run/isp-aaa"
SERVICE_HOSTS = ("bng-01", "bng-02", "aaa-01", "db-01")


def aaa_plan(profile, inventory):
    nodes = make_plan(profile, inventory)["nodes"]
    full_nodes = make_plan("full", inventory)["nodes"]
    addresses = {
        name: str(IPv4Address(full_nodes[name]["management_ip"])) for name in SERVICE_HOSTS
    }
    hosts = {name: ip for name, ip in addresses.items() if name in nodes}
    for required in ("aaa-01", "db-01", "bng-01"):
        if required not in hosts:
            raise InventoryError(f"missing Stage 05 host {required}")
    profiles = {
        name: [p["download_mbps"] * 1000, p["upload_mbps"] * 1000]
        for name, p in inventory["service_profiles"].items()
    }
    full = pppoe_plan("full", inventory)
    records = [
        [s["id"], s["account_status"], s["service_profile"]] for s in inventory["subscribers"]
    ]
    for fixture in yaml.safe_load((DATABASE / "seed/subscribers.yml").read_text()):
        records.append([fixture["username"], fixture["status"], fixture["profile"]])
    circuits = [
        [
            sub,
            full["bngs"][row["home"]]["ac"],
            addresses[row["home"]],
            full["bngs"][row["home"]]["interfaces"][sub],
            row["mac"],
            full["bngs"][row["home"]]["start"],
            full["bngs"][row["home"]]["end"],
        ]
        for sub, row in full["subscribers"].items()
    ]
    return {"hosts": hosts, "profiles": profiles, "subscribers": records, "circuits": circuits}


def render(profile, inventory, *, directory=RADIUS_DIR, secrets=None, pap=False):
    book = aaa_plan(profile, inventory)
    hosts = book["hosts"]
    secrets = secrets or {}
    names = [name for name in hosts if name.startswith("bng-")]
    clients = "\n".join(
        f"client {name} {{\n"
        f"    ipaddr = {hosts[name]}/32\n"
        f'    secret = "{secrets.get(name, "@INSTANCE_" + name.upper() + "@")}"\n'
        "    require_message_authenticator = yes\n"
        "    limit_proxy_state = yes\n"
        "}\n"
        for name in names
    )
    checks = [
        f'(&Packet-Src-IP-Address == {hosts[name]} && &NAS-Identifier == "isp-{name}")'
        for name in names
    ]
    principal = ", ".join(
        f"'%{{{attribute}}}'"
        for attribute in (
            "User-Name",
            "Packet-Src-IP-Address",
            "NAS-Identifier",
            "NAS-IP-Address",
            "Called-Station-Id",
            "Calling-Station-Id",
        )
    )
    values = {
        "directory": directory,
        "clients": clients,
        "aaa": hosts["aaa-01"],
        "db": hosts["db-01"],
        "sql_password": secrets.get("sql", "@INSTANCE_SQL@"),
        "principal": principal,
        "nas_checks": "    if (!(" + " || ".join(checks) + ")) {\n        reject\n    }",
        "auth_module": "pap" if pap else "chap",
        "auth_type": "PAP" if pap else "CHAP",
        "pap_module": "pap {}" if pap else "",
    }
    result = {
        path: Template((CONFIG / f"{path}.in").read_text()).substitute(values)
        for path in (
            "radiusd.conf",
            "clients.conf",
            "sql.conf",
            "site.conf",
            "subscriber-authorization",
        )
    }
    result["dictionary"] = (CONFIG / "dictionary").read_text()
    result["pg_hba.conf"] = (
        "local all postgres peer\n"
        "local isp_aaa isp_owner,isp_provision,isp_report scram-sha-256\n"
        f"host isp_aaa isp_radius {hosts['aaa-01']}/32 scram-sha-256\n"
    )
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    inventory = load_inventory(args.inventory)
    for profile in PROFILES if args.check else (args.profile,):
        files = render(profile, inventory)
        if args.check:
            if files != render(profile, load_inventory(args.inventory)):
                raise InventoryError("AAA rendering is nondeterministic")
        else:
            directory = ROOT / "generated" / "aaa" / profile
            directory.mkdir(parents=True, exist_ok=True)
            for name, data in files.items():
                (directory / name).write_text(data)
            (directory / "inventory.json").write_text(
                json.dumps(aaa_plan(profile, inventory), indent=2)
            )
        print(f"{profile}: {len(files)} secret-free AAA files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
