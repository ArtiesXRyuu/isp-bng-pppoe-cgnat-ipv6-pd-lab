"""Generate Containerlab 0.83.0 topology and derive the baseline network plan."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.request import urlopen

import yaml
from jsonschema import Draft7Validator, ValidationError

from automation.ipam.validate import DEFAULT_INVENTORY, InventoryError, load_inventory
from automation.stage02 import IMAGE_ROLES, PROJECT, ROOT, image_family, image_name, load_lock

PROFILES = ("smoke", "full")
MANAGEMENT_DEVICE = "eth0"
PPP_ROLES = {"bng", "cpe"}
SIZES = {"smoke": (13, 11), "full": (24, 23)}
MANAGEMENT_SYSCTLS = {
    "net.ipv4.ip_forward": "0",
    "net.ipv6.conf.all.forwarding": "0",
    "net.ipv6.conf.all.accept_ra": "0",
    "net.ipv6.conf.default.accept_ra": "0",
}


def service_status(role):
    if role in {"aaa", "database"}:
        return "aaa-capable"
    return "lifecycle-only" if IMAGE_ROLES[role] == "lifecycle" else "baseline-only"


def make_plan(profile, inventory):
    if profile not in PROFILES:
        raise InventoryError(f"unsupported deployment profile {profile!r}; choose smoke or full")
    selected = inventory["profiles"][profile]
    selected_ids = set(selected["nodes"])
    nodes = {}
    for row in inventory["nodes"]:
        if row["id"] not in selected_ids:
            continue
        name = row["id"].lower()
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,30}", name) or name in nodes:
            raise InventoryError(f"unsafe or conflicting Containerlab node name: {row['id']}")
        if row["role"] not in IMAGE_ROLES or not set(row["requires"]) <= selected_ids:
            raise InventoryError(f"{row['id']}: missing image mapping or profile dependencies")
        nodes[name] = row
    if {row["id"] for row in nodes.values()} != selected_ids:
        raise InventoryError("selected deployment nodes are missing from the inventory")

    links = []
    used = set()
    for link in inventory["links"]:
        if not all(end["node"] in selected_ids for end in link["endpoints"]):
            continue
        for end in link["endpoints"]:
            interface = end["interface"]
            endpoint = (end["node"].lower(), interface)
            if interface in {MANAGEMENT_DEVICE, "mgmt0", "lo"} or not re.fullmatch(
                r"[A-Za-z][A-Za-z0-9_-]{0,14}", interface
            ):
                raise InventoryError(
                    f"{link['id']}: reserved or invalid Linux interface {interface}"
                )
            if endpoint in used:
                raise InventoryError(f"{link['id']}: duplicate endpoint {endpoint}")
            used.add(endpoint)
        links.append(link)
    if (len(nodes), len(links)) != SIZES[profile]:
        raise InventoryError(f"{profile}: expected {SIZES[profile]} nodes/links")

    networks = {row["id"]: row for row in inventory["networks"]}
    management = networks["management"]["prefixes"][0]
    return {
        "profile": profile,
        "name": f"isp-bng-{profile}",
        "network": f"isp-bng-{profile}-mgmt",
        "bridge": f"ibng-{profile}",
        "management": management,
        "reserved_networks": [
            prefix
            for row in inventory["networks"]
            if row["domain"] in {"management", "provider"}
            for prefix in row["prefixes"]
        ],
        "nodes": nodes,
        "links": links,
        "subscribers": selected["subscribers"],
    }


def node_capabilities(plan, node):
    return (
        ["NET_ADMIN", "SYS_ADMIN"]
        if plan.get("bgp") and node in {"EDGE-01", "UPSTREAM-01"}
        else ["NET_ADMIN"]
    )


def topology(plan, instance=None):
    nodes = {}
    for name, node in plan["nodes"].items():
        tags = {
            "org.isp-bng-lab.project": PROJECT,
            "org.isp-bng-lab.profile": plan["profile"],
            "org.isp-bng-lab.readiness": service_status(node["role"]),
        }
        if instance is not None:
            tags["org.isp-bng-lab.instance"] = instance
        nodes[name] = {
            "image": image_name(image_family(plan, node["role"])),
            "mgmt-ipv4": node["management_ip"],
            "labels": tags,
        }
        if name == "nms-01" and plan.get("monitoring"):
            from automation.observability import RUNTIME, TMPFS

            nodes[name].update(cpu=1, memory="768m", tmpfs={RUNTIME: TMPFS})
        if node["role"] == "database" and instance is not None:
            from automation.aaa import database_storage
            from automation.subscriber_manager.database import DB_DIR

            mount = database_storage(plan["profile"], instance) / "postgres"
            nodes[name]["binds"] = [f"{mount}:{DB_DIR}"]
        if name == "cgn-01" and instance is not None and plan.get("cgnat"):
            from automation.cgnat import evidence_storage
            from automation.render_cgnat import EVIDENCE_DIR

            nodes[name]["binds"] = [f"{evidence_storage(plan['profile'], instance)}:{EVIDENCE_DIR}"]
        if plan.get("bgp") and node["id"] in {"EDGE-01", "UPSTREAM-01"}:
            nodes[name]["cap-add"] = node_capabilities(plan, node["id"])
        if node["role"] in PPP_ROLES:
            nodes[name]["devices"] = ["/dev/ppp"]
    return {
        "name": plan["name"],
        "prefix": "clab",
        "mgmt": {
            "network": plan["network"],
            "bridge": plan["bridge"],
            "driver": "bridge",
            "external-access": False,
            "ipv4-subnet": plan["management"],
        },
        "topology": {
            "defaults": {
                "kind": "linux",
                "user": "65534:65534",
                "image-pull-policy": "never",
                "restart-policy": "no",
                "privileged": False,
                "cap-add": ["NET_ADMIN"],
                "sysctls": MANAGEMENT_SYSCTLS.copy(),
            },
            "nodes": nodes,
            "links": [
                {
                    "endpoints": [
                        f"{end['node'].lower()}:{end['interface']}" for end in link["endpoints"]
                    ]
                }
                for link in plan["links"]
            ],
        },
    }


def validate_topology(candidate, plan, instance=None):
    # Positive allowlist: reject extra schema-valid capabilities, mounts, commands or adapters.
    if candidate != topology(plan, instance):
        raise InventoryError("topology differs from generated Stage 02 ownership/network policy")


def dump_yaml(value):
    return yaml.safe_dump(value, sort_keys=False)


def verify_schema(payload, pin):
    if hashlib.sha256(payload).hexdigest() != pin["sha256"]:
        raise InventoryError("upstream Containerlab schema checksum mismatch")
    # Python's regex engine does not implement ECMAScript Unicode categories.
    # Normalize the combined letter/number class for the ASCII names we emit.
    content = payload.decode("utf-8").replace(r"[\\p{N}\\p{L}]", r"[^\\W_]")
    return Draft7Validator(json.loads(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    parser.add_argument("--check", action="store_true", help="check both profiles against upstream")
    args = parser.parse_args()
    try:
        inventory = load_inventory(args.inventory)
        if args.check:
            pin = load_lock()["stage02"]["containerlab_schema"]
            with urlopen(pin["url"], timeout=20) as response:
                validator = verify_schema(response.read(), pin)
            for profile in PROFILES:
                plan = make_plan(profile, inventory)
                candidate = topology(plan)
                rendered = dump_yaml(candidate)
                validator.validate(yaml.safe_load(rendered))
                validate_topology(candidate, plan)
                if rendered != dump_yaml(
                    topology(make_plan(profile, load_inventory(args.inventory)))
                ):
                    raise InventoryError(f"{profile}: nondeterministic rendering")
                nodes, links = len(plan["nodes"]), len(plan["links"])
                print(f"{profile}: {nodes} nodes, {links} links; schema passed")
        else:
            plan = make_plan(args.profile, inventory)
            output = ROOT / "generated" / f"{args.profile}.clab.yml"
            output.parent.mkdir(exist_ok=True)
            output.write_text(dump_yaml(topology(plan)), encoding="utf-8")
            print(output.relative_to(ROOT))
    except (InventoryError, OSError, ValueError, ValidationError) as exc:
        parser.exit(1, f"Topology failed: {exc}\n")


if __name__ == "__main__":
    sys.exit(main())
