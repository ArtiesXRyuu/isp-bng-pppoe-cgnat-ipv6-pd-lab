"""Own one Stage 02 deployment, configure namespaces, and verify its isolation."""

import argparse
import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import time
import uuid
from contextlib import contextmanager
from ipaddress import ip_address, ip_interface, ip_network
from pathlib import Path

import yaml

from automation.access import configure_access, verify_access
from automation.images import bootstrap, build, verify_images
from automation.ipam.validate import DEFAULT_INVENTORY, InventoryError, load_inventory
from automation.lab_namespace import namespace_run
from automation.render_access import make_access_plan
from automation.runtime import (
    LabError,
    clab_executable,
    docker,
    docker_endpoint,
    gate,
    inspect_networks,
    local_docker_env,
    occupied_names,
    preflight,
    run,
)
from automation.stage02 import PROJECT, image_family, image_name, load_lock
from automation.topology import (
    MANAGEMENT_DEVICE,
    PPP_ROLES,
    PROFILES,
    dump_yaml,
    make_plan,
    node_capabilities,
    service_status,
    topology,
    validate_topology,
)

STATE_ROOT = Path("/var/lib/isp-bng-lab")
PROJECT_LABEL = f"org.{PROJECT}.project"
INSTANCE_LABEL = f"org.{PROJECT}.instance"
FIREWALL = "isp_bng_baseline"


def require(condition, message):
    if not condition:
        raise LabError(message)


def require_root(action):
    require(os.geteuid() == 0, f"{action} requires explicit execution as root on the isolated VM")


@contextmanager
def lab_lock(wait=0):
    STATE_ROOT.mkdir(mode=0o700, exist_ok=True)
    state = STATE_ROOT.stat()
    require(
        not STATE_ROOT.is_symlink() and state.st_uid == 0 and not (state.st_mode & 0o077),
        f"unsafe state directory permissions: {STATE_ROOT}",
    )
    with (STATE_ROOT / "lock").open("a", encoding="utf-8") as stream:
        deadline = time.monotonic() + wait
        while True:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise LabError("another Stage 02 lifecycle operation is running") from exc
                time.sleep(0.1)
        yield


def clab(action, path, *args, **options):
    env = {k: v for k, v in local_docker_env().items() if not k.startswith("CLAB_")}
    return run(
        clab_executable(),
        action,
        "--runtime",
        "docker",
        "--topo",
        path / "lab.clab.yml",
        *args,
        env=env,
        cwd=path,
        **options,
    )


def gateway(plan):
    return str(ip_network(plan["management"]).network_address + 1)


def container_ids(plan):
    prefix = f"clab-{plan['name']}-"
    by_prefix = docker("ps", "-a", "--filter", f"name=^/{prefix}", "--no-trunc", "-q")
    by_label = docker(
        "ps", "-a", "--filter", f"label=containerlab={plan['name']}", "--no-trunc", "-q"
    )
    return sorted(set(by_prefix.stdout.split()) | set(by_label.stdout.split()))


def verify_ownership(rows, plan, instance):
    expected = {f"clab-{plan['name']}-{name}": name for name in plan["nodes"]}
    resources = {}
    for row in rows:
        name = row["Name"].lstrip("/")
        tags = row["Config"]["Labels"] or {}
        require(
            name in expected
            and tags.get(PROJECT_LABEL) == PROJECT
            and tags.get(INSTANCE_LABEL) == instance
            and tags.get("containerlab") == plan["name"],
            f"ownership mismatch for {name}; refusing to modify resources",
        )
        resources[expected[name]] = row
    return resources


def owned_containers(plan, instance):
    ids = container_ids(plan)
    rows = json.loads(docker("container", "inspect", *ids).stdout) if ids else []
    return verify_ownership(rows, plan, instance)


def owned_network(plan, instance):
    rows = [row for row in inspect_networks() if row["Name"] == plan["network"]]
    require(len(rows) <= 1, "multiple Docker networks match management name")
    if not rows:
        return None
    row = rows[0]
    labels = row["Labels"] or {}
    require(
        labels.get(PROJECT_LABEL) == PROJECT
        and labels.get(INSTANCE_LABEL) == instance
        and row["Driver"] == "bridge"
        and row["Internal"]
        and not row["EnableIPv6"]
        and row["Options"].get("com.docker.network.bridge.name") == plan["bridge"]
        and {(r["Subnet"], r.get("Gateway")) for r in row["IPAM"]["Config"]}
        == {(plan["management"], gateway(plan))},
        "management network ownership, addressing or isolation mismatch",
    )
    return row


def save_state(path, plan, inventory, image_ids, instance):
    from automation.aaa import database_storage

    validation_run = os.environ.get("ISP_VALIDATION_RUN")
    require(
        validation_run is None or re.fullmatch(r"[0-9a-f]{32}", validation_run),
        "invalid validation run",
    )
    storage = database_storage(plan["profile"], instance)
    storage.mkdir(mode=0o700, parents=True)
    (storage / "postgres").mkdir(mode=0o711)
    if plan.get("cgnat"):
        (storage / "nat").mkdir(mode=0o700)
    path.mkdir(mode=0o700)
    (path / "inventory.json").write_text(json.dumps(inventory), encoding="utf-8")
    (path / "lab.clab.yml").write_text(dump_yaml(topology(plan, instance)), encoding="utf-8")
    (path / "instance.json").write_text(
        json.dumps(
            {
                "profile": plan["profile"],
                "instance": instance,
                "image_ids": image_ids,
                **({"validation_run": validation_run} if validation_run else {}),
                **({"cgnat": True} if plan.get("cgnat") else {}),
                **({"bgp": True} if plan.get("bgp") else {}),
                **({"monitoring": True} if plan.get("monitoring") else {}),
            }
        ),
        encoding="utf-8",
    )


def load_state(path, profile):
    info = json.loads((path / "instance.json").read_text())
    instance = info["instance"]
    require(
        re.fullmatch(r"[0-9a-f]{32}", instance) and info["profile"] == profile,
        "invalid deployment instance metadata",
    )
    inventory = load_inventory(path / "inventory.json")
    plan = make_plan(profile, inventory)
    if info.get("cgnat") is True:
        plan["cgnat"] = True
    if info.get("bgp") is True:
        require(info.get("cgnat") is True, "BGP needs the owned dual-stack plan")
        plan["bgp"] = True
    if info.get("monitoring") is True:
        require(profile == "full" and plan.get("bgp"), "monitoring requires full dual-stack BGP")
        plan["monitoring"] = True
    validate_topology(yaml.safe_load((path / "lab.clab.yml").read_text()), plan, instance)
    return plan, info


def remove_instance(path, plan, instance, clab_started):
    from automation.throughput import mutation_available

    mutation_available(path)
    rows = owned_containers(plan, instance)
    net = owned_network(plan, instance)
    if net:
        attachments = set(net.get("Containers") or {})
        require(
            attachments <= {row["Id"] for row in rows.values()},
            "foreign attachment on management network; refusing destroy",
        )
    if clab_started:
        if (path / "stage11-scale.json").exists():
            from automation.scale import cleanup_namespaces

            cleanup_namespaces(path, instance)
        if plan.get("monitoring"):
            from automation.observability import DESTROYING, monitor_lock, stop

            with monitor_lock(path):
                (path / DESTROYING).touch(mode=0o600)
                stop(path, instance, rows.get("nms-01"))
        if (path / "bgp.json").exists():
            from automation.cgnat_reconcile import stop

            stop(instance, "bgp")
        if (path / "ipv6.json").exists():
            from automation.cgnat_reconcile import stop

            stop(instance, "ipv6")
        if plan.get("cgnat") and (path / "cgnat.json").exists():
            from automation.cgnat_reconcile import stop

            stop(instance)
        if (path / "pppoe.json").exists():
            from automation.pppoe import stop_owned

            stop_owned(rows, execute)
        if (path / "aaa.json").exists() and {"aaa-01", "db-01"} <= rows.keys():
            from automation.aaa import AAA

            aaa = AAA(path, plan["profile"], instance, rows, execute, docker)
            if rows["db-01"]["State"]["Running"] and aaa.database_running():
                aaa.set_capacity(False)
            if rows["aaa-01"]["State"]["Running"]:
                aaa.stop_radius()
            if rows["db-01"]["State"]["Running"]:
                aaa.stop_db()
        running = [row["Id"] for row in rows.values() if row["State"]["Running"]]
        if running:
            docker("stop", "--timeout", "8", *running, timeout=30)
        clab("destroy", path, "--keep-mgmt-net", "--cleanup", timeout=180, capture=False)
    require(not owned_containers(plan, instance), "owned containers remain after cleanup")
    if net:
        docker("network", "rm", net["Id"])
    if (path / "resilience.json").is_file():
        from automation.aaa import database_storage
        from automation.nat_events import atomic_json

        archive = database_storage(plan["profile"], instance) / "resilience-final.json"
        atomic_json(archive, json.loads((path / "resilience.json").read_text()))
    shutil.rmtree(path)


def explicit_destroy(path, plan, expected_instance=None):
    if not path.exists():
        require(expected_instance is None, "specified deployment instance is absent")
        name_taken = occupied_names(plan) or any(
            row["Name"] == plan["network"] for row in inspect_networks()
        )
        require(not name_taken, "matching resources lack an instance record; refusing destroy")
        print(f"{plan['profile']}: no owned deployment to destroy")
        return
    saved_plan, info = load_state(path, plan["profile"])
    require(expected_instance in (None, info["instance"]), "deployment instance changed")
    remove_instance(path, saved_plan, info["instance"], (path / "clab-started").exists())
    print(f"Destroyed owned {plan['profile']} instance {info['instance']}")


def execute(row, *args, **options):
    return docker("exec", "-i", "--user", "0:0", row["Id"], *args, **options)


def addresses(row, interface):
    output = execute(row, "ip", "-d", "-j", "address", "show", "dev", interface, check=False)
    if output.returncode:
        return None
    return json.loads(output.stdout)[0]


def wait_for_links(plan, rows):
    pending = {(name, MANAGEMENT_DEVICE) for name in rows}
    pending.update(
        (end["node"].lower(), end["interface"])
        for link in plan["links"]
        for end in link["endpoints"]
    )
    deadline = time.monotonic() + 45
    while pending:
        pending = {
            (name, interface)
            for name, interface in pending
            if addresses(rows[name], interface) is None
        }
        if pending:
            require(time.monotonic() < deadline, f"missing veth interfaces: {sorted(pending)}")
            time.sleep(0.5)


def firewall_rules(plan):
    mgmt = MANAGEMENT_DEVICE
    return f"""
table inet {FIREWALL} {{
    counter mgmt4_drop {{}}
    counter mgmt6_drop {{}}
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname "{mgmt}" ip saddr {gateway(plan)} drop
        iifname "{mgmt}" ip saddr {plan["management"]} accept
        iifname "{mgmt}" drop
    }}
    chain output {{
        type filter hook output priority -150; policy accept;
        oifname "lo" ip daddr 127.0.0.11 udp dport 53 drop
        oifname "lo" ip daddr 127.0.0.11 tcp dport 53 drop
        oifname "{mgmt}" ip daddr {gateway(plan)} counter name mgmt4_drop drop
        oifname "{mgmt}" ip daddr {plan["management"]} accept
        oifname "{mgmt}" meta nfproto ipv4 counter name mgmt4_drop drop
        oifname "{mgmt}" meta nfproto ipv6 counter name mgmt6_drop drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy drop;
    }}
}}
"""


def verify_exec_capability(row):
    status = execute(row, "cat", "/proc/self/status").stdout
    caps = re.search(r"^CapEff:\s*([0-9a-fA-F]+)$", status, re.M)
    require(
        caps and int(caps[1], 16) & (1 << 12),
        f"{row['Name']}: UID 0 Docker exec lacks effective CAP_NET_ADMIN",
    )


def configure(plan, rows, path=None, instance=None):
    from automation.aaa import firewall_rules as aaa_firewall
    from automation.nat_events import atomic_json
    from automation.session_policy import REDIRECTS, read_signature, render

    wait_for_links(plan, rows)
    installed = {}
    for name, row in rows.items():
        verify_exec_capability(row)
        for family in ("-4", "-6"):
            execute(row, "ip", family, "route", "flush", "default", "dev", MANAGEMENT_DEVICE)
        execute(row, "nft", "-f", "-", input_text=firewall_rules(plan) + aaa_firewall(plan, name))
        if path is not None:
            namespace_run(row, "sysctl", "-w", *(f"{setting}=0" for setting in REDIRECTS))
            execute(row, "nft", "-f", "-", input_text=render(plan, name))
            installed[name] = read_signature(execute, row)
    for link in plan["links"]:
        for end in link["endpoints"]:
            row, interface = rows[end["node"].lower()], end["interface"]
            execute(row, "ip", "link", "set", "dev", interface, "up")
            for value in end["addresses"]:
                arguments = ["ip", "address", "replace", value, "dev", interface]
                # Point-to-point inventory addresses are validated and unique per link.
                if ip_interface(value).version == 6:
                    arguments.append("nodad")
                execute(row, *arguments)
    if path is not None:
        atomic_json(path / "security.json", {"instance": instance, "nodes": installed})


def verify_container(row, node, image_ids, plan):
    tag = image_name(image_family(plan, node["role"]))
    name = row["Name"]
    host = row["HostConfig"]
    networks = row["NetworkSettings"]["Networks"]
    device_paths = [device["PathOnHost"] for device in host.get("Devices") or []]
    require(
        row["State"]["Running"] and row["Image"] == image_ids[tag],
        f"{name}: container stopped or image ID mismatch",
    )
    if node["role"] == "database" or node["id"] == "CGN-01" and plan.get("cgnat"):
        from automation.aaa import database_storage
        from automation.render_cgnat import EVIDENCE_DIR
        from automation.subscriber_manager.database import DB_DIR

        postgres = node["role"] == "database"
        destination = DB_DIR if postgres else EVIDENCE_DIR
        storage = database_storage(plan["profile"], row["Config"]["Labels"][INSTANCE_LABEL])
        source = str(storage / ("postgres" if postgres else "nat"))
        mounts = row.get("Mounts") or []
        mounts_valid = (
            len(mounts) == 1
            and mounts[0].get("Type") == "bind"
            and mounts[0].get("Source") == source
            and mounts[0].get("Destination") == destination
            and mounts[0].get("RW") is True
        )
    elif node["role"] == "monitoring" and plan.get("monitoring"):
        from automation.observability import MEMORY, RUNTIME, TMPFS

        mounts_valid = (
            not host.get("Binds")
            and host.get("Tmpfs") == {RUNTIME: TMPFS}
            and all(
                mount.get("Type") == "tmpfs" and mount.get("Destination") == RUNTIME
                for mount in row.get("Mounts") or []
            )
            and host.get("Memory") == MEMORY
            and host.get("CpuQuota") == host.get("CpuPeriod") == 100000
        )
    else:
        mounts_valid = not host.get("Binds") and not row.get("Mounts") and not host.get("Tmpfs")
    require(
        row["Config"]["User"] == "65534:65534"
        and not host["Privileged"]
        and mounts_valid
        and not host.get("PortBindings")
        and not host.get("PidMode")
        and set(host.get("CapAdd") or []) == set(node_capabilities(plan, node["id"]))
        and set(networks) == {plan["network"]}
        and device_paths == (["/dev/ppp"] if node["role"] in PPP_ROLES else []),
        f"{name}: privileges, management attachment or mounts differ from Stage 02 policy",
    )


def check_interface(row, interface, expected):
    status = addresses(row, interface)
    require(
        status and {"UP", "LOWER_UP"} <= set(status["flags"]),
        f"{row['Name']}:{interface} not UP with carrier",
    )
    require(
        status.get("linkinfo", {}).get("info_kind") == "veth",
        f"{row['Name']}:{interface} is not veth",
    )
    actual = {
        str(ip_interface(f"{info['local']}/{info['prefixlen']}"))
        for info in status["addr_info"]
        if info["scope"] == "global"
    }
    require(actual == set(expected), f"{row['Name']}:{interface}: addresses {actual} != {expected}")


def ping(row, interface, address):
    family = f"-{ip_address(address).version}"
    return execute(
        row, "ping", family, "-c", "2", "-W", "1", "-I", interface, address, check=False, timeout=6
    )


def drop_packets(row, counter):
    data = json.loads(
        execute(row, "nft", "-j", "list", "counter", "inet", FIREWALL, counter).stdout
    )
    return next(item["counter"]["packets"] for item in data["nftables"] if "counter" in item)


def check_isolation(plan, rows, fixture=None, cgnat=None, ipv6=None):
    internet = {
        ip_interface(value).version: str(ip_interface(value).ip)
        for link in plan["links"]
        for end in link["endpoints"]
        if end["node"] == "INTERNET-01"
        for value in end["addresses"]
    }
    gateways = {}
    if fixture:
        from automation.pppoe import host_defaults

        gateways = host_defaults(fixture.book, plan)
    for name, row in rows.items():
        rules = json.loads(execute(row, "nft", "-j", "list", "table", "inet", FIREWALL).stdout)
        require(
            any(
                item.get("chain", {}).get("hook") == "forward"
                and item["chain"].get("policy") == "drop"
                for item in rules["nftables"]
            ),
            f"{name}: forwarding drop policy absent",
        )
        forwarding = execute(
            row, "sysctl", "-n", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"
        ).stdout.split()
        enabled = fixture is not None
        cpe = enabled and plan["nodes"][name]["role"] == "cpe"
        provider = cgnat is not None and name in cgnat.nodes
        v6_forward = ipv6 and (name in ipv6.providers or cpe and name in ipv6.forwarders)
        require(
            forwarding == ["1" if cpe or provider else "0", "1" if v6_forward else "0"],
            f"{name}: unexpected kernel forwarding",
        )
        for family in (4, 6):
            default = json.loads(
                execute(
                    row, "ip", f"-{family}", "-j", "route", "show", "table", "all", "default"
                ).stdout
            )
            if cgnat and family == 4 and (provider or name == "internet-01"):
                continue  # Stage 06 validates all provider routing tables independently.
            if family == 6 and ipv6:
                ipv6.guard_defaults(name, default)
                continue
            if fixture:
                from automation.pppoe import guard_defaults

                guard_defaults(
                    name, plan["nodes"][name]["role"], f"-{family}", default, True, gateways
                )
            else:
                require(not default, f"{name}: unexpected IPv{family} default route")
    for name, node in plan["nodes"].items():
        if node["role"] not in {"host", "cpe"}:
            continue
        row = rows[name]
        # RFC documentation destinations exercise routing without generating public traffic.
        for family, external, canary in (
            (4, "192.0.2.123", gateway(plan)),
            (6, "2001:db8:ffff:fffe::123", "fe80::123"),
        ):
            # Stage 04 intentionally installs IPv4 defaults. Its peer-only nftables
            # policy, rather than route absence, denies forwarded external traffic.
            planned_default = fixture and family == 4 or ipv6 and family == 6
            for address in () if planned_default else (internet[family], external):
                result = execute(row, "ip", f"-{family}", "route", "get", address, check=False)
                require(
                    result.returncode == 2 and "unreachable" in result.stderr.lower(),
                    f"{name}: IPv{family} unexpectedly routes to {address} or probe failed",
                )
            counter = f"mgmt{family}_drop"
            before = drop_packets(row, counter)
            outcome = ping(row, MANAGEMENT_DEVICE, canary)
            require(
                outcome.returncode != 0 and drop_packets(row, counter) > before,
                f"{name}: IPv{family} management canary did not hit the egress drop rule",
            )
    print("IPv4 and IPv6 isolation checked with route lookups and node-local drop counters")


def access_context(path, plan, info):
    inventory = load_inventory(path / "inventory.json")
    access = make_access_plan(plan["profile"], inventory)
    rows = owned_containers(plan, info["instance"])
    require(rows.keys() == plan["nodes"].keys(), "incomplete deployment for access configuration")
    network = owned_network(plan, info["instance"])
    require(
        network and set(network["Containers"]) == {row["Id"] for row in rows.values()},
        "access setup requires the owned management network without foreign attachments",
    )
    for name, row in rows.items():
        verify_container(row, plan["nodes"][name], info["image_ids"], plan)

    def exec_for(name):
        row = rows[name]

        def exec_node(command, *args):
            if command.startswith("namespace:"):
                return namespace_run(row, command.removeprefix("namespace:"), *args)
            return execute(row, command, *args)

        return exec_node

    return access, rows, exec_for


def apply_access(path, plan, info):
    access, rows, exec_for = access_context(path, plan, info)
    occupants = {item["cpe"] for item in access["circuits"]}
    occupants |= set(access["switches"]) | set(access["bngs"]) | {access["aggregation"]["node"]}
    for name in sorted(occupants):
        verify_exec_capability(rows[name])
    configure_access(path, access, exec_for)


def validate_access_state(path, plan, info):
    require(
        (path / "access-stage03").read_text() == "configured\n",
        "access has not been configured for this deployment",
    )
    access, rows, exec_for = access_context(path, plan, info)
    verify_access(access, exec_for)
    return access, rows


def healthcheck(path, plan, info):
    rows = owned_containers(plan, info["instance"])
    network = owned_network(plan, info["instance"])
    require(rows.keys() == plan["nodes"].keys(), "container count or names differ from inventory")
    require(
        network and set(network["Containers"]) == {row["Id"] for row in rows.values()},
        "management network has missing or foreign endpoints",
    )
    details = json.loads(clab("inspect", path, "--format", "json").stdout)
    expected = {row["Name"].lstrip("/") for row in rows.values()}
    require(
        {row["name"] for row in details.get(plan["name"], [])} == expected,
        "Containerlab inspect does not match the inventory",
    )
    for name, row in rows.items():
        node = plan["nodes"][name]
        verify_container(row, node, info["image_ids"], plan)
        prefix = ip_network(plan["management"]).prefixlen
        check_interface(row, MANAGEMENT_DEVICE, [f"{node['management_ip']}/{prefix}"])
    for link in plan["links"]:
        ends = link["endpoints"]
        for end, peer in (ends, ends[::-1]):
            row = rows[end["node"].lower()]
            check_interface(row, end["interface"], end["addresses"])
            for value in peer["addresses"]:
                address = str(ip_interface(value).ip)
                require(
                    ping(row, end["interface"], address).returncode == 0,
                    f"{link['id']}: directly connected ping to {address} failed",
                )
    stage09 = (path / "security.json").is_file()
    name = "aaa-01" if stage09 else next(iter(rows))
    for peer in plan["nodes"].values():
        if peer["id"].lower() == name or stage09 and peer["role"] in {"host", "cpe"}:
            continue
        require(
            ping(rows[name], MANAGEMENT_DEVICE, peer["management_ip"]).returncode == 0,
            f"management ping to {peer['id']} failed",
        )
    if stage09:
        from automation.session_policy import security_status

        security_status(path, plan, info, rows, execute, verify_container)
        print("Stage 09 installed management policy and container privilege evidence verified")
    if (path / "resilience.json").is_file():
        from automation.resilience import load_record

        record = load_record(path)
        print(
            "Stage 09 ownership:",
            json.dumps({key: record[key] for key in ("stage", "subjects", "old", "new", "opened")}),
        )
    print(f"{plan['profile']} topology PASS: {len(rows)} nodes, {len(plan['links'])} links")
    if (path / "access-stage03").exists():
        validate_access_state(path, plan, info)
        print("Layer 2 access readiness PASS")
    else:
        print("Stage 03 access state NOT RUN for this existing Stage 02 instance")
    aaa = None
    if (path / "aaa.json").exists():
        from automation.aaa import AAA

        aaa = AAA(path, plan["profile"], info["instance"], rows, execute, docker)
        aaa_status = aaa.status()
        print("AAA readiness:", json.dumps(aaa_status))
        require(aaa_status["ready"], "AAA or database readiness failed")
    cgnat = None
    cgn_ready = True
    native_configured = (path / "ipv6.json").exists()
    if (path / "cgnat.json").exists():
        try:
            cgnat = cgnat_context(path, plan, info, rows, aaa).configured()
            status = cgnat.status()
            cgn_ready = all(
                status[key]
                for key in (
                    "collector",
                    "evidence_integrity",
                    "simulator",
                    "leases_verified",
                    "reconciler",
                )
            )
        except (LabError, OSError, ValueError, KeyError, subprocess.SubprocessError):
            if not native_configured:
                raise
            cgn_ready, status = False, {"ready": False, "detail": "CGNAT runtime query failed"}
        print("CGNAT readiness:", json.dumps(status))
        if not native_configured:
            require(cgn_ready, "CGNAT is degraded")
    fixture = None
    if (path / "pppoe.json").exists():
        from automation.pppoe import Fixture

        fixture = Fixture(path, plan["profile"], rows, execute, docker, aaa=aaa, cgnat=cgnat)
    ipv6 = None
    if native_configured:
        ipv6 = ipv6_context(path, plan, info, rows, aaa)
        native = ipv6.status(fixture, probe=True)
        print("Native IPv6 readiness:", json.dumps(native))
        require(native["ready"], "Native IPv6 is degraded")
        require(cgn_ready, "CGNAT is degraded")
    check_isolation(plan, rows, fixture, cgnat, ipv6)
    if (path / "bgp.json").is_file():
        from automation.bgp import BGP
        from automation.qos import status as qos_status

        route_state = BGP(path, plan["profile"], info["instance"], rows, execute, docker).status()
        print("BGP routing readiness", json.dumps(route_state))
        require(route_state["ready"], "BGP transit is degraded")
        if fixture:
            qos = qos_status(fixture, info["instance"])
            print("QoS readiness", json.dumps(qos))
            require(qos["ready"], "subscriber QoS is pending verification")
    if fixture:
        status = fixture.status()
        print(
            "PPP listeners, CPE processes, negotiation and expected sessions:", json.dumps(status)
        )
        fixture.verify_policy()
        if aaa:
            from automation.subscriber_manager.dynamic import live_target, open_record

            for entry in status["sessions"]:
                target = live_target(fixture, entry["subscriber"])
                require(
                    target is not None
                    and target["sid"] == entry["session_identity"]
                    and open_record(aaa, target) == target["class"],
                    "active PPP Class lacks fresh, unambiguous SQL accounting",
                )
        print("PPP security policy readiness PASS")
        require(
            all(value == "ready" for value in status["bngs"].values()) and not status["errors"],
            "PPP listener or session inventory readiness failed",
        )
        require(
            all(client["ready"] for client in status["clients"].values()),
            "expected PPP subscriber-session readiness failed",
        )
    else:
        for name, node in plan["nodes"].items():
            print(f"{name}: {service_status(node['role'])}; service readiness NOT RUN")


def cgnat_context(path, plan, info, rows, aaa):
    from automation.cgnat import CGNAT

    require(plan.get("cgnat") and aaa is not None, "deploy with --cgnat and configure AAA first")
    for name, row in rows.items():
        verify_container(row, plan["nodes"][name], info["image_ids"], plan)
    return CGNAT(path, plan["profile"], info["instance"], rows, execute, docker, aaa)


def ipv6_context(path, plan, info, rows, aaa):
    from automation.ipv6_pd import IPv6PD

    require(
        plan.get("cgnat") and set(rows) == set(plan["nodes"]),
        "Stage 07 requires the owned dual-stack topology",
    )
    for name, row in rows.items():
        verify_container(row, plan["nodes"][name], info["image_ids"], plan)
    return IPv6PD(path, plan, info, rows, execute, docker, aaa)


def handle_stage08(path, plan, info, args):
    from automation.aaa import AAA
    from automation.bgp import BGP
    from automation.cgnat_reconcile import start
    from automation.pppoe import Fixture
    from automation.qos import status

    _, rows = validate_access_state(path, plan, info)
    for name, row in rows.items():
        verify_container(row, plan["nodes"][name], info["image_ids"], plan)
    aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
    if args.action == "qos-status":
        fixture = Fixture(path, args.profile, rows, execute, docker, aaa=aaa)
        fixture.state()
        result = status(fixture, info["instance"])
    else:
        bgp = BGP(path, args.profile, info["instance"], rows, execute, docker)
        if args.action == "configure-bgp":
            require(plan.get("bgp"), "FRR requires a deployment explicitly created with BGP=1")
            require(verify_images(plan) == info["image_ids"], "BGP image provenance mismatch")
            cgn = cgnat_context(path, plan, info, rows, aaa).configured()
            ipv6 = ipv6_context(path, plan, info, rows, aaa)
            bgp.configure(cgn, ipv6)
            try:
                start(args.profile, info["instance"], "bgp")
            except (Exception, KeyboardInterrupt):
                bgp.fence()
                raise
            return
        if not bgp.meta.is_file():
            result = {"ready": False, "mode": "static"}
        else:
            result = bgp.status()
    print(json.dumps(result, indent=2))
    require(result["ready"], f"{args.action} is degraded")


def handle_ipv6(path, plan, info, args):
    from automation.aaa import AAA
    from automation.cgnat_reconcile import start
    from automation.ipv6_accounting import lookup
    from automation.nat_trace import utc_timestamp
    from automation.pppoe import Fixture

    _, rows = validate_access_state(path, plan, info)
    aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
    ipv6 = ipv6_context(path, plan, info, rows, aaa)
    if args.action == "configure-ipv6":
        cgnat_context(path, plan, info, rows, aaa).configured()
        require(verify_images(plan) == info["image_ids"], "IPv6 image mismatch")
        try:
            ipv6.configure()
            start(args.profile, info["instance"], "ipv6")
        except (Exception, KeyboardInterrupt):
            if ipv6.meta.exists():
                remove_instance(path, plan, info["instance"], True)
            raise
        return
    if args.action == "pd-lookup":
        result = lookup(
            aaa.db, info["instance"], args.prefix, utc_timestamp(args.at), args.uncertainty
        )
    else:
        fixture = Fixture(path, plan["profile"], rows, execute, docker, aaa=aaa)
        result = ipv6.status(fixture, probe=args.action == "ipv6-status")
    print(json.dumps(result, indent=2))
    if args.action == "ipv6-status":
        require(result["ready"], "IPv6 service or subscriber state is degraded")


def handle_cgnat(path, plan, info, args):
    from automation.aaa import AAA
    from automation.cgnat_reconcile import start
    from automation.nat_events import MANIFEST, manifest_entries, sealed_records, segment_name
    from automation.nat_trace import trace
    from automation.pppoe import Fixture

    _, rows = validate_access_state(path, plan, info)
    aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
    cgnat = cgnat_context(path, plan, info, rows, aaa)
    if args.action == "configure-cgnat":
        require(verify_images(plan) == info["image_ids"], "CGNAT image mismatch")
        try:
            cgnat.configure()
            start(args.profile, info["instance"])
        except (Exception, KeyboardInterrupt):
            if cgnat.state.exists():
                remove_instance(path, plan, info["instance"], True)
            raise
        return
    if args.action == "nat-trace":
        require(args.instance == info["instance"], "trace requires the recorded deployment ID")
        result = trace(
            cgnat,
            args.external,
            args.port,
            args.protocol,
            args.at,
            args.mapping_version,
            generation=args.generation,
        )
        print(json.dumps(result, indent=2))
        return
    cgnat.configured()
    if args.action == "cgnat-sync":
        fixture = Fixture(path, args.profile, rows, execute, docker, aaa=aaa, cgnat=cgnat)
        fixture.state()
        result = cgnat.sync(fixture)
    elif args.action == "nat-events":
        collector = cgnat.collector()
        try:
            path = cgnat.evidence_dir / MANIFEST
            manifest = path.read_bytes()
            sealed_records(cgnat.evidence_dir)
            require(path.read_bytes() == manifest, "evidence manifest changed during read")
            parts = manifest_entries(json.loads(manifest))
        except (OSError, ValueError, TypeError, KeyError, LabError):
            parts = None
        result = {
            "collector": bool(collector),
            "evidence_integrity": bool(collector and collector.get("clean_since")),
            "sealed_segments_verified": parts is not None,
            "segments": [
                {"name": segment_name(part["serial"]), "bytes": part["bytes"]}
                for part in parts or []
            ],
        }
    else:
        result = cgnat.status()
        require(
            all(
                result[key]
                for key in (
                    "collector",
                    "evidence_integrity",
                    "simulator",
                    "leases_verified",
                    "reconciler",
                )
            ),
            "CGNAT is degraded",
        )
    print(json.dumps(result, indent=2))


def deploy(path, plan, inventory):
    require(not path.exists(), "deployment record already exists; use healthcheck or destroy")
    for sibling in (STATE_ROOT / "smoke", STATE_ROOT / "full"):
        if sibling == path or not sibling.exists():
            continue
        if os.environ.get("ISP_VALIDATION_RUN"):
            raise LabError("another profile is occupied; validation requires an isolated host")
        try:
            owner = json.loads((sibling / "instance.json").read_text())
        except (OSError, ValueError):
            continue
        require(not owner.get("validation_run"), "a validation run owns the other profile")
    gate(load_lock(), "deploy")
    gate(load_lock(), "aaa")
    require(preflight(plan, probe=True), "preflight blocked deployment")
    image_ids = verify_images(plan)
    instance = uuid.uuid4().hex
    info = {"instance": instance, "image_ids": image_ids}
    save_state(path, plan, inventory, image_ids, instance)
    clab_started = False
    try:
        docker(
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--ipv6=false",
            "--opt",
            f"com.docker.network.bridge.name={plan['bridge']}",
            "--subnet",
            plan["management"],
            "--gateway",
            gateway(plan),
            "--label",
            f"{PROJECT_LABEL}={PROJECT}",
            "--label",
            f"{INSTANCE_LABEL}={instance}",
            plan["network"],
        )
        require(owned_network(plan, instance), "could not verify new management network")
        (path / "clab-started").touch()
        clab_started = True
        clab("deploy", path, timeout=300, capture=False)
        rows = owned_containers(plan, instance)
        require(rows.keys() == plan["nodes"].keys(), "partial deployment")
        for name, row in rows.items():
            verify_container(row, plan["nodes"][name], image_ids, plan)
        configure(plan, rows, path, instance)
        apply_access(path, plan, info)
        healthcheck(path, plan, info)
        print(f"Deployed {plan['profile']} instance {instance}")
    except (Exception, KeyboardInterrupt) as exc:
        try:
            remove_instance(path, plan, instance, clab_started)
        except (Exception, KeyboardInterrupt) as rollback_error:
            raise LabError(
                f"{exc}; rollback incomplete ({rollback_error}); state kept at {path}"
            ) from exc
        raise


def stop_on_signal(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=(
            "preflight",
            "bootstrap",
            "build",
            "deploy",
            "healthcheck",
            "configure-access",
            "access-validate",
            "capture-l2",
            "test-l2",
            "configure-aaa",
            "aaa-status",
            "db-migrate",
            "db-seed",
            "aaa-test",
            "configure-pppoe",
            "pppoe-status",
            "pppoe-connect",
            "pppoe-disconnect",
            "pppoe-reconnect",
            "pppoe-capture",
            "pppoe-test",
            "configure-cgnat",
            "configure-bgp",
            "bgp-cycle",
            "bgp-status",
            "qos-status",
            "configure-ipv6",
            "ipv6-cycle",
            "ipv6-status",
            "pd-status",
            "pd-lookup",
            "cgnat-sync",
            "cgnat-cycle",
            "cgnat-status",
            "nat-events",
            "nat-trace",
            "destroy",
            "release-gate",
            "configure-monitoring",
            "monitoring-status",
            "monitoring-cycle",
            "stop-monitoring",
        ),
    )
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--apply", action="store_true", help="approve installation or lab mutation")
    parser.add_argument("--scan", action="store_true", help="build with Trivy scanning and SBOM")
    parser.add_argument("--probe", action="store_true", help="allow a temporary network namespace")
    parser.add_argument("--instance", help="require this recorded deployment ID")
    parser.add_argument("--cgnat", action="store_true", help="enable Stage 06 on deployment")
    parser.add_argument(
        "--monitoring", action="store_true", help="opt into the full monitoring image"
    )
    parser.add_argument("--ipv6", action="store_true", help="check Stage 07 preflight")
    parser.add_argument("--bgp", action="store_true", help="check Stage 08 preflight")
    parser.add_argument("--prefix", help="delegated /56 for pd-lookup")
    parser.add_argument(
        "--uncertainty",
        type=int,
        choices=range(31),
        metavar="SECONDS",
        help="clock uncertainty for pd-lookup (default 1 second)",
    )
    parser.add_argument("--external")
    parser.add_argument("--port", type=int)
    parser.add_argument("--protocol", choices=("tcp", "udp"))
    parser.add_argument("--at")
    parser.add_argument("--mapping-version", type=int)
    parser.add_argument("--generation", help="retained deployment generation for nat-trace")
    parser.add_argument("--node", help="capture node name")
    parser.add_argument("--interface", help="capture interface name")
    parser.add_argument("--seconds", type=int, default=12, help="capture activity limit")
    parser.add_argument("--ready-timeout", type=int, default=8, help="capture startup limit")
    parser.add_argument("--count", type=int, default=128, help="maximum captured packets")
    parser.add_argument("--local-auth", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--aaa", action="store_true", help="authorize the SQL-backed lab PPP fixture"
    )
    parser.add_argument(
        "--aaa-suite", choices=("radius", "accounting", "dynamic"), default="radius"
    )
    parser.add_argument("--full-fixture", action="store_true")
    parser.add_argument("--capacity-fixture", action="store_true")
    parser.add_argument("--pap-test", action="store_true")
    parser.add_argument("--pool-test", action="store_true")
    parser.add_argument("--connect-all", action="store_true")
    parser.add_argument("--retain-raw", action="store_true")
    parser.add_argument("--subscriber")
    args = parser.parse_args()
    monitoring_actions = {
        "configure-monitoring",
        "monitoring-status",
        "monitoring-cycle",
        "stop-monitoring",
    }
    mutations = {
        *monitoring_actions - {"monitoring-status"},
        "deploy",
        "destroy",
        "configure-access",
        "capture-l2",
        "test-l2",
        "configure-aaa",
        "db-migrate",
        "db-seed",
        "aaa-test",
        "configure-pppoe",
        "pppoe-connect",
        "pppoe-disconnect",
        "pppoe-reconnect",
        "pppoe-capture",
        "pppoe-test",
        "configure-cgnat",
        "configure-ipv6",
        "configure-bgp",
        "bgp-cycle",
        "ipv6-cycle",
        "cgnat-sync",
        "cgnat-cycle",
    }
    if args.action in mutations and not args.apply:
        parser.error(f"{args.action} requires explicit --apply")
    if any(
        (
            args.local_auth,
            args.aaa,
            args.full_fixture,
            args.capacity_fixture,
            args.pap_test,
            args.pool_test,
            args.connect_all,
        )
    ):
        if args.action != "configure-pppoe" and not (
            args.action == "configure-aaa"
            and args.pap_test
            and not (
                args.aaa
                or args.local_auth
                or args.full_fixture
                or args.capacity_fixture
                or args.pool_test
                or args.connect_all
            )
        ):
            parser.error("fixture authorization flags require configure-pppoe")
    if args.action == "configure-aaa" and args.pap_test and args.profile != "smoke":
        parser.error("PAP requires the separate smoke AAA fixture")
    if args.retain_raw and args.action != "pppoe-capture":
        parser.error("--retain-raw requires pppoe-capture")
    tracing = (args.external, args.port, args.protocol, args.at)
    if args.action == "pd-lookup":
        if args.prefix is None or args.at is None:
            parser.error("pd-lookup requires --prefix and --at")
        if args.uncertainty is None:
            args.uncertainty = 1
    elif args.prefix is not None or args.uncertainty is not None:
        parser.error("--prefix and --uncertainty require pd-lookup")
    if args.action == "nat-trace":
        if any(value is None for value in (*tracing, args.instance)):
            parser.error("nat-trace requires --external, --port, --protocol, --at and --instance")
    elif any(
        value is not None
        for value in (
            args.external,
            args.port,
            args.protocol,
            args.at if args.action != "pd-lookup" else None,
            args.mapping_version,
            args.generation,
        )
    ):
        parser.error("trace options require nat-trace")
    if (
        (args.apply and args.action not in mutations | {"bootstrap"})
        or (args.scan and args.action != "build")
        or (args.probe and args.action != "preflight")
        or (
            args.instance is not None
            and args.action
            not in {"destroy", "nat-trace", "cgnat-cycle", "ipv6-cycle", "bgp-cycle"}
            | monitoring_actions
        )
        or (args.ipv6 and args.action != "preflight")
        or (args.bgp and args.action not in {"preflight", "deploy"})
        or (args.cgnat and args.action not in {"deploy", "preflight"})
        or (args.monitoring and args.action not in {"build", "deploy"})
        or (
            args.monitoring and args.action == "deploy" and (args.profile != "full" or not args.bgp)
        )
        or ((args.node or args.interface) and args.action != "capture-l2")
    ):
        parser.error("option is unsupported for this action")
    signal.signal(signal.SIGTERM, stop_on_signal)
    try:
        if args.action == "bootstrap":
            bootstrap(args.apply)
        elif args.action == "build":
            build(args.scan, args.monitoring)
        elif args.action == "release-gate":
            from automation.security_gate import release

            release()
        else:
            inventory = load_inventory(DEFAULT_INVENTORY)
            plan = make_plan(args.profile, inventory)
            if args.cgnat or args.ipv6 or args.bgp:
                plan["cgnat"] = True
            if args.ipv6 or args.bgp:
                from automation.render_ipv6 import render

                render(args.profile, inventory)
                plan["ipv6"] = True
                print("Stage 07 IPv6 plan checked. Owned-node protocol probes run during setup.")
            if args.bgp:
                from automation.render_bgp import plan as transit_plan
                from automation.render_qos import plans as service_plans

                transit_plan(args.profile, inventory)
                service_plans(inventory)
                plan["bgp"] = True
                if args.monitoring:
                    plan["monitoring"] = True
                print("Stage 08 plan checked. FRR, tc and iperf3 require owned-node checks.")
            if args.action == "preflight":
                if args.cgnat:
                    from automation.render_cgnat import render

                    render(args.profile, inventory)
                    print(
                        "Stage 06 plan checked. Live nftables, event and service "
                        "checks run in owned nodes."
                    )
                    if (
                        shutil.disk_usage(STATE_ROOT if STATE_ROOT.is_dir() else "/var/lib").free
                        < 10485760
                    ):
                        print("Insufficient free space for the Stage 06 event log")
                        return 1
                return 0 if preflight(plan, args.probe) else 1
            require_root(args.action)
            docker_endpoint()
            path = STATE_ROOT / args.profile
            validation_run = os.environ.get("ISP_VALIDATION_RUN")
            if validation_run and args.action != "deploy" and path.exists():
                _, owner = load_state(path, args.profile)
                require(
                    owner.get("validation_run") == validation_run,
                    "validation refused a foreign deployment",
                )
                if args.action == "destroy" or args.action in monitoring_actions:
                    require(
                        args.instance in (None, owner["instance"]), "validation instance changed"
                    )
                    args.instance = owner["instance"]
                if args.action == "destroy" and os.environ.get("ISP_VALIDATION_FAILED") == "1":
                    print("Retaining the failed validation deployment.")
                    return 0
            if args.action in monitoring_actions:
                from automation.observability import handle

                return handle(path, args)
            if args.action in {"cgnat-cycle", "ipv6-cycle", "bgp-cycle"}:
                from automation.cgnat_reconcile import cycle

                require(
                    re.fullmatch(r"[0-9a-f]{32}", args.instance or ""),
                    "reconciliation requires its owned instance ID",
                )
                cycle(path, args.instance, args.action.removesuffix("-cycle"))
                return 0
            with lab_lock(wait=8 if (path / "cgnat.json").is_file() else 0):
                if args.action == "deploy":
                    deploy(path, plan, inventory)
                elif args.action == "destroy":
                    if validation_run and path.exists():
                        _, owner = load_state(path, args.profile)
                        require(
                            owner.get("validation_run") == validation_run,
                            "validation refused a foreign deployment",
                        )
                        require(
                            args.instance == owner["instance"],
                            "validation deployment changed before cleanup",
                        )
                    explicit_destroy(path, plan, args.instance)
                else:
                    saved_plan, info = load_state(path, args.profile)
                    require(
                        not validation_run or info.get("validation_run") == validation_run,
                        "validation refused a foreign deployment",
                    )
                    if args.action in mutations and (path / "resilience.json").exists():
                        from automation.resilience import load_record

                        require(
                            load_record(path)["stage"] == "RECOVERED",
                            "resilience recovery is pending",
                        )
                    if args.action in {"configure-bgp", "bgp-status", "qos-status"}:
                        handle_stage08(path, saved_plan, info, args)
                    elif args.action in {"configure-ipv6", "ipv6-status", "pd-status", "pd-lookup"}:
                        handle_ipv6(path, saved_plan, info, args)
                    elif args.action in {
                        "configure-cgnat",
                        "cgnat-sync",
                        "cgnat-status",
                        "nat-events",
                        "nat-trace",
                    }:
                        handle_cgnat(path, saved_plan, info, args)
                    elif args.action in {
                        "configure-aaa",
                        "aaa-status",
                        "db-migrate",
                        "db-seed",
                        "aaa-test",
                    }:
                        from automation.aaa import AAA

                        _, rows = validate_access_state(path, saved_plan, info)
                        aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
                        if args.action == "configure-aaa":
                            require(
                                verify_images(saved_plan) == info["image_ids"], "AAA image mismatch"
                            )
                            aaa.configure(pap=args.pap_test)
                        else:
                            require(aaa.state.is_file(), "AAA has not been configured")
                            if args.action == "aaa-status":
                                status = aaa.status()
                                print(json.dumps(status, indent=2))
                                require(status["ready"], "AAA is degraded")
                            elif args.action == "db-migrate":
                                aaa.db.migrate()
                            elif args.action == "db-seed":
                                aaa.db.seed(aaa.plan)
                            else:
                                from automation.aaa_evidence import acceptance
                                from automation.pppoe import Fixture

                                acceptance(
                                    aaa,
                                    args.aaa_suite,
                                    Fixture(path, args.profile, rows, execute, docker, aaa=aaa),
                                )
                    elif args.action.startswith("pppoe-") or args.action == "configure-pppoe":
                        from automation.pppoe import Fixture, authorize

                        if args.action == "configure-pppoe":
                            authorize(args.profile, args)
                            require(
                                not (path / "pppoe.json").exists(), "PPP fixture already exists"
                            )
                        _, rows = validate_access_state(path, saved_plan, info)
                        from automation.aaa import AAA

                        aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
                        cgnat = None
                        if saved_plan.get("cgnat"):
                            cgnat = cgnat_context(path, saved_plan, info, rows, aaa).configured()
                        fixture = Fixture(
                            path, args.profile, rows, execute, docker, aaa=aaa, cgnat=cgnat
                        )
                        if args.action == "configure-pppoe":
                            if (path / "bgp.json").is_file():
                                from automation.bgp import BGP

                                bgp = BGP(
                                    path, args.profile, info["instance"], rows, execute, docker
                                )
                                require(
                                    bgp.state()["phase"] == "configured" and bgp.status()["ready"],
                                    "BGP must be ready before PPP admission",
                                )
                            require(
                                verify_images(saved_plan) == info["image_ids"],
                                "rebuild and deploy the verified PPP-capable images first",
                            )
                            try:
                                fixture.setup(args)
                            except (Exception, KeyboardInterrupt):
                                if fixture.meta.exists():
                                    remove_instance(path, saved_plan, info["instance"], True)
                                raise
                        else:
                            from automation.pppoe_evidence import service_action

                            service_action(fixture, args, info["instance"])
                    elif args.action == "configure-access":
                        apply_access(path, saved_plan, info)
                    elif args.action in {"access-validate", "capture-l2", "test-l2"}:
                        access, rows = validate_access_state(path, saved_plan, info)
                        if args.action == "access-validate":
                            print("L01 PASS: runtime bridge, VLAN, ingress and MTU state verified")
                        else:
                            from automation.l2_evidence import capture_one, exercise

                            if args.action == "capture-l2":
                                capture_one(access, rows, info["instance"], args)
                            else:
                                exercise(
                                    access,
                                    rows,
                                    info["instance"],
                                    lambda: validate_access_state(path, saved_plan, info),
                                    {
                                        "seconds": args.seconds,
                                        "count": args.count,
                                        "ready_timeout": args.ready_timeout,
                                    },
                                )
                    else:
                        healthcheck(path, saved_plan, info)
    except (LabError, InventoryError, OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"{args.action}: {exc}\n")
    except KeyboardInterrupt:
        parser.exit(130, f"{args.action}: interrupted\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
