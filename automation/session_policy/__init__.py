"""Inventory-derived Stage 09 management policy and runtime privilege evidence."""

import hashlib
import json
import re

from automation.runtime import LabError

TABLE = "inet isp_security"
RADIUS_PORTS = (1812, 1813)
DAE_PORT = 3799
REDIRECTS = tuple(
    f"net.{family}.conf.{device}.{setting}"
    for family, setting in (
        ("ipv4", "accept_redirects"),
        ("ipv4", "send_redirects"),
        ("ipv6", "accept_redirects"),
    )
    for device in ("all", "default", "eth0")
)
DOCKER_DEFAULT_CAPABILITIES = 0xA80425FB
NET_ADMIN = 1 << 12
SYS_ADMIN = 1 << 21


def services(plan, name):
    nodes = plan["nodes"]
    sources = tuple(node["management_ip"] for node in nodes.values() if node["role"] == "bng")
    aaa, db = (nodes[value]["management_ip"] for value in ("aaa-01", "db-01"))
    own = nodes[name]["management_ip"]
    role = nodes[name]["role"]
    if role == "aaa":
        return [
            *((nas, own, "udp", port, True) for nas in sources for port in RADIUS_PORTS),
            (own, db, "tcp", 5432, False),
            *((own, nas, "udp", DAE_PORT, False) for nas in sources),
        ]
    if role == "database":
        return [(aaa, own, "tcp", 5432, False)]
    if role == "bng":
        return [
            *((own, aaa, "udp", port, False) for port in RADIUS_PORTS),
            (aaa, own, "udp", DAE_PORT, False),
        ]
    return []


def render(plan, name):
    own = plan["nodes"][name]["management_ip"]
    trusted = ", ".join(
        node["management_ip"]
        for node in plan["nodes"].values()
        if node["role"] not in {"host", "cpe"}
    )
    rules = [f"add table {TABLE}"]
    for direction, iface in (("input", "iifname"), ("output", "oifname")):
        rules += [
            f"add chain {TABLE} {direction} {{ type filter hook {direction} "
            "priority -140; policy accept; }",
            f"add counter {TABLE} {direction}_management_drop",
        ]
        prefix = f'add rule {TABLE} {direction} {iface} "eth0"'
        for source, target, protocol, port, rate_limit in services(plan, name):
            initial = target == own if direction == "input" else source == own
            if initial:
                match = f"ip saddr {source} ip daddr {target} {protocol} dport {port}"
                if rate_limit:
                    # A separate bucket for every NAS and each intake service.
                    rules += [
                        f"{prefix} {match} limit rate over 100/second "
                        "burst 200 packets counter drop"
                    ]
                rules += [f"{prefix} {match} ct state {{ new, established }} counter accept"]
            else:
                rules += [
                    f"{prefix} ip saddr {target} ip daddr {source} {protocol} sport {port} "
                    "ct state established counter accept"
                ]
        if plan["nodes"][name]["role"] not in {"host", "cpe"}:
            rules += [
                f"{prefix} ip saddr {{ {trusted} }} ip daddr {{ {trusted} }} "
                "icmp type { echo-request, echo-reply } counter accept"
            ]
        rules += [f'{prefix} counter name "{direction}_management_drop" drop']
    # Keep namespace-local IPv4 echo and related errors to the PPP peer. The
    # existing IPv6 PPP control chains handle ND, DAD, DHCPv6 and related errors.
    if plan["nodes"][name]["role"] == "bng":
        rules += [
            f"add counter {TABLE} ppp_local_drop",
            f'add rule {TABLE} input iifname "ppp*" meta nfproto ipv4 '
            "icmp type { echo-request, echo-reply } counter accept",
            f'add rule {TABLE} input iifname "ppp*" meta nfproto ipv4 ct state related '
            "icmp type { destination-unreachable, time-exceeded, parameter-problem } "
            "counter accept",
            f'add rule {TABLE} input iifname "ppp*" meta nfproto ipv4 '
            'counter name "ppp_local_drop" drop',
        ]
    return "\n".join(rules) + "\n"


def signature(document):
    output = []
    for item in document["nftables"]:
        if "metainfo" in item:
            continue
        ((kind, value),) = item.items()
        row = {key: entry for key, entry in value.items() if key != "handle"}
        if kind == "counter":
            row.pop("bytes", None)
            row.pop("packets", None)
        if kind == "rule":
            row["expr"] = [
                {"counter": None} if isinstance(expr.get("counter"), dict) else expr
                for expr in row["expr"]
            ]
        output.append((kind, row))
    if not output or not any(kind == "rule" for kind, _ in output):
        raise LabError("missing installed security policy")
    return hashlib.sha256(json.dumps(output, sort_keys=True).encode()).hexdigest()


def read_signature(execute, row):
    return signature(json.loads(execute(row, "nft", "-j", "list", "table", *TABLE.split()).stdout))


def namespace_status(text):
    fields = dict(
        re.findall(r"^(Uid|Gid|CapEff|CapPrm|CapBnd|NoNewPrivs|Seccomp):\s*(.+)$", text, re.M)
    )
    capabilities = [int(fields[field], 16) for field in ("CapEff", "CapPrm", "CapBnd")]
    if capabilities[0] & ~capabilities[1] or capabilities[1] & ~capabilities[2]:
        raise LabError("unexpected capability relationships")
    return {
        "uid": int(fields["Uid"].split()[1]),
        "gid": int(fields["Gid"].split()[1]),
        "effective": fields["CapEff"],
        "permitted": fields["CapPrm"],
        "bounding": fields["CapBnd"],
        "no_new_privileges": fields["NoNewPrivs"] == "1",
        "seccomp": int(fields["Seccomp"]),
    }


def privilege_evidence(row, execute, capabilities=()):
    host = row["HostConfig"]
    options = host.get("SecurityOpt") or []
    if host.get("NetworkMode") in {"host", "none"} or host.get("IpcMode") == "host":
        raise LabError("unexpected host networking or IPC")
    if any(option in {"seccomp=unconfined", "apparmor=unconfined"} for option in options):
        raise LabError("container explicitly disables namespace confinement")
    if any(
        "docker.sock" in str(mount.get(key, ""))
        for mount in row.get("Mounts") or []
        for key in ("Source", "Destination")
    ):
        raise LabError("container has Docker socket exposure")
    main = namespace_status(execute(row, "cat", "/proc/1/status", timeout=3).stdout)
    controlled = namespace_status(execute(row, "cat", "/proc/self/status", timeout=3).stdout)
    if (main["uid"], main["gid"]) != (65534, 65534) or int(main["effective"], 16) != 0:
        raise LabError("unexpected default entrypoint privilege")
    allowed = DOCKER_DEFAULT_CAPABILITIES | NET_ADMIN
    if "SYS_ADMIN" in capabilities:
        allowed |= SYS_ADMIN
    if any(int(value["bounding"], 16) & ~allowed for value in (main, controlled)):
        raise LabError("unexpected bounding container capability")
    if not int(controlled["effective"], 16) & NET_ADMIN:
        raise LabError("controlled exec lacks NET_ADMIN")
    return {
        "entrypoint": main,
        "controlled_exec": controlled,
        "apparmor": row.get("AppArmorProfile") or None,
        "security_options": options,
        "read_only_root": bool(host.get("ReadonlyRootfs")),
        "privileged": bool(host.get("Privileged")),
        "devices": [item["PathInContainer"] for item in host.get("Devices") or []],
        "network_mode": host.get("NetworkMode"),
        "pid_mode": host.get("PidMode"),
        "ipc_mode": host.get("IpcMode"),
        "mounts": [item["Destination"] for item in row.get("Mounts") or []],
        "published_ports": bool(host.get("PortBindings")),
        "memory_limit": host.get("Memory"),
        "pid_limit": host.get("PidsLimit"),
        "cpu_quota": host.get("CpuQuota"),
        "nano_cpus": host.get("NanoCpus"),
    }


def security_status(path, plan, info, rows, execute, verify_container):
    wanted = json.loads((path / "security.json").read_text())
    if wanted["instance"] != info["instance"] or wanted["nodes"].keys() != rows.keys():
        raise LabError("invalid security policy identity")
    from automation.topology import node_capabilities

    evidence = {}
    for name, row in sorted(rows.items()):
        verify_container(row, plan["nodes"][name], info["image_ids"], plan)
        if read_signature(execute, row) != wanted["nodes"][name]:
            raise LabError(f"{name}: security rules differ from deployment evidence")
        result = execute(row, "sysctl", "-n", *REDIRECTS, timeout=4).stdout.split()
        if result != ["0"] * len(REDIRECTS):
            raise LabError(f"{name}: namespace ICMP redirection is enabled")
        evidence[name] = privilege_evidence(
            row, execute, node_capabilities(plan, plan["nodes"][name]["id"])
        )
    return evidence
