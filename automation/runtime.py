"""Dependency gates, Docker access, and observational Stage 02 preflight."""

import gzip
import json
import os
import platform
import re
import shutil
import subprocess
import sys
from contextlib import contextmanager
from contextvars import ContextVar
from ipaddress import ip_network
from pathlib import Path
from time import monotonic

from automation.stage02 import ROOT, load_lock

DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
HOST_KEYS = ("host_packages", "apt_snapshot")
IMAGE_KEYS = ("ubuntu_image", "apt_snapshot", "image_packages", "accel_ppp", "odhcp6c")
SUITES = ("noble", "noble-updates", "noble-security")
HASH = re.compile(r"[0-9a-f]{64}")
FEATURES = {
    "bridge": ("BRIDGE", "bridge", "basic"),
    "veth": ("VETH", "veth", "basic"),
    "nf_tables": ("NF_TABLES", "nf_tables", "basic"),
    "IPv6": ("IPV6", "ipv6", "basic"),
    "ppp_generic": ("PPP", "ppp_generic", "device"),
    "pppox": ("PPPOE", "pppox", "device"),
    "pppoe": ("PPPOE", "pppoe", "device"),
    "8021q/802.1ad": ("VLAN_8021Q", "8021q", "basic"),
    "tc clsact": ("NET_SCH_INGRESS", "sch_ingress", "basic"),
    "tc flower": ("NET_CLS_FLOWER", "cls_flower", "basic"),
    "tc matchall": ("NET_CLS_MATCHALL", "cls_matchall", "basic"),
    "tc gact": ("NET_ACT_GACT", "act_gact", "basic"),
    "nf_conntrack": ("NF_CONNTRACK", "nf_conntrack", "cgnat"),
    "nf_nat": ("NF_NAT", "nf_nat", "cgnat"),
    "nf_conntrack events": ("NF_CONNTRACK_EVENTS", None, "cgnat"),
    "nf_conntrack netlink": ("NF_CT_NETLINK", "nf_conntrack_netlink", "cgnat"),
    "tc TBF": ("NET_SCH_TBF", "sch_tbf", "bgp"),
    "tc ingress": ("NET_SCH_INGRESS", "sch_ingress", "bgp"),
    "tc u32": ("NET_CLS_U32", "cls_u32", "bgp"),
    "tc police": ("NET_ACT_POLICE", "act_police", "bgp"),
    "Traffic Control": ("NET_SCHED", None, "later"),
}


RECONCILE_DEADLINE = ContextVar("reconcile_deadline", default=None)


@contextmanager
def execution_budget(seconds):
    previous = RECONCILE_DEADLINE.get()
    deadline = monotonic() + seconds
    marker = RECONCILE_DEADLINE.set(min(previous, deadline) if previous else deadline)
    try:
        yield
    finally:
        RECONCILE_DEADLINE.reset(marker)


class LabError(RuntimeError):
    """A required dependency or lab operation failed."""


def bounded_timeout(command, timeout):
    if (deadline := RECONCILE_DEADLINE.get()) is not None:
        timeout = min(timeout, deadline - monotonic())
        if timeout <= 0:
            raise subprocess.TimeoutExpired(command, 0)
    return timeout


def run(*args, timeout=25, check=True, capture=True, input_text=None, env=None, cwd=None):
    timeout = bounded_timeout(args[0], timeout)
    result = subprocess.run(
        args,
        text=True,
        input=input_text,
        capture_output=capture,
        check=False,
        timeout=timeout,
        env=env,
        cwd=cwd,
    )
    if check and result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise LabError(f"{' '.join(map(str, args[:4]))}: exit {result.returncode}: {detail}")
    return result


def docker(*args, **kwargs):
    return run(*DOCKER, *args, env=local_docker_env(), **kwargs)


def local_docker_env():
    return {
        **{
            key: value
            for key, value in os.environ.items()
            if key
            not in {
                "DOCKER_HOST",
                "DOCKER_CONTEXT",
                "DOCKER_TLS",
                "DOCKER_TLS_VERIFY",
                "DOCKER_CERT_PATH",
                "DOCKER_DEFAULT_PLATFORM",
                "CLAB_RUNTIME",
            }
        },
        "DOCKER_HOST": DOCKER[-1],
    }


def gate(lock, scope):
    stage = lock["stage02"]
    if scope == "aaa":
        stage05 = lock["stage05"]
        if stage05["packages"]["status"] != "VERIFIED":
            raise LabError("aaa dependency gate blocked: stage05.packages")
        if stage05["schema"]["status"] != "VERIFIED" or not HASH.fullmatch(
            stage05["schema"]["sha256"]
        ):
            raise LabError("invalid Stage 05 upstream schema pin")
        aaa_package_arguments(stage05["packages"], stage["image_packages"])
        return
    if scope == "release":
        records = {
            "platform": lock["platform"],
            **{f"runtime.{k}": v for k, v in lock["runtime"].items()},
            **{f"stage02.{k}": stage[k] for k in (*IMAGE_KEYS, *HOST_KEYS)},
            **{f"stage05.{k}": lock["stage05"][k] for k in ("packages", "schema")},
        }
    else:
        keys = {"images": IMAGE_KEYS, "host": HOST_KEYS, "deploy": IMAGE_KEYS}[scope]
        records = {f"stage02.{k}": stage[k] for k in keys}
        if scope != "images":
            records["runtime.containerlab"] = lock["runtime"]["containerlab"]
    blocked = {name for name, entry in records.items() if entry["status"] != "VERIFIED"}
    if blocked:
        raise LabError(f"{scope} dependency gate blocked: {', '.join(sorted(blocked))}")
    snapshot_arguments(stage["apt_snapshot"])
    if scope in {"host", "release"}:
        pinned_packages(stage["host_packages"].get("resolved"), stage["host_packages"]["packages"])
    if scope in {"images", "deploy", "release"}:
        image_package_arguments(stage["image_packages"])
    if scope in {"images", "deploy"}:
        image = stage["ubuntu_image"]
        for key in ("oci_index", "linux_amd64_manifest"):
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", image[key]):
                raise LabError(f"invalid Ubuntu {key} digest")
        for key in ("accel_ppp", "odhcp6c"):
            source = stage[key]
            if not HASH.fullmatch(source["sha256"]) or not source["archive"].startswith(
                "https://codeload.github.com/"
            ):
                raise LabError(f"invalid source archive pin: {key}")
    if scope in {"host", "deploy"}:
        if not HASH.fullmatch(lock["runtime"]["containerlab"]["sha256"]):
            raise LabError("invalid Containerlab archive checksum")


def pinned_packages(plan, names):
    pins = {}
    if not isinstance(plan, list):
        raise LabError("verified package record is missing its dependency plan")
    for entry in plan:
        match = re.fullmatch(r"([a-z0-9][a-z0-9+.-]+):(amd64|all)=([0-9][a-zA-Z0-9.+:~_-]*)", entry)
        if not match or match[1] in pins:
            raise LabError(f"invalid or duplicate resolved package: {entry}")
        pins[match[1]] = f"{match[1]}={match[3]}"
    if not set(names) <= pins.keys():
        raise LabError(f"dependency plan is missing packages: {sorted(set(names) - pins.keys())}")
    return [pins[name] for name in names]


def image_package_arguments(record, *, monitoring=False):
    plans = record.get("resolved", {})
    family = {"build": "odhcp-builder", "accel_build": "accel-builder", "accel_runtime": "bng"}
    arguments = {}
    for name in (
        "common",
        "build",
        "accel_build",
        "accel_runtime",
        "cpe",
        "router",
        "cgnat",
        "endpoint",
        *(("monitoring",) if monitoring else ()),
    ):
        plan = "base" if name == "common" else family.get(name, name)
        arguments[f"{name.upper()}_PACKAGES"] = " ".join(
            pinned_packages(plans.get(plan), record[name])
        )
    # Derived targets install on top of the base or shared builder.
    for plan in (
        "bng",
        "cpe",
        "router",
        "cgnat",
        "endpoint",
        *(("monitoring",) if monitoring else ()),
    ):
        shared = " ".join(pinned_packages(plans[plan], record["common"]))
        if shared != arguments["COMMON_PACKAGES"]:
            raise LabError(f"{plan}: package plan conflicts with the common image")
    accel_shared = " ".join(pinned_packages(plans["accel-builder"], record["build"]))
    if accel_shared != arguments["BUILD_PACKAGES"]:
        raise LabError("Accel-PPP package plan conflicts with the shared builder")
    return arguments


def aaa_package_arguments(record, base):
    plans = record.get("resolved", {})
    common = pinned_packages(base.get("resolved", {}).get("base"), base["common"])
    args = {}
    for role in ("aaa", "database", "nas"):
        plan = plans.get(role)
        if pinned_packages(plan, base["common"]) != common:
            raise LabError(f"{role}: Stage 05 package plan conflicts with the base")
        args[f"{role.upper()}_PACKAGES"] = " ".join(pinned_packages(plan, record[role]))
    return args


def snapshot_arguments(pin):
    hashes = pin["inrelease_sha256"]
    if (
        not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", pin["timestamp"])
        or set(hashes) != set(SUITES)
        or not all(HASH.fullmatch(value) for value in hashes.values())
    ):
        raise LabError("Ubuntu snapshot needs pinned signed InRelease hashes for all three suites")
    return {
        "APT_SNAPSHOT": pin["timestamp"],
        "APT_NOBLE_SHA256": hashes["noble"],
        "APT_UPDATES_SHA256": hashes["noble-updates"],
        "APT_SECURITY_SHA256": hashes["noble-security"],
    }


def docker_endpoint():
    result = json.loads(docker("info", "--format", "{{json .}}").stdout)
    if any("rootless" in item for item in result.get("SecurityOptions") or []):
        raise LabError(
            "Stage 02 requires the local rootful Docker daemon; detected rootless Docker"
        )
    return result["ServerVersion"]


def config_evidence(config, feature, module, builtin, loaded):
    if config.get(f"CONFIG_{feature}") == "y" or (module and module in builtin):
        return "built in"
    if module and module in loaded:
        return "loaded"
    if config.get(f"CONFIG_{feature}") == "m":
        return "available as module; active state unverified"
    if config and config.get(f"CONFIG_{feature}") != "y":
        return "missing in kernel config"
    return "unknown (running kernel config unavailable)"


def kernel_evidence():
    release = platform.release()
    proc_config = Path("/proc/config.gz")
    boot_config = Path(f"/boot/config-{release}")
    config = {}
    if proc_config.is_file():
        with gzip.open(proc_config, "rt") as stream:
            config = dict(
                line.strip().split("=", 1) for line in stream if line.startswith("CONFIG_")
            )
    elif boot_config.is_file():
        config = dict(
            line.split("=", 1)
            for line in boot_config.read_text().splitlines()
            if line.startswith("CONFIG_")
        )
    module_root = Path(f"/lib/modules/{release}")
    manifest = module_root / "modules.builtin"
    builtin = (
        {Path(line).stem.replace("-", "_") for line in manifest.read_text().splitlines()}
        if manifest.is_file()
        else set()
    )
    loaded = {path.name for path in Path("/sys/module").iterdir()}
    return {
        name: (config_evidence(config, feature, module, builtin, loaded), tier)
        for name, (feature, module, tier) in FEATURES.items()
    }


def network_conflicts(reserved, existing):
    return [
        f"{ip_network(wanted)} overlaps {actual} ({origin})"
        for wanted in set(reserved)
        for prefix, origin in existing
        if prefix not in {"default", "0.0.0.0/0", "::/0", "::/96"}
        and (actual := ip_network(prefix, strict=False)).version == ip_network(wanted).version
        and ip_network(wanted).overlaps(actual)
    ]


def occupied_names(plan):
    names = set(docker("ps", "-a", "--format", "{{.Names}}").stdout.splitlines())
    prefix = f"clab-{plan['name']}-"
    matches = {name for name in names if name.startswith(prefix)}
    if docker("ps", "-a", "--filter", f"label=containerlab={plan['name']}", "-q").stdout.strip():
        matches.add(f"Containerlab label {plan['name']}")
    return matches


def inspect_networks():
    ids = docker("network", "ls", "-q", "--no-trunc").stdout.split()
    return json.loads(docker("network", "inspect", *ids).stdout) if ids else []


def verify_conflicts(plan):
    conflicts = []
    existing = []
    for family in ("-4", "-6"):
        routes = json.loads(run("ip", "-j", family, "route", "show", "table", "all").stdout)
        existing.extend((route.get("dst", "default"), route.get("dev", "host")) for route in routes)
    for network in inspect_networks():
        if network["Name"] == plan["network"]:
            conflicts.append(f"Docker network name {plan['network']} already exists")
        existing.extend(
            (row["Subnet"], f"Docker network {network['Name']}")
            for row in network["IPAM"].get("Config") or []
            if row.get("Subnet")
        )
    conflicts.extend(network_conflicts(plan["reserved_networks"], existing))
    if run("ip", "link", "show", "dev", plan["bridge"], check=False).returncode == 0:
        conflicts.append(f"bridge interface {plan['bridge']} already exists")
    conflicts.extend(
        f"container or lab name already exists: {name}" for name in occupied_names(plan)
    )
    for node in plan["nodes"]:
        name = f"clab-{plan['name']}-{node}"
        if Path(f"/run/netns/{name}").is_symlink() or Path(f"/run/netns/{name}").exists():
            conflicts.append(f"network namespace name {name} already exists")
    if conflicts:
        raise LabError("network/lab conflicts:\n  " + "\n  ".join(sorted(set(conflicts))))


def clab_executable():
    path = shutil.which("containerlab")
    if not path:
        raise LabError("Containerlab binary not found on PATH")
    return path


def capability_bits():
    status = Path("/proc/self/status").read_text()
    return int(re.search(r"^CapEff:\s*([0-9a-f]+)$", status, re.MULTILINE)[1], 16)


def ppp_device_ready():
    ppp = Path("/dev/ppp")
    return ppp.is_char_device() and os.access(ppp, os.R_OK | os.W_OK)


def preflight(plan, probe=False):
    lock = load_lock()
    failures = []

    def check(label, condition, detail):
        print(f"{'OK' if condition else 'BLOCKED'} {label}: {detail}", flush=True)
        if not condition:
            failures.append(label)

    linux = platform.system() == "Linux"
    check("Linux", linux, platform.system())
    if not linux:
        return False
    os_release = platform.freedesktop_os_release()
    check(
        "Ubuntu 24.04",
        os_release["ID"] == "ubuntu" and os_release["VERSION_ID"] == "24.04",
        os_release["PRETTY_NAME"],
    )
    check("x86_64", platform.machine() == "x86_64", platform.machine())
    kernel = tuple(map(int, platform.release().split("-", 1)[0].split(".")[:2]))
    check("kernel minimum 6.8", kernel >= (6, 8), platform.release())
    full = plan["profile"] == "full"
    memory = int(re.search(r"^MemTotal:\s*(\d+)", Path("/proc/meminfo").read_text(), re.M)[1])
    cpus = len(os.sched_getaffinity(0))
    free = min(
        shutil.disk_usage(path).free
        for path in (ROOT, Path("/var/lib"), Path("/var/lib/docker"))
        if path.exists()
    )
    min_cpu, min_ram, min_disk = (4, 8, 20) if full else (2, 4, 12)
    check("CPU", cpus >= min_cpu, f"{cpus} available; needs {min_cpu}")
    check("RAM", memory >= min_ram * 1024**2 * 0.95, f"{memory // 1024} MiB; target {min_ram} GiB")
    check("disk", free >= min_disk * 1024**3, f"{free // 1024**3} GiB free; needs {min_disk} GiB")
    caps = capability_bits()
    for name, bit in (("NET_ADMIN", 12), ("NET_RAW", 13), ("SYS_ADMIN", 21)):
        check(f"CAP_{name}", bool(caps & (1 << bit)), "effective capability required")
    check("root", os.geteuid() == 0, "Containerlab and local namespace management")
    check(
        "/dev/ppp",
        ppp_device_ready(),
        "BNG/CPE device mapping requires a readable/writable character device",
    )
    for name, (evidence, tier) in kernel_evidence().items():
        if tier == "basic" or tier in {"cgnat", "bgp"} and plan.get(tier):
            check(
                f"kernel {name}",
                evidence in {"built in", "loaded", "available as module; active state unverified"}
                or (probe and evidence.startswith("unknown")),
                evidence,
            )
        elif tier == "device":
            check(f"kernel {name}", evidence != "missing in kernel config", evidence)
        else:
            print(f"LATER {name}: {evidence}", flush=True)
    operations = (
        ("Stage 03 tooling", access_host_tools),
        ("Docker", docker_endpoint),
        ("Containerlab version", clab_version),
        ("runtime pins", lambda: gate(lock, "deploy") or "verified Stage 02 image pins"),
        ("subnets and lab names", lambda: verify_conflicts(plan) or "no conflicts"),
    )
    if plan.get("cgnat"):
        operations += (("AAA pins", lambda: gate(lock, "aaa") or "verified Stage 05 image pins"),)
    for label, operation in operations:
        try:
            check(label, True, operation())
        except (LabError, OSError, subprocess.SubprocessError) as exc:
            check(label, False, str(exc))
    if plan.get("cgnat"):
        check(
            "CGNAT supervisor",
            bool(shutil.which("systemd-run")) and Path("/run/systemd/system").is_dir(),
            "host systemd transient timers required",
        )
    if probe:
        if os.geteuid() != 0 or not caps & (1 << 21):
            check(
                "namespace probe", False, "root with CAP_SYS_ADMIN required; no probe was started"
            )
        else:
            result = run(
                "unshare",
                "--net",
                "--",
                ROOT / "scripts/namespace-probe.sh",
                sys.executable,
                cwd=ROOT,
                check=False,
            )
            check(
                "namespace probe", result.returncode == 0, (result.stderr or result.stdout).strip()
            )
    else:
        print("NOT RUN namespace probe (observational mode; use --probe explicitly)", flush=True)
    return not failures


def access_host_tools():
    missing = [
        name for name in ("ip", "bridge", "tc", "nsenter", "sysctl") if not shutil.which(name)
    ]
    if missing:
        raise LabError(f"missing access networking tools: {', '.join(missing)}")
    return "ip/bridge/tc/nsenter/sysctl available; planned MTUs 1500/1504/1508"


def clab_version():
    version = load_lock()["runtime"]["containerlab"]["version"]
    result = run(clab_executable(), "version").stdout
    if not re.search(rf"\bversion:\s+{re.escape(version)}\b", result):
        raise LabError(f"Containerlab {version} required")
    return version
