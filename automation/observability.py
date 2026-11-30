"""Render and collect isolated Stage 10 monitoring through the lab lifecycle."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import selectors
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import yaml
from jsonschema import ValidationError

from automation import log_pipeline
from automation.aaa import AAA, database_storage
from automation.bgp import BGP
from automation.cgnat import CGNAT
from automation.ipam.validate import load_inventory
from automation.ipv6_pd import IPv6PD
from automation.nat_events import MANIFEST, atomic_json, manifest_entries, segment_name
from automation.pppoe import Fixture
from automation.runtime import (
    DOCKER,
    LabError,
    bounded_timeout,
    execution_budget,
    local_docker_env,
    run,
)
from automation.stage02 import ROOT, load_lock
from automation.topology import make_plan
from monitoring.exporters import aaa, bgp, bng, cgn, system
from monitoring.exporters.protocol import MAX_SNAPSHOT, Contract, clock, read_json, require

FILES = ROOT / "monitoring"
STATE = "monitoring.json"
NMS = "nms-01"
RUNTIME = "/run/isp-monitoring"
TMPFS = "rw,nosuid,nodev,noexec,size=512m,mode=0755"
MEMORY = 768 * 1024 * 1024
DS_UID = "isp-prometheus"
ENDPOINTS = {"exporter": 9910, "prometheus": 9090, "grafana": 3000}
ERRORS = (
    LabError,
    OSError,
    ValueError,
    TypeError,
    KeyError,
    AttributeError,
    IndexError,
    OverflowError,
    subprocess.SubprocessError,
)
WATCHED = {
    "bng": "pppoe_active_sessions",
    "aaa": "accounting_open_sessions",
    "pd": "ipv6_prefix_allocations",
    "bgp": "bgp_established_neighbors",
    "qos": "qos_validated_sessions",
    "recovery": "recovery_pending",
}


def dependency(pin):
    version = pin["prometheus_version"]
    if (
        pin["status"] != "VERIFIED"
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
        or pin["prometheus_archive"]
        != "https://github.com/prometheus/prometheus/releases/download/"
        f"v{version}/prometheus-{version}.linux-amd64.tar.gz"
        or not re.fullmatch(r"[0-9a-f]{64}", pin["prometheus_sha256"])
        or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pin["grafana_version"])
        or not re.fullmatch(r"docker\.io/grafana/grafana@sha256:[0-9a-f]{64}", pin["grafana_image"])
    ):
        raise LabError("monitoring upstream pins are missing or invalid")
    return pin


def contract_document(plan, inventory):
    result = yaml.safe_load((FILES / "metrics-contract.yml").read_text())
    roles = {node: row["role"] for node, row in plan["nodes"].items()}
    interfaces = {node: [] for node in roles}
    for link in plan["links"]:
        for endpoint in link["endpoints"]:
            interfaces[endpoint["node"].lower()].append(endpoint["interface"])
    bngs = [node for node, role in roles.items() if role == "bng"]
    routers = [node for node, role in roles.items() if role in {"edge", "upstream"}]
    sources = {
        "aaa": bngs,
        "bng": bngs,
        "pd": bngs,
        "qos": bngs,
        "recovery": bngs,
        "grants": [*bngs, "cgn-01"],
        "cgn": ["cgn-01"],
        "nat": ["cgn-01"],
        "bgp": routers,
        "transit": routers,
        "sql": ["db-01"],
        "radius": ["aaa-01"],
        "interfaces": [node for node in roles if interfaces[node]],
        "resources": list(roles),
        "logging": [NMS] if NMS in roles else [],
    }
    domains = {
        "node": list(roles),
        "role": sorted(set(roles.values())),
        "interface": sorted({name for rows in interfaces.values() for name in rows}),
        "source": list(sources),
        "result": ["accept", "reject"],
        "address_family": ["ipv4", "ipv6"],
        "direction": ["download", "upload", "rx", "tx"],
        "service_profile": sorted(inventory["service_profiles"]),
        "reason": ["invalid-record", "storage-exhausted", "storage-error", "source-gap"],
    }
    result.update(roles=roles, interfaces=interfaces, sources=sources, domains=domains)
    Contract(result)
    return result


def render(profile, dest, inventory=None):
    inventory = inventory or load_inventory()
    plan = make_plan(profile, inventory)
    doc = contract_document(plan, inventory)
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("alerts.yml", "recording-rules.yml"):
        shutil.copyfile(FILES / "prometheus" / name, dest / name)
    base = yaml.safe_load((FILES / "prometheus/prometheus.yml").read_text())
    if NMS in plan["nodes"]:
        for source, nodes in doc["sources"].items():
            if nodes:
                base["scrape_configs"].append(
                    {
                        "job_name": source,
                        "metrics_path": "/metrics/" + source,
                        "scrape_interval": "30s"
                        if source in {"resources", "interfaces"}
                        else "15s",
                        "scrape_timeout": "4s",
                        "sample_limit": doc["global_series_limit"],
                        "body_size_limit": "512KB",
                        "static_configs": [{"targets": ["127.0.0.1:9910"], "labels": {"nms": NMS}}],
                    }
                )
    (dest / "prometheus.yml").write_text(yaml.safe_dump(base, sort_keys=False))
    (dest / "contract.json").write_text(json.dumps(doc, sort_keys=True))
    for name in ("dashboards", "provisioning"):
        shutil.copytree(FILES / "grafana" / name, dest / name, dirs_exist_ok=True)
    return Contract(doc)


def bounded_command(*args, timeout=3, check=True, input_text=None, env=None):
    """Read and cap stdout while the subprocess runs. Suppress private stderr."""
    timeout = bounded_timeout(args[0], timeout)
    deadline = time.monotonic() + timeout
    data = bytearray()
    with (
        subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        ) as child,
        selectors.DefaultSelector() as select,
    ):
        try:
            if input_text is not None:
                payload = input_text.encode()
                require(len(payload) <= 4096, "fixed SQL input limit")
                child.stdin.write(payload)
                child.stdin.close()
            select.register(child.stdout, selectors.EVENT_READ)
            while select.get_map():
                left = deadline - time.monotonic()
                if left <= 0 or not select.select(left):
                    raise subprocess.TimeoutExpired(args[0], timeout)
                chunk = os.read(child.stdout.fileno(), 65536)
                if not chunk:
                    select.unregister(child.stdout)
                    continue
                data.extend(chunk)
                require(len(data) <= MAX_SNAPSHOT, "collector output limit exceeded")
            code = child.wait(timeout=max(0.001, deadline - time.monotonic()))
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()
    if check and code:
        raise LabError("read-only command returned an unsuccessful status")
    return SimpleNamespace(returncode=code, stdout=data.decode(), stderr="")


class Context:
    command_error = (LabError, subprocess.SubprocessError)

    def __init__(self, path, plan, info, rows, contract):
        self.path, self.rows, self.contract = path, rows, contract
        self.instance = info["instance"]
        profile = plan["profile"]
        self.aaa = AAA(path, profile, self.instance, rows, self.execute, None)
        self.cgn = CGNAT(path, profile, self.instance, rows, self.execute, None, self.aaa)
        self.pd = IPv6PD(path, plan, info, rows, self.execute, None, self.aaa)
        self.bgp = BGP(path, profile, self.instance, rows, self.execute, None)
        self.fixture = Fixture(path, profile, rows, self.execute, None, aaa=self.aaa)

    @staticmethod
    def execute(row, *args, **options):
        return bounded_command(
            *DOCKER,
            "exec",
            "-i",
            "--user",
            "0:0",
            row["Id"],
            *args,
            env=local_docker_env(),
            **options,
        )

    def command(self, node, *args, **options):
        return self.execute(self.rows[node], *args, **options)


def grants(context, node, emit):
    if node == "cgn-01":
        cgn.capacity(context, node, emit)
    else:
        cgn.grants(context, node, emit)
        bng.pd_grants(context, node, emit)


COLLECTORS = {
    "aaa": aaa.collect,
    "sql": aaa.sql_health,
    "radius": aaa.radius,
    "bgp": bgp.collect,
    "transit": bgp.transit,
    "cgn": cgn.collect,
    "grants": grants,
    "nat": cgn.evidence,
    "bng": bng.collect,
    "pd": bng.pd_allocations,
    "qos": bng.qos,
    "recovery": system.recovery,
    "resources": system.resources,
    "interfaces": system.interfaces,
}


def collect_one(context, source, node, previous, deadline):
    started = time.monotonic()
    samples, source_deadlines = [], []
    old = previous.get((source, node), {})

    def emit(name, value, *, valid_until=None, **labels):
        if valid_until is not None:
            require(type(valid_until) in (float, int) and valid_until > time.monotonic())
            source_deadlines.append(valid_until)
        metric = "isp_lab_" + name
        labels["node"] = node
        context.contract.sample(metric, labels, value)
        samples.append([metric, labels, value])

    try:
        remaining = deadline - started
        require(remaining > 0, "collection cycle exhausted")
        with execution_budget(min(remaining, 5 if source in {"grants", "qos", "transit"} else 2.5)):
            COLLECTORS[source](context, node, emit)
        require(time.monotonic() <= deadline)
        up = 1
    except ERRORS:
        up = 0
        samples.clear()
    return {
        "source": source,
        "node": node,
        "up": up,
        "samples": samples,
        "observed_mono": started,
        "valid_until": min(source_deadlines) if up and source_deadlines else None,
        "duration": time.monotonic() - started,
        "last_success": time.time() if up else old.get("last_success"),
        "errors": (old.get("errors", 0) + (not up)),
    }


def witnesses(path, rows):
    files = (
        "instance.json",
        "lab.clab.yml",
        "resilience.json",
        "pppoe.json",
        "cgnat.json",
        "ipv6.json",
        "bgp.json",
        STATE,
    )
    hashes = {}
    for name in files:
        file = path / name
        try:
            with file.open("rb") as stream:
                data = stream.read(MAX_SNAPSHOT + 1)
            require(len(data) <= MAX_SNAPSHOT)
            hashes[name] = hashlib.sha256(data).hexdigest()
        except FileNotFoundError:
            hashes[name] = None
    nodes = {}
    for node, row in rows.items():
        pid = row["State"]["Pid"]
        proc = Path(f"/proc/{pid}")
        stamp = (proc / "stat").read_text().rsplit(")", 1)[1].split()[19]
        ns = (proc / "ns/net").stat()
        nodes[node] = [row["Id"], pid, stamp, ns.st_dev, ns.st_ino]
    return {"files": hashes, "nodes": nodes, "boot": clock()["boot"]}


def retained_nat_gaps(context, observed, config):
    cgn = context.cgn.configured()
    directory = cgn.evidence_dir
    source = directory / MANIFEST
    manifest = read_json(source, 32 * 1024)
    entries = manifest_entries(manifest)
    rows = []
    # This telemetry mirror reads only the newest sealed segment. The full
    # forensic chain, including any earlier gaps, remains in the private store.
    for segment in entries[-1:]:
        with (directory / segment_name(segment["serial"])).open("rb") as stream:
            body = stream.read(segment["bytes"] + 1)
        require(
            len(body) == segment["bytes"]
            and body.endswith(b"\n")
            and hashlib.sha256(body).hexdigest() == segment["sha256"],
            "invalid sealed NAT evidence",
        )
        for offset, line in enumerate(body.splitlines(), 1):
            row = json.loads(line)
            require((row["segment"], row["offset"]) == (segment["serial"], offset))
            if row["type"] == "GAP":
                require(
                    row["deployment"] == context.instance
                    and row["deployment_generation"] == cgn.generation
                    and row["mapping_sha256"] == cgn.mapping.digest
                    and row["integrity"] == "incomplete",
                    "invalid NAT evidence scope",
                )
                stamp = datetime.fromisoformat(row["observed_utc"])
                require(stamp.utcoffset() is not None and stamp.timestamp() <= observed + 3)
                rows.append(
                    log_pipeline.event(
                        scope=context.instance,
                        config=config,
                        mapping=cgn.mapping.digest,
                        node="cgn-01",
                        source="nat",
                        kind="gap",
                        observed=observed,
                        event_at=stamp.timestamp(),
                    )
                )
    require(manifest == read_json(source, 32 * 1024), "NAT retention changed during observation")
    return rows[-64:]


def log_events(context, entries, previous, observed, config, *, clock_changed=False):
    records = []
    for entry in entries:
        source, node = entry["source"], entry["node"]
        if source not in log_pipeline.EVIDENCE:
            continue
        old = previous.get((source, node))
        kinds = []
        if old is None or old["up"] != entry["up"]:
            kinds.append("source-available" if entry["up"] else "source-unavailable")
        metric = "isp_lab_" + WATCHED.get(source, "nat_evidence_gap")
        values = [value for name, _, value in entry["samples"] if name == metric]
        past = [value for name, _, value in (old or {}).get("samples", []) if name == metric]
        if source == "nat" and values and values != past:
            kinds.append("gap" if values[0] else "gap-cleared")
        elif source in WATCHED and values and past and sum(values) != sum(past):
            kinds.append(
                "measurement-increased" if sum(values) > sum(past) else "measurement-decreased"
            )
        for kind in kinds:
            records.append(
                log_pipeline.event(
                    scope=context.instance,
                    config=config,
                    mapping=context.cgn.mapping.digest,
                    node=node,
                    source=source,
                    kind=kind,
                    observed=observed,
                )
            )
    evidence_valid = True
    try:
        records.extend(retained_nat_gaps(context, observed, config))
    except ERRORS:
        evidence_valid = False
    if clock_changed:
        records.append(
            log_pipeline.event(
                scope=context.instance,
                config=config,
                mapping=context.cgn.mapping.digest,
                node=NMS,
                source="nat",
                kind="clock-discontinuity",
                observed=observed,
            )
        )
    home = database_storage("full", context.instance)
    stats = log_pipeline.Store(home / "operational-telemetry").append(records, observed)
    return {**stats, "nat_mirror_incomplete": int(not evidence_valid)}


def transfer(row, path, content, mode="0644", owner="0:0"):
    from automation.lifecycle import execute

    execute(
        row,
        "sh",
        "-ec",
        'umask 077; f=$(mktemp "$1.ingest.XXXXXX"); trap \'rm -f -- "$f"\' EXIT; '
        'cat > "$f"; chmod "$2" "$f"; chown "$3" "$f"; mv -f -- "$f" "$1"',
        "monitoring-transfer",
        path,
        mode,
        owner,
        input_text=content,
        timeout=4,
    )


def verified(path, expected):
    from automation.lifecycle import load_state, owned_containers, verify_container

    plan, info = load_state(path, path.name)
    require(
        plan["profile"] == "full" and plan.get("monitoring"), "monitoring full opt-in is required"
    )
    require(expected in (None, info["instance"]), "monitoring owner changed")
    rows = owned_containers(plan, info["instance"])
    require(rows.keys() == plan["nodes"].keys(), "incomplete owned monitoring topology")
    for node, row in rows.items():
        verify_container(row, plan["nodes"][node], info["image_ids"], plan)
    return plan, info, rows


def cycle(path, expected):
    plan, info, rows = verified(path, expected)
    state = read_json(path / STATE)
    require(state["instance"] == expected and state["nms"] == rows[NMS]["Id"])
    contract_doc = contract_document(plan, load_inventory(path / "inventory.json"))
    contract = Contract(contract_doc)
    context = Context(path, plan, info, rows, contract)
    before = witnesses(path, rows)
    ledger = path / "monitoring-ledger.json"
    previous, prior_clock = {}, None
    started = clock()
    try:
        old = read_json(ledger)
        if old["generation"] == before:
            previous = {(row["source"], row["node"]): row for row in old["entries"]}
            prior_clock = old.get("clock")
    except (FileNotFoundError, ValueError):
        pass
    clock_changed = bool(
        prior_clock
        and (
            started["mono"] < prior_clock["mono"]
            or abs(started["wall"] - prior_clock["wall"] - started["mono"] + prior_clock["mono"])
            > 3
        )
    )
    if clock_changed:
        previous = {}
    deadline = started["mono"] + 16
    with ThreadPoolExecutor(max_workers=4) as workers:
        tasks = [
            workers.submit(collect_one, context, source, node, previous, deadline)
            for source, nodes in contract.sources.items()
            if source in COLLECTORS
            for node in nodes
        ]
        entries = [task.result() for task in tasks]
    _, _, current = verified(path, expected)
    require(before == witnesses(path, current), "ownership or namespace changed during collection")
    observed = clock()
    require(
        abs((observed["wall"] - started["wall"]) - (observed["mono"] - started["mono"])) <= 3,
        "monitoring clock discontinuity",
    )
    mark = time.monotonic()
    try:
        stats = log_events(
            context,
            entries,
            previous,
            observed["wall"],
            state["config"],
            clock_changed=clock_changed,
        )
        ready = 1
    except (OSError, ValueError, ValidationError) as exc:
        # Only fixed diagnostic categories leave this boundary.
        print("operational telemetry " + log_pipeline.failure_category(exc), file=sys.stderr)
        stats, ready = {"failure": log_pipeline.failure_category(exc)}, 0
    last = previous.get(("logging", NMS), {})
    diagnostics = {
        labels["reason"]: value
        for name, labels, value in last.get("samples", [])
        if name == "isp_lab_operational_log_errors_total"
    }
    reason = stats.get("failure") or ("source-gap" if stats.get("nat_mirror_incomplete") else None)
    if reason:
        diagnostics[reason] = diagnostics.get(reason, 0) + 1
    entries.append(
        {
            "source": "logging",
            "node": NMS,
            "up": 1,
            "observed_mono": mark,
            "duration": time.monotonic() - mark,
            "last_success": time.time(),
            "errors": last.get("errors", 0),
            "samples": [
                ["isp_lab_operational_log_ready", {"node": NMS}, ready],
                *[
                    ["isp_lab_operational_log_errors_total", {"node": NMS, "reason": key}, value]
                    for key, value in diagnostics.items()
                ],
            ],
        }
    )
    snapshot = dict(version=1, **started, entries=entries)
    contract.validate(snapshot, clock())
    encoded = json.dumps(snapshot, allow_nan=False)
    require(len(encoded.encode()) <= MAX_SNAPSHOT)
    require(before == witnesses(path, current), "generation changed before snapshot publication")
    transfer(rows[NMS], RUNTIME + "/snapshot.json", encoded)
    atomic_json(
        ledger, {"generation": before, "entries": entries, "logging": stats, "clock": observed}
    )


def static_main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("smoke", "full"), default="full")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    dependency(load_lock()["runtime"]["monitoring"])
    result = render(args.profile, args.output)
    print(
        f"{args.profile} rendered with {len(result.metrics)} metrics. "
        f"NMS present: {NMS in result.roles}"
    )


def grafana_ini(root):
    return f"""[paths]
data = {root}/data/grafana
logs = {root}/data/grafana-logs
plugins = {root}/data/grafana-plugins
provisioning = {root}/provisioning
[server]
http_addr = 127.0.0.1
http_port = 3000
[security]
admin_user = isp-operator
admin_password = $__file{{{root}/credentials/admin}}
secret_key = $__file{{{root}/credentials/signing}}
[auth.anonymous]
enabled = false
[users]
allow_sign_up = false
allow_org_create = false
[analytics]
reporting_enabled = false
check_for_updates = false
check_for_plugin_updates = false
[plugins]
preinstall_disabled = true
plugin_admin_enabled = false
[log]
mode = console
"""


def service_unit(instance):
    require(re.fullmatch(r"[0-9a-f]{32}", instance))
    return f"isp-bng-monitoring-{instance}"


def stop_timer(instance):
    unit = service_unit(instance)
    names = (unit + ".timer", unit + ".service")
    run("systemctl", "stop", *names, check=False, timeout=5)
    for name in names:
        result = run("systemctl", "is-active", "--quiet", name, check=False, timeout=3)
        if result.returncode in (0, 1):
            raise LabError("owned monitoring timer or worker is still active")


def start_timer(profile, instance):
    run(
        "systemd-run",
        "--quiet",
        f"--unit={service_unit(instance)}",
        "--on-active=2s",
        "--on-unit-inactive=10s",
        "--timer-property=AccuracySec=1s",
        "--property=RuntimeMaxSec=30s",
        "--property=TimeoutStopSec=2s",
        "--property=CPUQuota=50%",
        "--property=MemoryMax=256M",
        "--property=Nice=10",
        f"--property=WorkingDirectory={ROOT}",
        sys.executable,
        "-m",
        "automation.lifecycle",
        "monitoring-cycle",
        "--profile",
        profile,
        "--instance",
        instance,
        "--apply",
        timeout=7,
    )


def status(path, expected):
    from automation.lifecycle import execute

    plan, info, rows = verified(path, expected)
    if not (path / STATE).exists():
        return {"monitoring_ready": False, "state": "not-configured"}
    state = read_json(path / STATE)
    require(state["instance"] == info["instance"] and state["nms"] == rows[NMS]["Id"])
    nms = rows[NMS]
    result = execute(nms, "python3", "-m", "monitoring.exporters.readiness", timeout=8, check=False)
    if result.returncode:
        return {"monitoring_ready": False, "state": "unavailable"}
    services = json.loads(result.stdout)
    sources = sum(
        len(nodes)
        for nodes in contract_document(plan, load_inventory(path / "inventory.json"))[
            "sources"
        ].values()
    )
    services["monitoring_ready"] = (
        services["exporter"]
        and services["prometheus"]
        and services["grafana"]
        and services["fresh_sources"] == sources
        and services["log_storage_ready"]
        and services["active_targets"]
        == len(
            [
                v
                for v in contract_document(plan, load_inventory(path / "inventory.json"))[
                    "sources"
                ].values()
                if v
            ]
        )
    )
    services["expected_sources"] = sources
    return services


def stop(path, instance, nms):
    from automation.lifecycle import execute

    if not (path / STATE).exists():
        return
    state = read_json(path / STATE)
    require(state["instance"] == instance, "monitoring instance mismatch")
    stop_timer(instance)
    if nms and nms["State"]["Running"]:
        require(state["nms"] == nms["Id"], "monitoring container mismatch")
        transfer(nms, RUNTIME + "/stop", "")
        result = execute(
            nms,
            "timeout",
            "12",
            "flock",
            f"{RUNTIME}/data/supervisor.lock",
            "true",
            timeout=14,
            check=False,
        )
        require(result.returncode == 0, "owned monitoring processes did not stop")
    (path / STATE).unlink()
    (path / "monitoring-ledger.json").unlink(missing_ok=True)


def configure(path, expected=None):
    from automation.images import verify_images
    from automation.lifecycle import docker, execute
    from automation.pppoe import poll
    from automation.runtime import gate

    plan, info, rows = verified(path, expected)
    gate(load_lock(), "deploy")
    gate(load_lock(), "aaa")
    dependency(load_lock()["runtime"]["monitoring"])
    require(verify_images(plan) == info["image_ids"], "owned image metadata changed")
    require(not (path / STATE).exists(), "stop the existing monitoring configuration first")
    for name in ("aaa", "cgnat", "ipv6", "bgp", "pppoe"):
        require((path / f"{name}.json").is_file(), f"{name} configuration is required")
    context = Context(
        path,
        plan,
        info,
        rows,
        Contract(contract_document(plan, load_inventory(path / "inventory.json"))),
    )
    require(context.aaa.radius_running(), "FreeRADIUS must be ready")
    context.cgn.configured()
    context.pd.cfg()
    context.bgp.state()
    require(
        not any(context.fixture.state().get(key) for key in ("capacity", "pap", "pool_test")),
        "monitoring requires the normal full PPP fixture",
    )
    require(context.bgp.status()["ready"], "BGP transit is not ready")
    nms = rows[NMS]
    root = RUNTIME
    execute(
        nms,
        "install",
        "-d",
        "-m",
        "0755",
        f"{root}/dashboards",
        f"{root}/provisioning",
        f"{root}/provisioning/datasources",
        f"{root}/provisioning/dashboards",
        f"{root}/credentials",
    )
    execute(nms, "install", "-d", "-o", "65534", "-g", "65534", "-m", "0700", f"{root}/data")
    execute(nms, "rm", "-f", f"{root}/stop")
    for name in ("admin", "signing"):
        target = f"{root}/credentials/{name}"
        if execute(nms, "test", "-s", target, check=False).returncode:
            transfer(nms, target, secrets.token_urlsafe(36), "0400", "65534:65534")
    from tempfile import TemporaryDirectory

    config = hashlib.sha256()
    with TemporaryDirectory() as temporary:
        rendered = Path(temporary)
        render("full", rendered, load_inventory(path / "inventory.json"))
        (rendered / "grafana.ini").write_text(grafana_ini(root))
        for file in sorted(rendered.rglob("*")):
            if file.is_file():
                relative = file.relative_to(rendered).as_posix()
                content = file.read_text()
                config.update(relative.encode() + b"\0" + content.encode() + b"\0")
                transfer(nms, f"{root}/{relative}", content)
    execute(nms, "promtool", "check", "config", f"{root}/prometheus.yml", timeout=10)
    atomic_json(
        path / STATE, {"instance": info["instance"], "nms": nms["Id"], "config": config.hexdigest()}
    )
    try:
        cycle(path, info["instance"])
        docker(
            "exec",
            "-d",
            "--user",
            "0:0",
            nms["Id"],
            "setpriv",
            "--reuid=65534",
            "--regid=65534",
            "--clear-groups",
            "--bounding-set=-all",
            "--inh-caps=-all",
            "--ambient-caps=-all",
            "--no-new-privs",
            "python3",
            "-m",
            "monitoring.exporters.supervisor",
            timeout=4,
        )
        start_timer(plan["profile"], info["instance"])

        def services_ready():
            state = status(path, expected)
            return state.get("grafana") and state.get("prometheus") and state.get("exporter")

        poll(services_ready, "Prometheus and provisioned Grafana", seconds=40)
    except BaseException:
        stop(path, info["instance"], nms)
        raise


@contextmanager
def monitor_lock(path):
    fd = os.open(path / "monitoring.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LabError("another monitoring operation is in progress") from exc
        yield
    finally:
        os.close(fd)


def handle(path, args):
    if args.action == "monitoring-status":
        result = status(path, args.instance)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["monitoring_ready"] else 1
    if args.action == "monitoring-cycle":
        require(
            re.fullmatch(r"[0-9a-f]{32}", args.instance or ""),
            "monitoring cycle requires its owner",
        )
    with monitor_lock(path):
        if args.action == "monitoring-cycle":
            cycle(path, args.instance)
        elif args.action == "configure-monitoring":
            configure(path, args.instance)
        else:
            _, info, rows = verified(path, args.instance)
            stop(path, info["instance"], rows[NMS])
    return 0


if __name__ == "__main__":
    static_main()
