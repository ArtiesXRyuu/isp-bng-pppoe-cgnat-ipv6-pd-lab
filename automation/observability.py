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
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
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
from monitoring.exporters.protocol import (
    MAX_SNAPSHOT,
    SNAPSHOT_VERSION,
    Contract,
    clock,
    elapsed_between,
    read_json,
    require,
)

FILES = ROOT / "monitoring"
STATE = "monitoring.json"
DESTROYING = "monitoring-destroying"
NMS = "nms-01"
RUNTIME = "/run/isp-monitoring"
COLLECTION_SECONDS = 18
WORKERS = 4
TMPFS = "rw,nosuid,nodev,noexec,size=512m,mode=0755"
MEMORY = 768 * 1024 * 1024
DS_UID = "isp-prometheus"
ENDPOINTS = {"exporter": 9910, "prometheus": 9090, "grafana": 3000}
UNPRIVILEGED = (
    "setpriv",
    "--reuid=65534",
    "--regid=65534",
    "--clear-groups",
    "--bounding-set=-all",
    "--inh-caps=-all",
    "--ambient-caps=-all",
    "--no-new-privs",
)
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
        "reconciliation": ["cgn-01", "edge-01"],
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
        "timing": ["planned", "worker-loss-observed"],
        "reconciler": ["cgnat", "ipv6", "bgp"],
        "address_family": ["ipv4", "ipv6"],
        "grant_state": ["matched", "missing", "pending", "expired", "revoked", "unknown"],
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
    expected = []
    if NMS in plan["nodes"]:
        for source, nodes in doc["sources"].items():
            for node in nodes:
                expected.append(
                    {
                        "record": "isp_lab:source_expected",
                        "expr": "vector(1)",
                        "labels": {"source": source, "node": node},
                    }
                )
        for source, metric in (
            ("bng", "isp_lab_accel_ready"),
            ("aaa", "isp_lab_pppoe_expected_sessions"),
            ("logging", "isp_lab_operational_log_ready"),
            ("logging", "isp_lab_operational_nat_mirror_complete"),
        ):
            for node in doc["sources"][source]:
                expected.append(
                    {
                        "record": "isp_lab:measurement_missing",
                        "expr": f'vector(1) unless on () {metric}{{node="{node}"}}',
                        "labels": {"source": source, "node": node, "measurement": metric},
                    }
                )
    rules = [{"name": "isp-lab-expected", "rules": expected}] if expected else []
    (dest / "expected-sources.yml").write_text(yaml.safe_dump({"groups": rules}, sort_keys=False))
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
    host_command = staticmethod(bounded_command)

    def __init__(self, path, plan, info, rows, contract):
        self.path, self.rows, self.contract = path, rows, contract
        self.cache = {}
        self.guards = {}
        self.cache_lock = threading.Lock()
        self.acquisition = threading.local()
        self.instance = info["instance"]
        profile = plan["profile"]
        self.aaa = AAA(path, profile, self.instance, rows, self.execute, None)
        self.cgn = CGNAT(path, profile, self.instance, rows, self.execute, None, self.aaa)
        self.pd = IPv6PD(path, plan, info, rows, self.execute, None, self.aaa)
        self.bgp = BGP(path, profile, self.instance, rows, self.execute, None)
        self.fixture = Fixture(path, profile, rows, self.execute, None, aaa=self.aaa)

    def shared(self, name, reader):
        # One read and one verdict per acquisition. Failed reads are scoped
        # to dependent observations for this cycle, never carried to the next.
        with self.cache_lock:
            first = name not in self.cache
            if first:
                self.cache[name] = (Future(), clock())
            result, started = self.cache[name]
        if started["mono"] < getattr(self.acquisition, "started", started)["mono"]:
            self.acquisition.started = started
        if first:
            try:
                result.set_result(reader())
            except ERRORS as exc:
                result.set_exception(exc)
            except BaseException:
                result.cancel()
                raise
        return result.result(timeout=bounded_timeout(name, 7))

    def guard(self, source, node, verify, *, family=None):
        with self.cache_lock:
            self.guards[source, node, family] = verify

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


def changed_guards(context):
    failed = []
    with execution_budget(3):
        for key, verify in context.guards.items():
            try:
                with execution_budget(1.25):
                    require(verify(), "source generation changed")
            except ERRORS:
                failed.append(key)
    return failed


def omit_changed(entries, failures, previous):
    for source, node, family in failures:
        for entry in entries:
            if (entry["source"], entry["node"]) != (source, node):
                continue
            if family and entry["up"]:
                entry["samples"] = [
                    row for row in entry["samples"] if row[1].get("address_family") != family
                ]
                entry["samples"].append(
                    [
                        "isp_lab_forwarding_grants_witnessed",
                        {"node": node, "address_family": family},
                        0,
                        None,
                    ]
                )
                entry["samples"].append(
                    [
                        "isp_lab_forwarding_grants_state",
                        {"node": node, "address_family": family, "grant_state": "unknown"},
                        1,
                        None,
                    ]
                )
            elif entry["up"]:
                last = previous.get((source, node), {}).get("last_success")
                entry.update(up=0, samples=[], last_success=last, errors=entry["errors"] + 1)


def grants(context, node, emit):
    if node == "cgn-01":
        cgn.capacity(context, node, emit)
    else:
        for family, collect in (("ipv4", cgn.grants), ("ipv6", bng.pd_grants)):
            samples = []
            try:
                with execution_budget(3.5):
                    collect(
                        context, node, lambda *args, buffer=samples, **kw: buffer.append((args, kw))
                    )
            except ERRORS:
                emit("forwarding_grants_witnessed", 0, address_family=family)
                emit("forwarding_grants_state", 1, address_family=family, grant_state="unknown")
            else:
                for args, options in samples:
                    emit(*args, **options)
                emit("forwarding_grants_witnessed", 1, address_family=family)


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
    "reconciliation": system.reconciliation,
    "resources": system.resources,
    "interfaces": system.interfaces,
}


def collect_one(context, source, node, previous, deadline):
    started = clock()
    acquisition = getattr(context, "acquisition", None)
    if acquisition is not None:
        acquisition.started = started
    samples = []
    old = previous.get((source, node), {})

    def emit(name, value, *, valid_until=None, **labels):
        if valid_until is not None:
            require(type(valid_until) in (float, int) and valid_until >= started["mono"])
        metric = "isp_lab_" + name
        labels["node"] = node
        context.contract.sample(metric, labels, value)
        samples.append([metric, labels, value, valid_until])

    try:
        remaining = deadline - started["mono"]
        require(remaining > 0, "collection cycle exhausted")
        with execution_budget(min(remaining, 7 if source in {"grants", "qos", "transit"} else 2.5)):
            COLLECTORS[source](context, node, emit)
        require(time.monotonic() <= deadline)
        up = 1
    except ERRORS:
        up = 0
        samples.clear()
    finished = clock()
    if acquisition is not None:
        started = acquisition.started
    if not up and old.get("last_success") and old["last_success"]["mono"] > started["mono"]:
        old = {**old, "last_success": None}
    entry = envelope(source, node, started, finished, up, samples, old)
    return entry


def envelope(source, node, started, finished, up, samples, old):
    # The first-read boundary is a conservative observation timestamp for a
    # multi-read source. Later verification does not extend its lifetime.
    return {
        "source": source,
        "node": node,
        "up": up,
        "samples": samples,
        "started": started,
        "observed": started,
        "finished": finished,
        "duration": elapsed_between(started, finished),
        "last_success": started if up else old.get("last_success"),
        "errors": old.get("errors", 0) + (not up),
    }


def stable_pdp(rows):
    fields = ("node", "class", "sid", "ifindex", "cpe_index", "group", "prefix", "lan")
    return (
        rows["pending"],
        {key: [row.get(k) for k in fields] for key, row in rows["rows"].items()},
    )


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


def retained_nat_gaps(context, observed, config, cursor):
    """Advance over immutable sealed evidence without exposing any flow identity."""
    cgn = context.cgn.configured()
    directory = cgn.evidence_dir
    manifest = directory / MANIFEST
    raw = log_pipeline.private_bytes(manifest, 32 * 1024)
    entries = manifest_entries(json.loads(raw))
    scope = {
        "deployment": context.instance,
        "generation": cgn.generation,
        "mapping_sha256": cgn.mapping.digest,
    }
    current = cursor if cursor and cursor.get("scope") == scope else None
    coverage = bool(current and current["gap"])
    serial, offset, digest, sealed = (
        (current["serial"], current["offset"], current["digest"], current["sealed"])
        if current
        else (0, 0, None, True)
    )
    require(
        type(serial) is int
        and serial >= 0
        and type(offset) is int
        and offset >= 0
        and type(sealed) is bool
        and (digest is None or re.fullmatch(r"[0-9a-f]{64}", digest)),
        "invalid NAT mirror cursor",
    )
    discontinuity = False
    if entries:
        earliest, latest = entries[0]["serial"], entries[-1]["serial"]
        require(serial <= latest, "NAT mirror manifest regressed")
        if serial < earliest and (serial + 1 < earliest or not sealed):
            coverage = discontinuity = True
    else:
        require(serial == 0, "NAT mirror manifest was replaced")
    rows = []
    if discontinuity:
        rows.append(
            log_pipeline.event(
                scope=context.instance,
                config=config,
                mapping=cgn.mapping.digest,
                node="cgn-01",
                source="nat",
                kind="mirror-discontinuity",
                observed=observed,
                evidence=[scope, serial, offset, earliest],
            )
        )
    candidates = [row for row in entries if row["serial"] >= serial]
    if candidates and candidates[0]["serial"] == serial:
        require(candidates[0]["sha256"] == digest, "NAT mirror anchor was replaced")
        if sealed:
            candidates = candidates[1:]
    budget = 128
    for segment in candidates[:4]:
        seq = segment["serial"]
        body = log_pipeline.private_bytes(directory / segment_name(seq), segment["bytes"])
        require(
            len(body) == segment["bytes"]
            and body.endswith(b"\n")
            and hashlib.sha256(body).hexdigest() == segment["sha256"],
            "invalid sealed NAT evidence",
        )
        lines = body.splitlines()
        start = offset if seq == serial else 0
        require(start < len(lines), "cursor offset outside sealed segment")
        serial, digest, sealed = seq, segment["sha256"], False
        for offset, line in enumerate(lines[start:], start + 1):
            row = json.loads(line)
            require((row["segment"], row["offset"]) == (serial, offset))
            require(
                row["deployment"] == context.instance
                and row["deployment_generation"] == cgn.generation
                and row["mapping_sha256"] == cgn.mapping.digest,
                "invalid NAT evidence scope",
            )
            kind = {"GAP": "gap", "NEW": "nat-flow-opened"}.get(row["type"])
            if kind:
                if kind == "gap":
                    require(row["integrity"] == "incomplete")
                stamp = datetime.fromisoformat(row["observed_utc"])
                require(stamp.utcoffset() is not None and stamp.timestamp() <= observed + 3)
                rows.append(
                    log_pipeline.event(
                        scope=context.instance,
                        config=config,
                        mapping=cgn.mapping.digest,
                        node="cgn-01",
                        source="nat",
                        kind=kind,
                        observed=observed,
                        event_at=stamp.timestamp(),
                        evidence=[scope, serial, offset, digest],
                    )
                )
                budget -= 1
            if not budget:
                break
        sealed = offset == len(lines)
        if not budget:
            break
    require(raw == log_pipeline.private_bytes(manifest, 32 * 1024), "NAT manifest rotated mid-read")
    complete = not coverage and (not entries or sealed and serial == entries[-1]["serial"])
    return (
        rows,
        {
            "scope": scope,
            "serial": serial,
            "offset": offset,
            "digest": digest,
            "sealed": sealed,
            "gap": coverage,
        },
        complete,
    )


def log_events(context, entries, previous, observed_clock, config, *, clock_changed=False):
    observed = observed_clock["wall"]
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
        values = [value for name, _, value, _ in entry["samples"] if name == metric]
        past = [value for name, _, value, _ in (old or {}).get("samples", []) if name == metric]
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
    home = database_storage("full", context.instance)
    store = log_pipeline.Store(home / "operational-telemetry")
    cursor = None
    try:
        try:
            previous_cursor = store.checkpoint("nat-mirror.json")
        except (ValueError, KeyError, TypeError):
            previous_cursor = None
        events, cursor, complete = retained_nat_gaps(context, observed, config, previous_cursor)
        records.extend(events)
    except ERRORS:
        complete = False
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
    stats = store.append(records, observed, clock=observed_clock)
    if cursor is not None:
        try:
            atomic_json(store.path / "nat-mirror.json", cursor)
        except OSError as exc:
            return {
                **stats,
                "nat_mirror_incomplete": 1,
                "mirror_error": log_pipeline.failure_category(exc),
            }
    return {**stats, "nat_mirror_incomplete": int(not complete)}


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
    require(not (path / DESTROYING).exists(), "owned instance destroy is in progress")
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
        if old.get("version") == SNAPSHOT_VERSION and old["generation"] == before:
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
    deadline = started["mono"] + COLLECTION_SECONDS
    with ThreadPoolExecutor(max_workers=WORKERS) as workers:
        tasks = [
            workers.submit(collect_one, context, source, node, previous, deadline)
            for source in sorted(COLLECTORS, key=lambda key: key in {"resources", "interfaces"})
            for node in contract.sources[source]
        ]
        entries = [task.result() for task in tasks]
    _, _, current = verified(path, expected)
    if before != witnesses(path, current):
        transfer(rows[NMS], RUNTIME + "/snapshot.json", "{}")
        raise LabError("ownership or namespace changed during collection")
    observed = clock()
    elapsed_between(started, observed)
    mark = clock()
    try:
        stats = log_events(
            context,
            entries,
            previous,
            observed,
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
        for name, labels, value, _ in last.get("samples", [])
        if name == "isp_lab_operational_log_errors_total"
    }
    reason = (
        stats.get("failure")
        or stats.get("mirror_error")
        or ("source-gap" if stats.get("nat_mirror_incomplete") else None)
    )
    if reason:
        diagnostics[reason] = diagnostics.get(reason, 0) + 1
    entries.append(
        envelope(
            "logging",
            NMS,
            mark,
            clock(),
            1,
            [
                ["isp_lab_operational_log_ready", {"node": NMS}, ready, None],
                [
                    "isp_lab_operational_nat_mirror_complete",
                    {"node": NMS},
                    int(ready and not stats.get("nat_mirror_incomplete")),
                    None,
                ],
                *[
                    [
                        "isp_lab_operational_log_errors_total",
                        {"node": NMS, "reason": key},
                        value,
                        None,
                    ]
                    for key, value in diagnostics.items()
                ],
            ],
            last,
        )
    )
    scope = {"instance": state["instance"], "config": state["config"]}
    try:
        failed = changed_guards(context)
        omit_changed(entries, failed, previous)
        require(
            before == witnesses(path, current), "generation changed before snapshot publication"
        )
        published = clock()
        snapshot = dict(
            version=SNAPSHOT_VERSION,
            scope=scope,
            cycle_started=started,
            published=published,
            entries=entries,
        )
        contract.validate(snapshot, clock(), scope)
        encoded = json.dumps(snapshot, allow_nan=False)
        require(len(encoded.encode()) <= MAX_SNAPSHOT)
        transfer(rows[NMS], RUNTIME + "/snapshot.json", encoded)
        _, _, after = verified(path, expected)
        require(before == witnesses(path, after), "generation changed during snapshot publication")
        require(set(changed_guards(context)) <= set(failed), "source changed during publication")
    except ERRORS:
        transfer(rows[NMS], RUNTIME + "/snapshot.json", "{}")
        raise
    atomic_json(
        ledger,
        {
            "version": SNAPSHOT_VERSION,
            "generation": before,
            "entries": entries,
            "logging": stats,
            "clock": published,
        },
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
    result = execute(
        nms,
        *UNPRIVILEGED,
        "python3",
        "-m",
        "monitoring.exporters.readiness",
        timeout=12,
        check=False,
    )
    if result.returncode:
        return {"monitoring_ready": False, "state": "unavailable"}
    services = json.loads(result.stdout)
    scope_matches = services.pop("scope") == {
        "instance": info["instance"],
        "config": state["config"],
    }
    expected = sum(
        len(nodes)
        for nodes in contract_document(plan, load_inventory(path / "inventory.json"))[
            "sources"
        ].values()
    )
    services["monitoring_ready"] = (
        scope_matches
        and services["expected_sources"] == expected
        and all(
            services.get(key)
            for key in (
                "exporter",
                "prometheus",
                "grafana",
                "snapshot_valid",
                "process_identity",
                "target_identity",
                "source_collection_ready",
                "log_storage_ready",
            )
        )
    )
    return services


def stop(path, instance, nms):
    from automation.lifecycle import execute

    if not (path / STATE).exists():
        return
    state = read_json(path / STATE)
    require(state["instance"] == instance, "monitoring instance mismatch")
    if nms:
        require(state["nms"] == nms["Id"], "monitoring container mismatch")
    stop_timer(instance)
    if nms and nms["State"]["Running"]:
        transfer(nms, RUNTIME + "/stop", "")
        result = execute(
            nms,
            *UNPRIVILEGED,
            "timeout",
            "12",
            "flock",
            f"{RUNTIME}/data/supervisor.lock",
            "true",
            timeout=14,
            check=False,
        )
        require(result.returncode == 0, "owned monitoring processes did not stop")
        result = execute(
            nms, "python3", "-m", "monitoring.exporters.readiness", "--stopped", check=False
        )
        require(
            result.returncode == 0, "monitoring ports still have listeners; keep instance state"
        )
    (path / STATE).unlink()
    (path / "monitoring-ledger.json").unlink(missing_ok=True)


def configure(path, expected=None):
    from automation.images import verify_images
    from automation.lifecycle import docker, execute
    from automation.pppoe import poll
    from automation.runtime import gate

    require(not (path / DESTROYING).exists(), "owned instance destroy is in progress")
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
        result = execute(
            nms,
            "python3",
            "-m",
            "monitoring.exporters.readiness",
            "--credential",
            name,
            check=False,
        )
        require(result.returncode in {0, 3}, "unsafe existing monitoring credential")
        if result.returncode == 3:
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
    transfer(
        nms,
        f"{root}/scope.json",
        json.dumps(
            {
                "instance": info["instance"],
                "config": config.hexdigest(),
            }
        ),
    )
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
            *UNPRIVILEGED,
            "python3",
            "-m",
            "monitoring.exporters.supervisor",
            timeout=4,
        )
        start_timer(plan["profile"], info["instance"])

        def services_ready():
            state = status(path, expected)
            return all(
                state.get(key) for key in ("grafana", "prometheus", "exporter", "process_identity")
            )

        poll(services_ready, "Prometheus and provisioned Grafana", seconds=40)
    except BaseException:
        stop(path, info["instance"], nms)
        raise


@contextmanager
def monitor_lock(path):
    fd = os.open(path / "monitoring.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    details = os.fstat(fd)
    if (
        not stat.S_ISREG(details.st_mode)
        or details.st_uid != os.geteuid()
        or details.st_nlink != 1
        or stat.S_IMODE(details.st_mode) != 0o600
    ):
        os.close(fd)
        raise LabError("unsafe monitoring lock")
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
