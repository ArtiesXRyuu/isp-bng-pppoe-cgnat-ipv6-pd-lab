"""Pinned userspace monitoring processes and explicitly opted-in full lab readback."""

import base64
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

import pytest

from automation.nat_events import atomic_json
from automation.observability import grafana_ini, render
from monitoring.exporters.protocol import clock
from monitoring.exporters.readiness import DASHBOARDS

TOOLS = os.getenv("ISP_MONITORING_REFERENCE")
CLIENT = build_opener(ProxyHandler({}))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def request(port, path, user=None):
    headers = {}
    if user:
        headers["Authorization"] = "Basic " + base64.b64encode(user.encode()).decode()
    with CLIENT.open(
        Request(f"http://127.0.0.1:{port}{path}", headers=headers), timeout=2
    ) as response:
        return response.read()


@contextmanager
def process(*args, log):
    with log.open("w") as output:
        child = subprocess.Popen(args, stdout=output, stderr=subprocess.STDOUT)
        try:
            yield child
        finally:
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)


def poll(check, child):
    until = time.monotonic() + 35
    while time.monotonic() < until:
        assert child.poll() is None, "reference process exited before becoming ready"
        try:
            value = check()
            if value:
                return value
        except (URLError, ValueError, KeyError):
            pass
        time.sleep(0.25)
    pytest.fail("reference process never reached readiness")


@pytest.mark.skipif(TOOLS is None, reason="requires checksum-verified userspace monitoring tools")
def test_prometheus_and_grafana_userspace(tmp_path):
    tools = Path(TOOLS)
    prometheus = tools / "prometheus-3.5.0.linux-amd64/prometheus"
    grafana_home = tools / "grafana"
    prometheus_port, grafana_port, exporter_port = (free_port() for _ in range(3))
    assert len({prometheus_port, grafana_port, exporter_port}) == 3
    scratch = tmp_path / "reference"
    contract = render("full", scratch)
    snapshot_path = scratch / "snapshot.json"
    observed = clock()
    entries = []
    for source, nodes in contract.sources.items():
        for node in nodes:
            samples = []
            if source == "bng":
                samples.append(["isp_lab_pppoe_active_sessions", {"node": node}, 0, None])
            entries.append(
                dict(
                    source=source,
                    node=node,
                    up=1,
                    started=observed,
                    observed=observed,
                    finished=observed,
                    duration=0,
                    errors=0,
                    last_success=observed,
                    samples=samples,
                )
            )
    scope = {"instance": "0" * 32, "config": "0" * 64}
    atomic_json(scratch / "scope.json", scope)
    snapshot = dict(
        version=2, cycle_started=observed, published=clock(), scope=scope, entries=entries
    )
    atomic_json(snapshot_path, snapshot)
    prom_config = scratch / "prometheus.yml"
    prom_config.write_text(
        prom_config.read_text()
        .replace("9910", str(exporter_port))
        .replace("30s", "2s")
        .replace("15s", "2s")
        .replace("4s", "1s")
    )
    provider = scratch / "provisioning/dashboards/lab.yml"
    provider.write_text(provider.read_text().replace("/run/isp-monitoring", str(scratch)))
    datasource = scratch / "provisioning/datasources/prometheus.yml"
    datasource.write_text(datasource.read_text().replace("9090", str(prometheus_port)))
    (scratch / "credentials").mkdir(mode=0o700)
    admin = secrets.token_urlsafe(36)
    for key, value in (("admin", admin), ("signing", secrets.token_urlsafe(36))):
        path = scratch / "credentials" / key
        path.touch(mode=0o600)
        path.write_text(value)
    config = scratch / "grafana.ini"
    config.write_text(
        grafana_ini(scratch).replace("http_port = 3000", f"http_port = {grafana_port}")
    )

    def query(metric):
        path = "/api/v1/query?" + urlencode({"query": metric})
        return json.loads(request(prometheus_port, path))["data"]["result"]

    with ExitStack() as stack:
        export = stack.enter_context(
            process(
                sys.executable,
                "-m",
                "monitoring.exporters.server",
                str(scratch),
                "--port",
                str(exporter_port),
                log=tmp_path / "exporter.log",
            )
        )
        poll(lambda: request(exporter_port, "/metrics/bng"), export)
        with pytest.raises(HTTPError, match="404"):
            request(exporter_port, "/metrics/bng?command=ignored")
        prom = stack.enter_context(
            process(
                prometheus,
                f"--config.file={prom_config}",
                f"--storage.tsdb.path={scratch}/tsdb",
                f"--web.listen-address=127.0.0.1:{prometheus_port}",
                log=tmp_path / "prometheus.log",
            )
        )
        poll(lambda: request(prometheus_port, "/-/ready"), prom)
        rows = poll(lambda: query("isp_lab_pppoe_active_sessions"), prom)
        assert {row["value"][1] for row in rows} == {"0"}
        assert {row["metric"]["node"] for row in rows} == {"bng-01", "bng-02"}
        rows = poll(
            lambda: query("up == 1") if len(query("up == 1")) == len(contract.sources) else [], prom
        )
        assert len(rows) == len(contract.sources)
        grafana = stack.enter_context(
            process(
                grafana_home / "bin/grafana",
                "server",
                "--homepath",
                str(grafana_home),
                "--config",
                str(config),
                log=tmp_path / "grafana.log",
            )
        )
        poll(lambda: request(grafana_port, "/api/health"), grafana)
        user = f"isp-operator:{admin}"
        for name in DASHBOARDS:
            data = json.loads(request(grafana_port, "/api/dashboards/uid/lab-" + name, user))
            assert data["meta"]["provisioned"]
            assert data["dashboard"]["uid"] == "lab-" + name
        from monitoring.exporters.readiness import dashboard_signature, target_agreement

        data = json.loads(request(prometheus_port, "/api/v1/targets"))
        targets = data["data"]["activeTargets"]
        assert target_agreement(targets, set(contract.sources), exporter_port)[0]
        assert not target_agreement(
            targets[:-1] + [targets[0]], set(contract.sources), exporter_port
        )[0]
        for name in DASHBOARDS:
            data = json.loads(request(grafana_port, "/api/dashboards/uid/lab-" + name, user))
            authored = json.loads((scratch / "dashboards" / f"{name}.json").read_text())
            assert dashboard_signature(data["dashboard"]) == dashboard_signature(authored)
        info = json.loads(request(grafana_port, "/api/datasources/uid/isp-prometheus/health", user))
        assert info["status"] == "OK"
        with pytest.raises(HTTPError, match="401"):
            request(grafana_port, "/api/dashboards/uid/lab-subscriber-overview")
        with pytest.raises(HTTPError, match="401"):
            request(grafana_port, "/api/dashboards/uid/lab-subscriber-overview", "admin:admin")
        row = next(item for item in entries if item["source"] == "bng" and item["node"] == "bng-01")
        row.update(up=0, samples=[])
        atomic_json(snapshot_path, snapshot)
        poll(lambda: bool(query('isp_lab_source_up{source="bng",node="bng-01"} == 0')), prom)
        assert query('isp_lab_pppoe_active_sessions{node="bng-01"}') == []
        assert query('isp_lab_pppoe_active_sessions{node="bng-02"}')[0]["value"][1] == "0"


@pytest.mark.skipif(
    os.getenv("ISP_MONITORING_FULL") != "1", reason="owned full profile opt-in required"
)
def test_owned_full_monitoring_readback():
    from automation.lifecycle import STATE_ROOT
    from automation.observability import status

    result = status(STATE_ROOT / "full", None)
    assert result["monitoring_ready"]
    assert result["target_identity"]
    assert result["fresh_sources"] == result["expected_sources"]
    assert set(result["dashboard_uids"]) == set(DASHBOARDS)
    assert result["log_storage_ready"]


def owned_prometheus(nms, endpoint, **parameters):
    from automation.lifecycle import execute

    path = endpoint + ("?" + urlencode(parameters) if parameters else "")
    reader = (
        "from urllib.request import ProxyHandler,build_opener; import sys; "
        "print(build_opener(ProxyHandler({})).open("
        "'http://127.0.0.1:9090'+sys.argv[1],timeout=3).read(524289).decode())"
    )
    output = execute(nms, "python3", "-c", reader, path, timeout=4).stdout
    document = json.loads(output)
    assert document["status"] == "success"
    return document["data"]


def wait_owned(observe, seconds=115):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if value := observe():
            return value
        time.sleep(2)
    pytest.fail("owned monitoring observation deadline exceeded")


@pytest.mark.skipif(
    os.getenv("ISP_MONITORING_FULL") != "1" or os.getenv("ISP_MONITORING_EXERCISE") != "1",
    reason="fresh isolated full profile and explicit exercise opt-in required",
)
def test_owned_full_exercise_session_and_alert():
    from automation.lifecycle import STATE_ROOT, lab_lock
    from automation.observability import NMS, Context, contract_document, status, verified
    from automation.resilience.__main__ import owned_controller
    from automation.topology import load_inventory
    from monitoring.exporters import aaa, bng
    from monitoring.exporters.protocol import Contract

    path = STATE_ROOT / "full"
    assert os.geteuid() == 0 and not path.exists(), "isolated full lab required"

    def action(command, *options, module="automation.lifecycle"):
        subprocess.run(
            [sys.executable, "-m", module, command, "--profile", "full", "--apply", *options],
            check=True,
            timeout=500,
            stdout=subprocess.DEVNULL,
        )

    action("deploy", "--bgp", "--monitoring")
    plan, info, rows = verified(path, None)
    instance, nms = info["instance"], rows[NMS]
    try:
        for command in ("configure-aaa", "configure-cgnat", "configure-ipv6", "configure-bgp"):
            action(command)
        action("configure-pppoe", "--aaa", "--full-fixture", "--connect-all")
        controller = owned_controller(path)
        wait_owned(lambda: controller.ipv6.status(controller.fixture())["ready"])
        action("configure-monitoring")
        wait_owned(lambda: status(path, instance)["monitoring_ready"])

        def observed(name, node):
            result = owned_prometheus(nms, "/api/v1/query", query=f'{name}{{node="{node}"}}')
            items = result["result"]
            if len(items) == 1:
                return int(items[0]["value"][1])

        node = "bng-01"
        context = Context(
            path,
            plan,
            info,
            rows,
            Contract(contract_document(plan, load_inventory(path / "inventory.json"))),
        )
        expected = len(bng.peers(context.fixture, node))
        assert expected > 0

        def sql_samples():
            result = {}
            context.cache.clear()
            aaa.collect(context, node, lambda name, value, **_: result.update({name: value}))
            return result

        active = "isp_lab_pppoe_active_sessions"
        starts = "isp_lab_accounting_starts_total"
        stops = "isp_lab_accounting_stops_total"
        opened = "isp_lab_accounting_open_sessions"
        sql = sql_samples()
        wait_owned(
            lambda: observed(active, node) == expected
            and observed(opened, node) == sql["accounting_open_sessions"]
        )
        action("pppoe-disconnect", "--subscriber", "SUB-001")
        wait_owned(lambda: observed(active, node) == expected - 1)

        def accounting_observation():
            value = sql_samples()
            if (
                observed(opened, node) == value["accounting_open_sessions"]
                and observed(stops, node) == value["accounting_stops_total"]
            ):
                return value

        after_stop = wait_owned(accounting_observation)
        verified_stop = after_stop["accounting_stops_total"] - sql["accounting_stops_total"]
        assert verified_stop in (0, 1), "unexpected or duplicate packet Stop count"
        if verified_stop:
            assert after_stop["accounting_open_sessions"] == sql["accounting_open_sessions"] - 1
        else:
            assert after_stop["accounting_open_sessions"] in {
                sql["accounting_open_sessions"],
                sql["accounting_open_sessions"] - 1,
            }
            print("Original closure remains incomplete at the sampled accounting boundary.")
        action("pppoe-connect", "--subscriber", "SUB-001")
        wait_owned(lambda: observed(active, node) == expected)
        wait_owned(lambda: observed(starts, node) == sql["accounting_starts_total"] + 1)
        assert sql_samples()["accounting_starts_total"] == sql["accounting_starts_total"] + 1
        wait_owned(lambda: controller.ipv6.status(controller.fixture())["ready"], seconds=180)

        def active_alerts():
            data = owned_prometheus(nms, "/api/v1/alerts")
            return [
                row
                for row in data["alerts"]
                if row["labels"]["alertname"] == "BNGActiveDown" and row["state"] == "firing"
            ]

        assert active_alerts() == []
        with lab_lock(wait=8):
            witness = owned_controller(path).fixture()
            assert witness.started(node)
            fault_time = time.time()
            witness.stop(node, fault=True)
        firing = wait_owned(active_alerts, seconds=90)
        assert {row["labels"]["node"] for row in firing} == {node}
        from datetime import datetime

        assert datetime.fromisoformat(firing[0]["activeAt"]).timestamp() >= fault_time - 1
        action("failover", "--mode", "worker-failure", module="automation.resilience")
        wait_owned(lambda: active_alerts() == [])
        action("failback", module="automation.resilience")
        wait_owned(lambda: observed(active, node) == expected)
        assert active_alerts() == []
    finally:
        action("destroy", "--instance", instance)


def test_actual_snapshot_cycle_and_http_userspace(tmp_path, monkeypatch):
    """Exercise the real worker schedule, serialization, validator, and HTTP endpoint."""
    from copy import deepcopy
    from types import SimpleNamespace

    from automation import observability as obs
    from monitoring.exporters.protocol import read_json

    contract = render("full", tmp_path)
    instance = "a" * 32
    scope = {"instance": instance, "config": "b" * 64}
    atomic_json(tmp_path / obs.STATE, {**scope, "nms": "owned-nms"})
    atomic_json(tmp_path / "scope.json", scope)
    monkeypatch.setattr(
        obs,
        "verified",
        lambda *_: (
            obs.make_plan("full", obs_test_inventory),
            scope,
            {
                obs.NMS: {"Id": "owned-nms"},
            },
        ),
    )
    monkeypatch.setattr(obs, "load_inventory", lambda *args: obs_test_inventory)
    from automation.topology import load_inventory

    obs_test_inventory = load_inventory()
    ownership = {"generation": 1}
    monkeypatch.setattr(obs, "witnesses", lambda *_: dict(ownership))
    monkeypatch.setattr(obs, "Context", lambda *args: SimpleNamespace(contract=contract, guards={}))
    monkeypatch.setattr(obs, "log_events", lambda *a, **k: {"nat_mirror_incomplete": 0})
    monkeypatch.setattr(obs, "WORKERS", 1)
    real_budget = obs.execution_budget

    def delayed():
        time.sleep(3.2)

    def bng_sample(_context, node, emit):
        if node == "bng-01":
            delayed()
            emit("pppoe_active_sessions", 2)
        else:
            raise ValueError("injected independent source failure")

    def grant_sample(_context, node, emit):
        if node == "bng-01":
            now = time.monotonic()
            emit("forwarding_grants", 1, address_family="ipv4", valid_until=now + 0.1)
            emit("forwarding_grants", 2, address_family="ipv6", valid_until=now + 5.0)

    for name in obs.COLLECTORS:
        monkeypatch.setitem(obs.COLLECTORS, name, lambda *_: None)
    attempts = {"value": 12}

    def counter(_context, _node, emit):
        emit("auth_results_total", attempts["value"], result="accept")

    monkeypatch.setitem(obs.COLLECTORS, "aaa", counter)
    monkeypatch.setitem(obs.COLLECTORS, "bng", bng_sample)
    monkeypatch.setitem(obs.COLLECTORS, "grants", grant_sample)
    monkeypatch.setattr(obs, "execution_budget", lambda budget: real_budget(max(budget, 4)))
    publication = tmp_path / "snapshot.json"

    def deliver(_row, _path, serialized):
        time.sleep(0.25)
        atomic_json(publication, json.loads(serialized))

    monkeypatch.setattr(obs, "transfer", deliver)
    obs.cycle(tmp_path, instance)
    snapshot = read_json(publication)
    bng = [item for item in snapshot["entries"] if item["source"] == "bng"]
    assert snapshot["cycle_started"]["mono"] < bng[0]["started"]["mono"]
    assert bng[1]["started"]["mono"] > bng[0]["started"]["mono"]
    assert bng[0]["duration"] >= 3.2
    assert bng[0]["finished"]["wall"] > snapshot["cycle_started"]["wall"] + 3
    assert time.monotonic() - snapshot["published"]["mono"] >= 0.25
    assert not bng[1]["up"]
    contract.validate(snapshot, clock(), scope)

    port = free_port()
    with process(
        sys.executable,
        "-m",
        "monitoring.exporters.server",
        str(tmp_path),
        "--port",
        str(port),
        log=tmp_path / "producer-http.log",
    ) as server:
        body = poll(lambda: request(port, "/metrics/bng"), server)
        assert b'isp_lab_pppoe_active_sessions{node="bng-01"} 2' in body
        assert b'isp_lab_source_up{node="bng-02",source="bng"} 0' in body
        first = request(port, "/metrics/grants")
        assert b'isp_lab_forwarding_grants{address_family="ipv4"' not in first
        assert b'isp_lab_forwarding_grants{address_family="ipv6"' in first
        deadline = next(
            row[3]
            for entry in snapshot["entries"]
            for row in entry["samples"]
            if row[1].get("address_family") == "ipv6"
        )
        time.sleep(max(0, deadline - time.monotonic() + 0.05))
        assert b'isp_lab_forwarding_grants{address_family="ipv6"' not in request(
            port, "/metrics/grants"
        )
        for fault in ("future", "boot", "clock", "duration", "scope", "version"):
            bad = deepcopy(snapshot)
            if fault == "future":
                bad["entries"][0]["observed"]["mono"] = clock()["mono"] + 60
            elif fault == "boot":
                bad["published"]["boot"] = "replaced"
            elif fault == "clock":
                bad["published"]["wall"] -= 20
            elif fault == "duration":
                bad["entries"][0]["duration"] = -1
            elif fault == "scope":
                bad["scope"]["config"] = "c" * 64
            else:
                bad["version"] = 1
            atomic_json(publication, bad)
            with pytest.raises(HTTPError, match="503"):
                request(port, "/metrics/bng")

        atomic_json(publication, snapshot)
        assert b" 12\n" in request(port, "/metrics/aaa")
        attempts["value"] = 1
        monkeypatch.setitem(obs.COLLECTORS, "bng", lambda *_: None)
        obs.cycle(tmp_path, instance)
        assert b" 12\n" not in request(port, "/metrics/aaa")
        assert b'isp_lab_auth_results_total{node="bng-01",result="accept"} 1' in request(
            port, "/metrics/aaa"
        )

        def replaced(_row, _path, payload):
            atomic_json(publication, json.loads(payload))
            ownership["generation"] = 2

        monkeypatch.setattr(obs, "transfer", replaced)
        with pytest.raises(ValueError, match="changed during snapshot publication"):
            obs.cycle(tmp_path, instance)
        with pytest.raises(HTTPError, match="503"):
            request(port, "/metrics/bng")


@pytest.mark.skipif(
    os.getenv("ISP_MONITORING_FULL") != "1" or os.getenv("ISP_MONITORING_EXERCISE") != "1",
    reason="M05 requires an isolated owned full profile and an explicit evidence exercise",
)
def test_owned_full_exercise_nat_pd_and_operational_evidence():
    from datetime import timedelta

    from test_cgnat import echo

    from automation.ipv6_accounting import lookup as pd_lookup
    from automation.lifecycle import STATE_ROOT, lab_lock
    from automation.log_pipeline import Store, utc
    from automation.nat_events import sealed_records
    from automation.nat_trace import trace, utc_timestamp
    from automation.resilience.__main__ import owned_controller

    path = STATE_ROOT / "full"
    assert os.geteuid() == 0 and not path.exists(), "isolated full lab required"

    def action(*args):
        subprocess.run(
            [sys.executable, "-m", "automation.lifecycle", *args, "--profile", "full", "--apply"],
            check=True,
            timeout=500,
            stdout=subprocess.DEVNULL,
        )

    action("deploy", "--bgp", "--monitoring")
    instance = json.loads((path / "instance.json").read_text())["instance"]
    try:
        for name in ("configure-aaa", "configure-cgnat", "configure-ipv6", "configure-bgp"):
            action(name)
        action("configure-pppoe", "--aaa", "--full-fixture", "--connect-all")
        controller = owned_controller(path)
        cgn, pd, fixture = controller.cgn.configured(), controller.ipv6, controller.fixture()
        wait_owned(lambda: pd.status(fixture)["ready"], seconds=180)
        action("configure-monitoring")
        user = "SUB-001"
        session = next(row for row in fixture.sessions() if row["subscriber"] == user)
        host = fixture.book["subscribers"][user]["host"]
        pd_row = json.loads(pd.journal(pd.cfg()).read_text())["rows"][user]
        assert cgn.mapping.forward(session["local"], "udp")
        manifest = cgn.evidence_dir / "segments.json"
        serial = json.loads(manifest.read_text())["last_serial"]

        def checkpoint():
            seen = cgn.collector()
            if seen and seen["clean_since"] and seen["last_verified"]:
                return 0 <= time.time() - utc_timestamp(seen["last_verified"]).timestamp() < 2

        wait_owned(checkpoint, seconds=45)
        reply = echo(cgn, fixture, host, "udp", linger=3.4)
        address, port, at = (reply[key] for key in ("remote_ipv4", "remote_port", "utc"))
        moment = utc_timestamp(at)
        tolerance = timedelta(seconds=cgn.options["clock_tolerance_seconds"])
        wait_owned(
            lambda: cgn.load_grants()["current"][session["local"]]["verified_through"]
            > (moment + tolerance).timestamp()
        )
        action("pppoe-disconnect", "--subscriber", user)

        def matches():
            nat = trace(cgn, address, port, "udp", at)
            ipv6 = pd_lookup(cgn.aaa.db, instance, pd_row["prefix"], moment, 1)
            if nat["result"] == ipv6["result"] == "unique-verified-match":
                return nat, ipv6

        nat, ipv6 = wait_owned(matches, seconds=150)
        assert nat["subscriber"] == ipv6["username"] == user
        assert nat["class"] == ipv6["class"] == pd_row["class"]
        evidence = next(
            row
            for row in sealed_records(cgn.evidence_dir)
            if (
                row["type"],
                row.get("external_ipv4"),
                row.get("external_port"),
                row.get("protocol"),
            )
            == ("NEW", address, port, "udp")
        )
        observed_at = utc(utc_timestamp(evidence["observed_utc"]).timestamp())
        store = Store(cgn.storage.parent / "operational-telemetry")

        def records():
            return [row for segment in store.segments() for row in store.load(segment)]

        def mirror():
            return next(
                (
                    row
                    for row in records()
                    if row["event_type"] == "nat-flow-opened" and row["event_time"] == observed_at
                ),
                None,
            )

        recorded = wait_owned(mirror)
        assert recorded["lab_run"] == instance and recorded["mapping_sha256"] == cgn.mapping.digest
        assert recorded["observed_time"].endswith("Z")
        assert json.loads(manifest.read_text())["last_serial"] > serial
        ids = {row["event_id"] for row in records()}
        with lab_lock(wait=8):
            collector = cgn.collector()
            assert collector
            cgn.exec("cgn-01", "kill", "-KILL", str(collector["pid"]), timeout=3)
        gap = wait_owned(
            lambda: next(
                (
                    row
                    for row in records()
                    if row["event_type"] == "gap" and row["event_id"] not in ids
                ),
                None,
            )
        )
        assert gap["quality"] == "incomplete"
        body = Store.encode(records())
        for private in (user, nat["class"], pd_row["prefix"], session["local"]):
            assert private.encode() not in body
    finally:
        action("destroy", "--instance", instance)
