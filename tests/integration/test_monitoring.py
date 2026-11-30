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
                samples.append(["isp_lab_pppoe_active_sessions", {"node": node}, 0])
            entries.append(
                dict(
                    source=source,
                    node=node,
                    up=1,
                    observed_mono=observed["mono"],
                    duration=0.01,
                    errors=0,
                    last_success=observed["wall"],
                    samples=samples,
                )
            )
    snapshot = dict(version=1, **observed, entries=entries)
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
        assert len(rows) == 15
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
    assert result["active_targets"] == 15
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
        decreased = wait_owned(
            lambda: next(
                (
                    value
                    for value in [sql_samples()]
                    if value["accounting_open_sessions"] == sql["accounting_open_sessions"] - 1
                ),
                None,
            )
        )
        verified_stop = decreased["accounting_stops_total"] - sql["accounting_stops_total"]
        assert verified_stop in (0, 1), "unexpected packet Stop count"
        wait_owned(lambda: observed(stops, node) == decreased["accounting_stops_total"])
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
