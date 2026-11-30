import json

import jsonschema
import pytest

from automation.observability import NMS, RUNTIME, TMPFS, dependency, monitor_lock, render
from automation.runtime import LabError
from automation.session_policy import render as firewall_policy
from automation.stage02 import image_name, load_lock
from automation.topology import load_inventory, make_plan, topology


def test_opt_in_uses_existing_nms_without_topology_or_management_policy_changes(tmp_path):
    full = make_plan("full", load_inventory())
    baseline = topology(full)
    monitored = topology({**full, "bgp": True, "monitoring": True})
    assert monitored["topology"]["links"] == baseline["topology"]["links"]
    assert set(monitored["topology"]["nodes"]) == set(baseline["topology"]["nodes"])
    assert len(full["subscribers"]) == 6
    nms = monitored["topology"]["nodes"][NMS]
    assert nms == {
        **baseline["topology"]["nodes"][NMS],
        "image": image_name("monitoring"),
        "cpu": 1,
        "memory": "768m",
        "tmpfs": {RUNTIME: TMPFS},
    }
    assert "ports" not in nms and "binds" not in nms
    assert firewall_policy(full, NMS) == firewall_policy({**full, "monitoring": True}, NMS)
    render("full", tmp_path)
    data = json.loads((tmp_path / "contract.json").read_text())
    assert len(data["roles"]) == 24 and sum(len(v) for v in data["interfaces"].values()) == 46
    assert "127.0.0.1:9910" in (tmp_path / "prometheus.yml").read_text()


def test_monitor_operations_use_independent_lock(tmp_path):
    with monitor_lock(tmp_path), pytest.raises(LabError):
        with monitor_lock(tmp_path):
            raise AssertionError("lock incorrectly granted")
    with monitor_lock(tmp_path):
        assert (tmp_path / "monitoring.lock").stat().st_mode & 0o777 == 0o600


def test_pin_rejects_mutable_grafana_artifact():
    pins = load_lock()["runtime"]["monitoring"]
    assert dependency(pins) == pins
    with pytest.raises(LabError):
        dependency({**pins, "grafana_image": "docker.io/grafana/grafana:12.3.1-ubuntu"})


def test_checked_in_dashboard_schema_is_valid():
    with open("schemas/monitoring-dashboard.schema.json") as schema:
        jsonschema.Draft202012Validator.check_schema(json.load(schema))
