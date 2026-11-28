"""Opt-in BNG-01 shutdown, standby reconnect, and explicit failback."""

import json
import os
import subprocess
import sys

import pytest

from automation.lifecycle import STATE_ROOT
from automation.resilience import load_record
from automation.resilience.__main__ import owned_controller
from automation.stage02 import ROOT

PROFILE = os.getenv("ISP_STAGE09_RESILIENCE")
pytestmark = pytest.mark.skipif(PROFILE != "full", reason="explicit owned Stage 09 full opt-in")


def action(module, command, *extra):
    return subprocess.run(
        [sys.executable, "-m", module, command, "--profile", "full", *extra],
        cwd=ROOT,
        timeout=500,
        check=True,
    )


def test_s03_s04_reconnect_and_failback():
    assert os.geteuid() == 0
    path = STATE_ROOT / "full"
    assert not path.exists(), "refusing to modify a preexisting deployment"
    lifecycle = "automation.lifecycle"
    action(lifecycle, "deploy", "--apply", "--bgp")
    instance = json.loads((path / "instance.json").read_text())["instance"]
    try:
        for command in ("configure-aaa", "configure-cgnat", "configure-ipv6", "configure-bgp"):
            action(lifecycle, command, "--apply")
        action(lifecycle, "configure-pppoe", "--apply", "--aaa", "--full-fixture", "--connect-all")
        controller = owned_controller(path)
        from automation.pppoe import poll

        def prior_forwarding_ready():
            result = controller.ipv6.status(controller.fixture())
            return result["ready"]

        poll(prior_forwarding_ready, "original dual-stack sessions", 115)
        action("automation.resilience", "failover", "--apply")
        moved = load_record(path)
        assert moved["stage"] == "RECOVERED"
        assert moved["new"] == "bng-02" and moved["rto_met"]
        assert set(moved["completed"]) == {"SUB-001", "SUB-002", "SUB-003"}
        assert all(item["external"] == "198.51.100.11" for item in moved["completed"].values())
        assert not controller.fixture().started("bng-01")
        action("automation.resilience", "failback", "--apply")
        returned = load_record(path)
        assert returned["stage"] == "RECOVERED" and returned["new"] == "bng-01"
        assert returned["previous_operation"] == moved["operation"]
        assert returned["rto_met"]
        assert all(item["external"] == "198.51.100.10" for item in returned["completed"].values())
        current = controller.fixture().sessions()
        assert "SUB-006" not in {item["subscriber"] for item in current}
        assert len({item["local"] for item in current}) == len(current)
    finally:
        action(lifecycle, "destroy", "--apply", "--instance", instance)
