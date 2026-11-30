"""Opt-in single-BNG capacity measurement within a fresh Stage 11 deployment."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from automation.lifecycle import STATE_ROOT
from automation.nat_events import atomic_json
from automation.scale import AccessScale

SIZE = os.getenv("ISP_SCALE_SUBSCRIBERS")
RUN = os.getenv("ISP_VALIDATION_RUN")
pytestmark = pytest.mark.skipif(
    not SIZE or not RUN, reason="explicit scale validation plan required"
)


def test_scale_runtime(tmp_path):
    assert os.geteuid() == 0 and not (STATE_ROOT / "full").exists()

    def action(*args):
        subprocess.run(
            [sys.executable, "-m", "automation.lifecycle", *args, "--profile", "full", "--apply"],
            stdout=subprocess.DEVNULL,
            check=True,
            timeout=340,
        )

    path = STATE_ROOT / "full"
    action("deploy", "--bgp")
    owner = json.loads((path / "instance.json").read_text())
    assert owner["validation_run"] == RUN
    scale = None
    try:
        action("configure-aaa")
        action("configure-cgnat")
        scale = AccessScale(path, RUN, int(SIZE))
        try:
            scale.setup()
            measured = scale.measure()
            assert measured["ipv4_allocations"] == measured["pd_allocations"] == int(SIZE)
        finally:
            try:
                scale.stop()
                scale.results["scope_cleanup"] = "PASS"
            except BaseException:
                scale.results["scope_cleanup"] = "FAIL"
                raise
            finally:
                out = Path(os.getenv("ISP_VALIDATION_ARTIFACT_DIR", tmp_path))
                scale.results["failed_ppp_attempts"] = (
                    scale.results["attempted"] - scale.results["ppp_confirmed"]
                )
                atomic_json(out / f"scale-{SIZE}.json", scale.results)
    finally:
        action("destroy", "--instance", owner["instance"])
