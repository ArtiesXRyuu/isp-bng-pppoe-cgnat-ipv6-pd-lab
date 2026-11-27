"""Opt-in real lab evidence. Default unit tests cannot deploy a topology."""

import json
import os
import subprocess
import sys

import pytest

from automation.lifecycle import STATE_ROOT
from automation.stage02 import ROOT
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_LAB_L2_PROFILE")
pytestmark = pytest.mark.skipif(
    PROFILE is None, reason="explicit Stage 03 integration opt-in required"
)


def invoke(operation, *args):
    subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", operation, "--profile", PROFILE, *args],
        cwd=ROOT,
        check=True,
        timeout=900,
    )


def test_vlan_profiles():
    assert PROFILE in PROFILES, "choose smoke or full (scale is design-only)"
    assert os.geteuid() == 0, "requires explicitly authorized root on an isolated lab host"
    state = STATE_ROOT / PROFILE
    assert not state.exists(), "refusing to replace an existing instance"
    # Deployment performs capability and pin checks and owns rollback on failure.
    invoke("deploy", "--apply")
    instance = json.loads((state / "instance.json").read_text())["instance"]
    try:
        invoke("access-validate")
        invoke("test-l2", "--apply")
    finally:
        invoke("destroy", "--apply", "--instance", instance)
