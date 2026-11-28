"""Opt-in runtime acceptance using the existing owned Containerlab lifecycle."""

import json
import os
import subprocess
import sys

import pytest

from automation.lifecycle import STATE_ROOT
from automation.stage02 import ROOT
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_PPP_PROFILE")
pytestmark = pytest.mark.skipif(PROFILE is None, reason="requires explicit PPP fixture approval")


def invoke(operation, *args):
    subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", operation, "--profile", PROFILE, *args],
        cwd=ROOT,
        check=True,
        timeout=1200,
    )


def test_pppoe_runtime():
    assert PROFILE in PROFILES and os.geteuid() == 0, "requires an authorized rootful lab"
    state = STATE_ROOT / PROFILE
    assert not state.exists(), "refusing integration over an existing instance"
    flags = [
        flag
        for env, flag in {
            "ISP_PPP_FULL": "--full-fixture",
            "ISP_PPP_CAPACITY": "--capacity-fixture",
            "ISP_PPP_PAP_TEST": "--pap-test",
            "ISP_PPP_POOL_TEST": "--pool-test",
        }.items()
        if os.getenv(env) == "1"
    ]
    assert PROFILE != "full" or "--full-fixture" in flags
    invoke("deploy", "--apply")
    instance = json.loads((state / "instance.json").read_text())["instance"]
    try:
        invoke("configure-aaa", "--apply", *(["--pap-test"] if "--pap-test" in flags else []))
        invoke("configure-pppoe", "--apply", "--aaa", *flags)
        invoke("pppoe-test", "--apply")
        invoke("healthcheck")
    finally:
        invoke("destroy", "--apply", "--instance", instance)
