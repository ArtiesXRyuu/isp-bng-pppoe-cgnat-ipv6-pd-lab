"""Shared lifecycle for explicitly opted-in AAA acceptance tests."""

import json
import os
import subprocess
import sys

from automation.lifecycle import STATE_ROOT
from automation.stage02 import ROOT
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_AAA_PROFILE")


def run_suite(suite):
    assert PROFILE in PROFILES and os.geteuid() == 0, "requires an authorized rootful lab"
    state = STATE_ROOT / PROFILE
    assert not state.exists(), "refusing integration over an existing instance"

    def run(action, *args):
        subprocess.run(
            [sys.executable, "-m", "automation.lifecycle", action, "--profile", PROFILE, *args],
            cwd=ROOT,
            check=True,
            timeout=1200,
        )

    run("deploy", "--apply")
    instance = json.loads((state / "instance.json").read_text())["instance"]
    try:
        run("configure-aaa", "--apply")
        full = ["--full-fixture"] if PROFILE == "full" else []
        run("configure-pppoe", "--apply", "--aaa", *full)
        run("aaa-test", "--apply", "--aaa-suite", suite)
        run("healthcheck")
    finally:
        run("destroy", "--apply", "--instance", instance)
