"""C01, C02, C04 and C05 on a dedicated, explicitly approved Ubuntu VM."""

import json
import os
import subprocess
import sys
import uuid

import pytest

from automation.images import FAMILIES, METADATA
from automation.lifecycle import STATE_ROOT
from automation.runtime import docker
from automation.services import up
from automation.stage02 import ROOT
from automation.validation import runtime_scope

pytestmark = pytest.mark.skipif(os.getenv("ISP_LAB_INTEGRATION") != "1", reason="opt-in required")


def invoke(action, *args, check=True, timeout=900):
    return subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action, *args],
        cwd=ROOT,
        check=check,
        timeout=timeout,
    )


@pytest.mark.parametrize("profile", [os.getenv("ISP_VALIDATION_LIFECYCLE_PROFILE", "smoke")])
def test_smoke_lifecycle(profile):
    assert os.geteuid() == 0, "integration requires explicit root execution"
    assert not (STATE_ROOT / profile).exists(), "refusing integration over an existing lab"
    invoke("preflight", "--probe", "--profile", profile)
    if os.getenv("ISP_VALIDATION_RUN") is None:
        invoke("build", timeout=3600)
    metadata = json.loads(METADATA.read_text())
    assert len(metadata["images"]) >= len(FAMILIES)
    assert all(row["id"].startswith("sha256:") for row in metadata["images"].values())
    sentinel = docker(
        "network", "create", "--internal", f"isp-int-sentinel-{uuid.uuid4().hex}"
    ).stdout.strip()
    owned = None
    try:
        instance_ids = []
        for _ in range(2):
            invoke("deploy", "--apply", "--profile", profile)
            instance = json.loads((STATE_ROOT / profile / "instance.json").read_text())
            owned = instance["instance"]
            instance_ids.append(owned)
            duplicate = invoke("deploy", "--apply", "--profile", profile, check=False)
            assert duplicate.returncode == 1
            assert json.loads((STATE_ROOT / profile / "instance.json").read_text()) == instance
            invoke("healthcheck", "--profile", profile)
            invoke("destroy", "--apply", "--profile", profile, "--instance", owned)
            owned = None
            assert not (STATE_ROOT / profile).exists()
            assert docker("network", "inspect", sentinel).returncode == 0
        assert len(set(instance_ids)) == 2
        invoke("destroy", "--apply", "--profile", profile)
        assert not (STATE_ROOT / profile).exists()
        assert docker("network", "inspect", sentinel).returncode == 0
    finally:
        try:
            if owned and (STATE_ROOT / profile).exists():
                invoke("destroy", "--apply", "--profile", profile, "--instance", owned)
        finally:
            docker("network", "rm", sentinel)


@pytest.mark.parametrize("profile", [os.getenv("ISP_VALIDATION_LIFECYCLE_PROFILE", "smoke")])
@pytest.mark.skipif(
    not os.getenv("ISP_VALIDATION_RUN"), reason="requires the owned release harness"
)
def test_release_chain(profile):
    run_id = os.environ["ISP_VALIDATION_RUN"]
    try:
        instance = up(profile, monitoring=profile == "full")
        assert runtime_scope(STATE_ROOT / profile, run_id)["instance"] == instance
        invoke("healthcheck", "--profile", profile)
    finally:
        owned = runtime_scope(STATE_ROOT / profile, run_id)
        if owned:
            invoke("destroy", "--apply", "--profile", profile, "--instance", owned["instance"])
