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
from automation.stage02 import ROOT

pytestmark = pytest.mark.skipif(os.getenv("ISP_LAB_INTEGRATION") != "1", reason="opt-in required")


def invoke(action, *args, check=True, timeout=900):
    return subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action, *args],
        cwd=ROOT,
        check=check,
        timeout=timeout,
    )


def test_smoke_lifecycle():
    assert os.geteuid() == 0, "integration requires explicit root execution"
    assert not (STATE_ROOT / "smoke").exists(), "refusing integration over an existing lab"
    invoke("preflight", "--probe")
    invoke("build", timeout=3600)
    metadata = json.loads(METADATA.read_text())
    assert len(metadata["images"]) == len(FAMILIES)
    assert all(row["id"].startswith("sha256:") for row in metadata["images"].values())
    sentinel = docker(
        "network", "create", "--internal", f"isp-int-sentinel-{uuid.uuid4().hex}"
    ).stdout.strip()
    owned = None
    try:
        instance_ids = []
        for _ in range(2):
            invoke("deploy", "--apply")
            instance = json.loads((STATE_ROOT / "smoke" / "instance.json").read_text())
            owned = instance["instance"]
            instance_ids.append(owned)
            invoke("healthcheck")
            invoke("destroy", "--apply", "--instance", owned)
            owned = None
            assert not (STATE_ROOT / "smoke").exists()
            assert docker("network", "inspect", sentinel).returncode == 0
        assert len(set(instance_ids)) == 2
        invoke("destroy", "--apply")
    finally:
        try:
            if owned and (STATE_ROOT / "smoke").exists():
                invoke("destroy", "--apply", "--instance", owned)
        finally:
            docker("network", "rm", sentinel)
