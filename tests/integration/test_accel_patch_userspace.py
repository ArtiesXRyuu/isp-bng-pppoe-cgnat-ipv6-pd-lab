"""Compile the pinned patch's validators against in-memory protocol fixtures."""

import hashlib
import os
import re
import subprocess
from pathlib import Path

import pytest

from automation.stage02 import ROOT, load_lock

ARCHIVE = os.getenv("ISP_AAA_TEST_ACCEL_ARCHIVE")
pytestmark = pytest.mark.skipif(ARCHIVE is None, reason="requires the pinned Accel-PPP source tar")


def function(source, name):
    pattern = rf"^(?:static )?int {name}\([^\n]*\)\n\{{.*?^\}}"
    match = re.search(pattern, source.read_text(), re.M | re.S)
    assert match, f"missing validator {name}"
    return match[0]


def test_accel_validators(tmp_path):
    lock = load_lock()
    archive = Path(ARCHIVE)
    assert (
        hashlib.sha256(archive.read_bytes()).hexdigest() == lock["stage02"]["accel_ppp"]["sha256"]
    )
    subprocess.run(["tar", "xzf", archive, "--strip-components=1", "-C", tmp_path], check=True)
    with (ROOT / "images/accel-radius-reply.patch").open() as patch:
        subprocess.run(
            ["patch", "--batch", "--fuzz=0", "-p1"], cwd=tmp_path, stdin=patch, check=True
        )
    source = tmp_path / "accel-pppd" / "radius"
    validators = {
        "radius.c": ("rad_lab_rate_valid", "lab_reply_valid"),
        "req.c": ("verify_response_authenticator", "verify_access_message_authenticator"),
        "dm_coa.c": ("dm_coa_check_RA", "lab_dae_valid", "lab_dae_seen", "lab_dae_targets_session"),
    }
    body = "\n\n".join(
        function(source / name, entry) for name, entries in validators.items() for entry in entries
    )
    harness = (Path(__file__).parent / "accel_radius_validation.c").read_text()
    generated = tmp_path / "validation.c"
    generated.write_text(harness.replace("/* PATCHED VALIDATORS */", body))
    executable = tmp_path / "validators"
    subprocess.run(
        [
            "cc",
            "-Wno-deprecated-declarations",
            "-I",
            source,
            generated,
            "-o",
            executable,
            "-lcrypto",
        ],
        check=True,
        timeout=30,
    )
    subprocess.run([executable], check=True, timeout=10)
