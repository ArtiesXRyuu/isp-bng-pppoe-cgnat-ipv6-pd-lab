import hashlib
import json
import shutil
import tempfile
import tomllib
from pathlib import Path

import pytest

from automation import dependencies as dep
from automation import images, runtime
from automation.stage02 import ROOT


@pytest.fixture(scope="module")
def signed_metadata():
    if not shutil.which("gpg"):
        pytest.skip("the signature fixture requires GnuPG")
    with tempfile.TemporaryDirectory(prefix="isp-gpg-") as directory:
        home = Path(directory)
        identity = "Test Ubuntu Archive <fixture@example.invalid>"
        args = (
            "gpg",
            "--homedir",
            home,
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
        )
        try:
            runtime.run(*args, "--quick-generate-key", identity, "ed25519", "sign", "0")
            keyring = home / "fixture.gpg"
            runtime.run(*args, "--output", keyring, "--export", identity)
            release = home / "Release"
            release.write_text(
                "Origin: Ubuntu\nSuite: noble\nCodename: noble\nArchitectures: amd64\nSHA256:\n"
                + "".join(f" {'1' * 64} 3 {c}/binary-amd64/Packages\n" for c in dep.COMPONENTS)
            )
            signed = home / "InRelease"
            runtime.run(*args, "--output", signed, "--clearsign", release)
            yield signed.read_bytes(), keyring
        finally:
            runtime.run("gpgconf", "--homedir", home, "--kill", "gpg-agent", check=False)


def test_real_signed_metadata(signed_metadata, tmp_path, monkeypatch):
    payload, keyring = signed_metadata
    monkeypatch.setattr(dep, "KEYRING", keyring)
    release = tmp_path / "InRelease"
    release.write_bytes(payload)
    digest, indexes = dep.verified_release(release, "noble", tmp_path)
    assert digest == hashlib.sha256(payload).hexdigest()
    assert indexes["main/binary-amd64/Packages"] == ("1" * 64, 3)


def test_tampered_signature(signed_metadata, tmp_path, monkeypatch):
    payload, keyring = signed_metadata
    monkeypatch.setattr(dep, "KEYRING", keyring)
    release = tmp_path / "InRelease"
    release.write_bytes(payload.replace(b"Origin: Ubuntu", b"Origin: Altered"))
    with pytest.raises(runtime.LabError, match="signature could not be verified"):
        dep.verified_release(release, "noble", tmp_path)


def test_index_checksum_and_size(tmp_path):
    if not Path("/usr/lib/apt/apt-helper").is_file():
        pytest.skip("requires APT's package-index decoder")
    index = tmp_path / "Packages"
    payload = b"Package: fixture\n"
    index.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    dep.check_index(index, (digest, len(payload)))
    with pytest.raises(runtime.LabError, match="checksum or size mismatch"):
        dep.check_index(index, ("0" * 64, len(payload)))
    with pytest.raises(runtime.LabError, match="checksum or size mismatch"):
        dep.check_index(index, (digest, len(payload) + 1))


def test_package_plan_resolves_dependencies_and_architectures():
    plan = dep.package_plan(
        "Inst direct (1:2.3-1 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64]) []\n"
        "Inst dependency (4.2 Ubuntu:24.04/noble [all])",
        ["direct"],
    )
    assert plan == ["dependency:all=4.2", "direct:amd64=1:2.3-1"]


@pytest.mark.parametrize(
    ("output", "error"),
    [
        ("", "missing required packages"),
        ("Inst other (2.0 Ubuntu:24.04/noble [arm64])", "unsupported package architecture"),
    ],
)
def test_invalid_package_plan(output, error):
    with pytest.raises(runtime.LabError, match=error):
        dep.package_plan(output, ["required"])


def test_unsupported_resolver_architecture(tmp_path, monkeypatch):
    monkeypatch.setattr(dep.platform, "machine", lambda: "aarch64")
    with pytest.raises(runtime.LabError, match="unsupported resolver architecture"):
        dep.verify(tomllib.loads((ROOT / "versions.lock").read_text())["stage02"], tmp_path, {})


def test_apt_network_failure(tmp_path, monkeypatch):
    keyring = tmp_path / "ubuntu.gpg"
    keyring.touch()
    monkeypatch.setattr(dep, "KEYRING", keyring)
    monkeypatch.setattr(dep.platform, "machine", lambda: "x86_64")

    def unavailable(*args, **kwargs):
        raise runtime.LabError("403 Forbidden")

    monkeypatch.setattr(dep, "run", unavailable)
    with pytest.raises(runtime.LabError, match="could not download or authenticate.*403"):
        dep.verify(tomllib.loads((ROOT / "versions.lock").read_text())["stage02"], tmp_path, {})


@pytest.fixture
def lock_file(tmp_path):
    path = tmp_path / "versions.lock"
    path.write_bytes((ROOT / "versions.lock").read_bytes())
    return path


@pytest.fixture
def resolution(monkeypatch):
    def fake_verify(stage, work, evidence):
        hashes = {suite: "a" * 64 for suite in dep.SUITES}
        host = [f"{name}:amd64=1" for name in stage["host_packages"]["packages"]]
        groups = stage["image_packages"]
        plans = {
            name: sorted({f"{pkg}:amd64=1" for group in keys for pkg in groups[group]})
            for name, keys in dep.IMAGE_PLANS.items()
        }
        return hashes, host, plans

    monkeypatch.setattr(dep, "verify", fake_verify)


@pytest.mark.parametrize("apply", [False, True])
def test_apply_requires_explicit_authorization(lock_file, tmp_path, resolution, apply):
    original = lock_file.read_bytes()
    destination = tmp_path / "generated"
    dep.resolve(lock_file, destination, apply=apply, timestamp="20261121T000000Z")
    candidate = destination / "versions.candidate.lock"
    assert candidate.exists()
    assert (lock_file.read_bytes() != original) is apply
    if apply:
        assert lock_file.read_bytes() == candidate.read_bytes()
    snapshot = tomllib.loads(candidate.read_text())["stage02"]["apt_snapshot"]
    assert snapshot["timestamp"] == "20261121T000000Z"
    report = json.loads((destination / "dependency-verification.json").read_text())
    assert report["package_verification"] == "PASS"
    assert report["image_builds"] == "NOT RUN"
    assert report["lock_applied"] is apply


def test_partial_verification_keeps_original_and_removes_stale_candidate(
    lock_file, tmp_path, monkeypatch
):
    original = lock_file.read_bytes()
    destination = tmp_path / "generated"
    destination.mkdir()
    candidate = destination / "versions.candidate.lock"
    candidate.write_text("stale")

    def partial(stage, work, evidence):
        evidence["suites"]["noble"] = {"inrelease_sha256": "a" * 64}
        raise runtime.LabError("noble-updates: invalid signature")

    monkeypatch.setattr(dep, "verify", partial)
    with pytest.raises(runtime.LabError, match="invalid signature"):
        dep.resolve(lock_file, destination, apply=True)
    assert lock_file.read_bytes() == original
    assert not candidate.exists()
    report = json.loads((destination / "dependency-verification.json").read_text())
    assert report["package_verification"] == "BLOCKED"
    assert list(report["suites"]) == ["noble"]
    assert not report["lock_applied"]


def test_trivy_failure_recorded(tmp_path, monkeypatch):
    monkeypatch.setattr(images, "GENERATED", tmp_path)

    def critical(*args, **kwargs):
        if "--exit-code" in args:
            raise runtime.LabError("exit 1")

    monkeypatch.setattr(images, "run", critical)
    with pytest.raises(runtime.LabError, match="Trivy failed or found critical"):
        images.scan_image((Path("trivy"), "0.76.2"), "bng", "sha256:example")
    result = json.loads((tmp_path / "security/bng.scan.json").read_text())
    assert result["status"] == "FAIL"


@pytest.mark.parametrize(("capabilities", "allowed"), [("00001000", True), ("00000000", False)])
def test_stage02_root_exec_requires_net_admin(monkeypatch, capabilities, allowed):
    from types import SimpleNamespace

    from automation import lifecycle

    monkeypatch.setattr(
        lifecycle, "execute", lambda *args: SimpleNamespace(stdout=f"CapEff:\t{capabilities}\n")
    )
    row = {"Name": "clab-isp-bng-smoke-cpe-01"}
    if allowed:
        lifecycle.verify_exec_capability(row)
    else:
        with pytest.raises(runtime.LabError, match="lacks effective CAP_NET_ADMIN"):
            lifecycle.verify_exec_capability(row)
