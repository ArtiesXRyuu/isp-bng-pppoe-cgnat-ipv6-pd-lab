"""Check Stage 02 lock structure and run checksum-pinned CI linters."""

import os
import shutil
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from automation.images import download
from automation.runtime import HASH, HOST_KEYS, IMAGE_KEYS, LabError, gate
from automation.runtime import run as command
from automation.stage02 import ROOT, load_lock


def verify_lock(lock):
    stage = lock["stage02"]
    keys = set(IMAGE_KEYS + HOST_KEYS + ("containerlab_schema",))
    for key in keys:
        if stage[key]["status"] not in {"VERIFIED", "UNRESOLVED"}:
            raise LabError(f"{key}: invalid verification state")
        if stage[key]["status"] == "UNRESOLVED" and not stage[key].get("reason"):
            raise LabError(f"{key}: unresolved dependency has no reason")
    for key in ("oci_index", "linux_amd64_manifest"):
        if not stage["ubuntu_image"][key].startswith("sha256:") or not HASH.fullmatch(
            stage["ubuntu_image"][key][7:]
        ):
            raise LabError(f"{key}: invalid Ubuntu image digest")
    for key in ("containerlab_schema", "accel_ppp", "odhcp6c"):
        if not HASH.fullmatch(stage[key]["sha256"]):
            raise LabError(f"{key}: invalid SHA-256 pin")
    for scope, required in (("images", IMAGE_KEYS), ("host", HOST_KEYS), ("deploy", IMAGE_KEYS)):
        if all(stage[key]["status"] == "VERIFIED" for key in required):
            gate(lock, scope)
    if not HASH.fullmatch(lock["runtime"]["containerlab"]["sha256"]):
        raise LabError("invalid Containerlab release checksum")
    print("Stage 02 lock structure checked; unresolved runtime pins remain gated", flush=True)


def fetch_linter(directory, name, pin):
    archive = directory / f"{name}.download"
    binary = directory / name
    download(pin["url"], archive, pin["sha256"])
    if "member" in pin:
        with tarfile.open(archive) as tar:
            source = tar.extractfile(pin["member"])
            if source is None:
                raise LabError(f"missing binary in {name} archive")
            with source, binary.open("wb") as out:
                shutil.copyfileobj(source, out)
    else:
        archive.replace(binary)
    binary.chmod(0o755)
    return binary


def main():
    lock = load_lock()
    verify_lock(lock)
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        for name, pin in lock["stage02"]["static_tools"].items():
            fetch_linter(directory, name, pin)
        env = {**os.environ, "PATH": f"{directory}:{os.environ.get('PATH', '')}"}
        checks = {
            "shellcheck": sorted(ROOT.glob("scripts/*.sh"))
            + [ROOT / "scripts/subscriberctl"]
            + sorted(ROOT.glob("images/*.sh"))
            + sorted((ROOT / "images/pppoe").iterdir())
            + sorted((ROOT / "images/ipv6").glob("*.sh")),
            "hadolint": ["images/Dockerfile"],
            "actionlint": sorted((ROOT / ".github/workflows").glob("*.yml")),
        }
        for command_name, arguments in checks.items():
            command(directory / command_name, *arguments, cwd=ROOT, env=env, capture=False)
            print(f"{command_name}: passed", flush=True)


if __name__ == "__main__":
    main()
