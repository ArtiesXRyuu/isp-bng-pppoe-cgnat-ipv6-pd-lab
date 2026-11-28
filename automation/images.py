"""Verify sources, install approved host prerequisites, and build Stage 02 images."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from automation.runtime import (
    LabError,
    aaa_package_arguments,
    docker,
    gate,
    image_package_arguments,
    local_docker_env,
    pinned_packages,
    run,
    snapshot_arguments,
)
from automation.stage02 import IMAGE_ROLES, ROOT, image_name, load_lock

GENERATED = ROOT / "generated"
METADATA = GENERATED / "stage02-images.json"
FAMILIES = tuple(dict.fromkeys(IMAGE_ROLES.values()))
HOST_ARTIFACT_PATH = Path("/usr/local/bin/containerlab")


def utcnow():
    return datetime.now(UTC).isoformat()


def download(url, destination, expected):
    run("curl", "-fsSL", "--max-time", "90", "-o", destination, url, timeout=95)
    with destination.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum != expected:
        raise LabError(f"checksum mismatch: {url}")


CGNAT_SOURCES = ("internet_service.py", "nat_events.py", "ipv6_dns.py")
PD_SOURCES = ("nat_events.py", "pd_client.py", "pd_parser.py", "ipam/prefix.py")


def build_fingerprint():
    digest = hashlib.sha256()
    for path in sorted(p for p in (ROOT / "images").rglob("*") if p.is_file()) + [
        ROOT / "versions.lock",
        *(ROOT / "automation" / name for name in sorted(set(CGNAT_SOURCES + PD_SOURCES))),
    ]:
        digest.update(path.relative_to(ROOT).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def image_metadata(tag):
    row = json.loads(docker("image", "inspect", tag).stdout)[0]
    return {
        "id": row["Id"],
        "repo_digests": row.get("RepoDigests") or [],
        "platform": f"{row['Os']}/{row['Architecture']}",
        "user": row["Config"]["User"],
    }


def verified_trivy(pin, work):
    if pin["status"] != "VERIFIED" or platform.machine() != "x86_64":
        raise LabError("no verified Trivy release for this architecture")
    work.mkdir()
    archive = work / "trivy.tar.gz"
    binary = work / "trivy"
    try:
        download(pin["url"], archive, pin["sha256"])
        with tarfile.open(archive) as package:
            member = package.getmember("trivy")
            if not member.isfile():
                raise LabError("Trivy archive does not contain a regular executable")
            with package.extractfile(member) as source, binary.open("wb") as destination:
                shutil.copyfileobj(source, destination)
        binary.chmod(0o755)
        version = run(binary, "--version").stdout.strip()
        if version != f"Version: {pin['version']}":
            raise LabError(f"unexpected Trivy version: {version}")
    except (OSError, LabError, KeyError, tarfile.TarError, subprocess.SubprocessError) as exc:
        raise LabError(f"pinned Trivy unavailable: {exc}") from exc
    return binary, version


def scan_image(scanner, family, image_id):
    binary, version = scanner
    scan_dir = GENERATED / "security"
    scan_dir.mkdir(exist_ok=True)
    metadata = scan_dir / f"{family}.scan.json"
    critical = scan_dir / f"{family}.critical.json"
    sbom = scan_dir / f"{family}.cdx.json"
    critical.unlink(missing_ok=True)
    sbom.unlink(missing_ok=True)
    record = {"scanner": version, "date": utcnow(), "image_id": image_id, "status": "IN PROGRESS"}
    metadata.write_text(json.dumps(record), encoding="utf-8")
    common = (binary, "image", "--image-src", "docker")
    try:
        run(
            *common,
            "--format",
            "cyclonedx",
            "--output",
            sbom,
            image_id,
            env=local_docker_env(),
            timeout=900,
        )
        run(
            *common,
            "--scanners",
            "vuln",
            "--severity",
            "CRITICAL",
            "--exit-code",
            "1",
            "--format",
            "json",
            "--output",
            critical,
            image_id,
            env=local_docker_env(),
            timeout=900,
        )
        record["status"] = "PASS (critical vulnerability gate)"
    except (LabError, OSError, TimeoutError, subprocess.SubprocessError) as exc:
        record["status"] = "FAIL"
        record["error"] = str(exc)
        raise LabError(f"{family}: Trivy failed or found critical vulnerabilities: {exc}") from exc
    finally:
        metadata.write_text(json.dumps(record), encoding="utf-8")
    return record["status"]


def build(scan):
    lock = load_lock()
    gate(lock, "images")
    gate(lock, "aaa")
    docker("info", "--format", "{{.ServerVersion}}")
    stage = lock["stage02"]
    base = stage["ubuntu_image"]
    parent = f"{base['repository']}@{base['linux_amd64_manifest']}"
    options = {
        **snapshot_arguments(stage["apt_snapshot"]),
        "UBUNTU_IMAGE": parent,
        "ACCEL_SHA256": stage["accel_ppp"]["sha256"],
        "ODHCP_SHA256": stage["odhcp6c"]["sha256"],
        **image_package_arguments(stage["image_packages"]),
        **aaa_package_arguments(lock["stage05"]["packages"], stage["image_packages"]),
    }
    args = [arg for key, value in options.items() for arg in ("--build-arg", f"{key}={value}")]
    GENERATED.mkdir(exist_ok=True)
    fingerprint = build_fingerprint()
    images = {}
    with TemporaryDirectory() as directory:
        work = Path(directory)
        scanner = verified_trivy(stage["trivy"], work / "scanner") if scan else None
        METADATA.unlink(missing_ok=True)
        context = work / "context"
        shutil.copytree(ROOT / "images", context)
        for name in CGNAT_SOURCES:
            shutil.copyfile(ROOT / "automation" / name, context / name)
        for name in PD_SOURCES:
            destination = context / "ipv6-python" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / "automation" / name, destination)
        for key, name in (("accel_ppp", "accel-ppp"), ("odhcp6c", "odhcp6c")):
            pin = stage[key]
            download(pin["archive"], context / f"{name}.tar.gz", pin["sha256"])
        for family in FAMILIES:
            tag = image_name(family)
            docker(
                "buildx",
                "build",
                "--load",
                "--platform",
                "linux/amd64",
                "--target",
                family,
                "--secret",
                "id=apt_ca,src=/etc/ssl/certs/ca-certificates.crt",
                "--label",
                f"org.isp-bng-lab.build={fingerprint}",
                "-t",
                tag,
                *args,
                context,
                timeout=3600,
                capture=False,
            )
            meta = image_metadata(tag)
            if meta["platform"] != "linux/amd64" or meta["user"] != "65534:65534":
                raise LabError(f"unexpected runtime platform or user for {tag}")
            meta["scan"] = "NOT RUN"
            if scanner:
                meta["scan"] = scan_image(scanner, family, meta["id"])
            images[tag] = meta
    if build_fingerprint() != fingerprint:
        raise LabError("build inputs changed during build")
    record = {
        "created": utcnow(),
        "fingerprint": fingerprint,
        "source_pins": {
            key: stage[key] for key in ("ubuntu_image", "apt_snapshot", "accel_ppp", "odhcp6c")
        },
        "images": images,
    }
    temporary = METADATA.with_suffix(".tmp")
    temporary.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    temporary.replace(METADATA)
    print(f"Built {len(images)} image families; metadata: {METADATA}")


def verify_images(plan):
    if not METADATA.is_file():
        raise LabError("missing image build metadata; run make build first")
    record = json.loads(METADATA.read_text())
    if record["fingerprint"] != build_fingerprint():
        raise LabError(
            "image metadata is stale; rebuild images from the current pins and Dockerfile"
        )
    tags = {image_name(IMAGE_ROLES[row["role"]]) for row in plan["nodes"].values()}
    verified = {}
    for tag in sorted(tags):
        current = image_metadata(tag)
        if (
            current["id"] != record["images"].get(tag, {}).get("id")
            or current["platform"] != "linux/amd64"
            or current["user"] != "65534:65534"
        ):
            raise LabError(f"{tag}: local image differs from verified build metadata")
        verified[tag] = current["id"]
    return verified


def bootstrap(apply):
    lock = load_lock()
    host = lock["stage02"]["host_packages"]
    clab = lock["runtime"]["containerlab"]
    print("Bootstrap plan: Ubuntu 24.04 LTS amd64, install " + ", ".join(host["packages"]))
    print(f"Verify Containerlab {clab['version']} release archive before installing it.")
    print("Create the Python virtual environment separately as an unprivileged checkout user.")
    if not apply:
        print("Plan only. Installation requires --apply and an isolated Ubuntu host.")
        return
    if os.geteuid() != 0:
        raise LabError("bootstrap --apply needs explicit root execution; no automatic elevation")
    config = platform.freedesktop_os_release()
    if (
        config["ID"] != "ubuntu"
        or config["VERSION_ID"] != "24.04"
        or os.uname().machine != "x86_64"
    ):
        raise LabError("bootstrap --apply requires Ubuntu 24.04 on x86_64")
    gate(lock, "host")
    path = shutil.which("containerlab")
    if path:
        from automation.runtime import clab_version

        clab_version()
    with TemporaryDirectory() as directory:
        data = Path(directory)
        if not path:
            url = (
                "https://github.com/srl-labs/containerlab/releases/download/"
                f"v{clab['version']}/{clab['artifact']}"
            )
            archive = data / clab["artifact"]
            download(url, archive, clab["sha256"])
            run("tar", "-xzf", archive, "-C", data, "containerlab")
        run(
            ROOT / "images/apt-snapshot.sh",
            *pinned_packages(host["resolved"], host["packages"]),
            env={**os.environ, **snapshot_arguments(lock["stage02"]["apt_snapshot"])},
            timeout=1800,
            capture=False,
        )
        if not path:
            run("install", "-m", "0755", data / "containerlab", HOST_ARTIFACT_PATH)


def bootstrap_cli():
    parser = argparse.ArgumentParser(description="Plan or apply Stage 02 host bootstrap")
    parser.add_argument("--apply", action="store_true")
    try:
        bootstrap(parser.parse_args().apply)
    except (OSError, LabError) as exc:
        parser.exit(1, f"bootstrap: {exc}\n")


if __name__ == "__main__":
    bootstrap_cli()
