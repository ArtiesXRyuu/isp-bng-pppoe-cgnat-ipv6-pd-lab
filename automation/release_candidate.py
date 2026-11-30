"""Generate and verify the tracked source-level release candidate manifest."""

import argparse
import hashlib
import json
import re
import shlex
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlsplit

from automation.dependencies import atomic_write
from automation.images import build_fingerprint
from automation.ipam.validate import load_inventory
from automation.render_cgnat import allocate
from automation.reporting.matrix import make_targets
from automation.stage02 import ROOT, load_lock
from automation.topology import make_plan

REPOSITORY = "ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab"
CANDIDATE = "v1.0.0-rc1"
MANIFEST = "release/manifest.json"
CHECKSUMS = "release/checksums.txt"
OPERATOR_DOCS = (
    "README.md",
    "CHANGELOG.md",
    "docs/acceptance.md",
    "docs/known-limitations.md",
    "docs/cv-project-summary.md",
    "docs/architecture/broadband-flow.md",
    "docs/deployment/quickstart.md",
    "docs/deployment/final-validation-checklist.md",
)
SOURCE_SCOPE = (
    "All Git-indexed regular files except release/manifest.json and release/checksums.txt"
)
CHECKSUM_SCOPE = "All Git-indexed regular files including release/manifest.json except this file"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def source_hashes(root):
    raw = subprocess.check_output(("git", "ls-files", "-z", "--cached"), cwd=root, timeout=15)
    hashes = {}
    for name in sorted(raw.decode().split("\0")):
        if not name or name in (MANIFEST, CHECKSUMS):
            continue
        path = root / name
        if any(character in name for character in "\r\n\\"):
            raise ValueError(f"unsupported checksum path: {name!r}")
        if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(root):
            raise ValueError(f"not a regular source file: {name}")
        hashes[name] = sha256(path.read_bytes())
    return hashes


def checksum_text(hashes):
    return "".join(f"{hashes[name]}  {name}\n" for name in sorted(hashes))


def source_document(hashes):
    inventory = load_inventory()
    lock = load_lock()
    pins = lock["stage02"]
    monitor = lock["runtime"]["monitoring"]
    profiles = {}
    for profile in ("smoke", "full"):
        plan = make_plan(profile, inventory)
        profiles[profile] = {
            "nodes": len(plan["nodes"]),
            "links": len(plan["links"]),
            "cgnat_mapping_sha256": allocate(inventory, profile).digest,
        }
    migrations = {
        path: digest for path, digest in hashes.items() if path.startswith("database/migrations/")
    }
    if [Path(path).name[:3] for path in sorted(migrations)] != [
        f"{number:03d}" for number in range(1, 11)
    ]:
        raise ValueError("expected the historical SQL migrations 001 through 010")
    return {
        "format_version": 1,
        "repository": REPOSITORY,
        "candidate": CANDIDATE,
        "release_state": "SOURCE_CANDIDATE",
        "source_scope": SOURCE_SCOPE,
        "source_sha256": sha256(checksum_text(hashes).encode()),
        "checksum_scope": CHECKSUM_SCOPE,
        "inventory_schema_version": inventory["schema_version"],
        "inventory_profiles": profiles,
        "configuration_sha256": {
            path: digest
            for path, digest in hashes.items()
            if path.startswith(("configs/", "monitoring/", "topology/", "schemas/"))
        },
        "dependency_lock_sha256": hashes["versions.lock"],
        "build_input_sha256": build_fingerprint(),
        "upstream_pins": {
            "python": lock["development"]["python"],
            "containerlab": lock["runtime"]["containerlab"]["version"],
            "containerlab_schema": pins["containerlab_schema"]["commit"],
            "ubuntu_amd64_manifest": pins["ubuntu_image"]["linux_amd64_manifest"],
            "ubuntu_snapshot": pins["apt_snapshot"]["timestamp"],
            "accel_ppp": pins["accel_ppp"]["commit"],
            "odhcp6c": pins["odhcp6c"]["commit"],
            "freeradius_schema": lock["stage05"]["schema"]["version"],
            "trivy": pins["trivy"]["version"],
            "prometheus": monitor["prometheus_version"],
            "grafana": monitor["grafana_image"],
        },
        "sql_migration_sha256": migrations,
        "verification": {
            "codebase": "REQUIRES_CLEAN_EVIDENCE",
            "runtime": "REQUIRES_OWNED_LINUX_EVIDENCE",
            "target_images": "REQUIRES_BUILD_EVIDENCE",
            "trivy": "REQUIRES_IMAGE_EVIDENCE",
            "sbom": "REQUIRES_IMAGE_EVIDENCE",
            "provenance": "REQUIRES_IMAGE_EVIDENCE",
        },
        "unresolved_dependency_scopes": [
            f"stage02.{key}"
            for key in ("apt_snapshot", "host_packages", "image_packages")
            if pins[key]["status"] != "VERIFIED"
        ]
        + (["stage05.packages"] if lock["stage05"]["packages"]["status"] != "VERIFIED" else []),
        "outstanding_blockers": "docs/known-limitations.md",
        "known_limitations": "docs/known-limitations.md",
    }


def payloads(root):
    hashes = source_hashes(root)
    document = json.dumps(source_document(hashes), indent=2, sort_keys=True) + "\n"
    return document, checksum_text({**hashes, MANIFEST: sha256(document.encode())})


def check_docs(root):
    targets = make_targets(root / "Makefile")
    for name in OPERATOR_DOCS:
        path = root / name
        body = path.read_text()
        for raw in re.findall(r"\]\(([^)\s]+)\)", body):
            link = urlsplit(raw)
            if link.scheme or link.netloc or not link.path:
                continue
            target = (path.parent / unquote(link.path)).resolve()
            if not target.is_relative_to(root) or not target.exists():
                raise ValueError(f"{name}: broken local link {raw}")
        for line in body.splitlines():
            if not re.match(r"^\s*(?:(?:sudo )?make|lab_make)\s+", line):
                continue
            command = shlex.split(line)
            index = 2 if command[0] == "sudo" else 1
            target = command[index]
            if target not in targets:
                raise ValueError(f"{name}: no Make target {target}")
            if target in {"up", "down", "deploy", "destroy"} and "APPLY=1" not in command:
                raise ValueError(f"{name}: for {target} document explicit APPLY=1")


def verify(root=ROOT):
    check_docs(root)
    candidate, checksums = payloads(root)
    if (root / MANIFEST).read_text() != candidate or (root / CHECKSUMS).read_text() != checksums:
        raise ValueError("source release manifest or checksums are stale")
    return json.loads(candidate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("generate", "verify"))
    args = parser.parse_args()
    try:
        if args.action == "generate":
            candidate, checksums = payloads(ROOT)
            atomic_write(ROOT / MANIFEST, candidate)
            atomic_write(ROOT / CHECKSUMS, checksums)
        verified = verify()
        print(f"{verified['candidate']} source manifest verified: {verified['source_sha256']}")
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"candidate: {exc}\n")


if __name__ == "__main__":
    main()
