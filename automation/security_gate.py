"""Validate exact-image vulnerability, SBOM and build provenance evidence."""

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, date, datetime

import yaml

from automation.nat_events import atomic_json
from automation.runtime import LabError, gate
from automation.stage02 import ROOT, load_lock

DIGEST = re.compile(r"sha256:[a-f0-9]{64}")
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")
APPROVAL = re.compile(
    r"https://github\.com/[\w.-]+/[\w.-]+/pull/[1-9][0-9]*"
    r"#pullrequestreview-[1-9][0-9]*"
)
EXCEPTIONS = ROOT / "docs/security/exceptions.yml"


def require(condition, message):
    if not condition:
        raise LabError(message)


def checksum(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def exception_policy(path=EXCEPTIONS, today=None):
    current = today or datetime.now(UTC).date()
    records = yaml.safe_load(path.read_text())["exceptions"]
    require(isinstance(records, list), "security exceptions must be a list")
    approved = set()
    for row in records:
        deadline = row["expires"]
        if isinstance(deadline, str):
            deadline = date.fromisoformat(deadline)
        required = (
            "package",
            "installed_version",
            "justification",
            "controls",
            "owner",
            "approved_by",
        )
        require(
            all(isinstance(row.get(key), str) and row[key].strip() for key in required)
            and all(re.fullmatch(r"[A-Za-z0-9._+@:-]+", row[key]) for key in required[:2])
            and row["owner"].casefold() != row["approved_by"].casefold()
            and row.get("approved") is True
            and APPROVAL.fullmatch(row.get("approval", ""))
            and CVE.fullmatch(row["cve"])
            and DIGEST.fullmatch(row["image"])
            and type(deadline) is date
            and deadline > current,
            "invalid, expired, wildcard or unapproved image exception",
        )
        match = (row["image"], row["package"], row["installed_version"], row["cve"])
        require(match not in approved, "duplicate image exception")
        approved.add(match)
    return approved


def findings(report, image_id, approved):
    require(
        DIGEST.fullmatch(image_id) and report["Metadata"]["ImageID"] == image_id,
        "Trivy artifact does not match the inspected image ID",
    )
    require(
        report["ArtifactType"] == "container_image" and report["Results"],
        "missing image vulnerability results",
    )
    output = []
    for target in report["Results"]:
        for finding in target.get("Vulnerabilities") or []:
            key = (
                image_id,
                finding["PkgName"],
                finding["InstalledVersion"],
                finding["VulnerabilityID"],
            )
            severity = finding["Severity"]
            require(
                severity in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"},
                "invalid vulnerability severity",
            )
            output.append(
                {
                    "target": target["Target"],
                    "package": key[1],
                    "installed": key[2],
                    "cve": key[3],
                    "fixed": finding.get("FixedVersion"),
                    "severity": severity,
                    "exception": key in approved,
                    "blocks": severity == "CRITICAL" and key not in approved,
                }
            )
    return output


def sbom_components(sbom, image_id):
    component = sbom["metadata"]["component"]
    candidates = [component.get("name"), component.get("version"), component.get("bom-ref")]
    candidates += [
        row["value"]
        for row in component.get("properties", [])
        if row["name"].lower().endswith(":imageid")
    ]
    require(
        sbom["bomFormat"] == "CycloneDX" and image_id in candidates and sbom["components"],
        "missing packages or uncorrelated CycloneDX image identity",
    )
    return len(sbom["components"])


def database_metadata(info, pinned):
    db = info["VulnerabilityDB"]
    require(
        info["Version"] == pinned
        and all(db.get(key) for key in ("Version", "UpdatedAt", "NextUpdate", "DownloadedAt")),
        "missing Trivy DB metadata",
    )
    require(
        datetime.fromisoformat(db["NextUpdate"]) > datetime.now(UTC),
        "Trivy vulnerability database is stale",
    )
    return db


def linked(path, digest):
    require(
        not path.is_symlink() and path.is_file() and checksum(path) == digest,
        f"missing or changed evidence {path.name}",
    )
    return json.loads(path.read_text())


def artifact(directory, reference):
    filename = reference["file"]
    require(re.fullmatch(r"[A-Za-z0-9._-]+\.json", filename), "invalid evidence filename")
    return linked(directory / filename, reference["sha256"])


def verify_scan(directory, image_id, row, approved):
    require(row["image_id"] == image_id and row["status"] == "PASS", "image scan gate is closed")
    database_metadata(row["version_info"], load_lock()["stage02"]["trivy"]["version"])
    report = artifact(directory, row["report"])
    sbom = artifact(directory, row["sbom"])
    require(
        not any(item["blocks"] for item in findings(report, image_id, approved)),
        "unexcepted critical vulnerability",
    )
    sbom_components(sbom, image_id)


def verify_provenance(directory, image_id, row):
    value = artifact(directory, row)
    require(
        value.get("containerimage.config.digest") == image_id
        and DIGEST.fullmatch(value.get("containerimage.digest", ""))
        and value.get("buildx.build.ref")
        and value.get("buildx.build.provenance"),
        "Buildx provenance is incomplete or belongs to another image",
    )


def release():
    from automation.images import FAMILIES, GENERATED, METADATA, build_fingerprint, image_metadata
    from automation.stage02 import image_name

    directory = GENERATED / "security"
    manifest = directory / "release-manifest.json"
    manifest.unlink(missing_ok=True)
    lock = load_lock()
    gate(lock, "release")
    metadata = json.loads(METADATA.read_text())
    require(metadata["fingerprint"] == build_fingerprint(), "stale image build")
    images = metadata["images"]
    require(metadata["package_plans"], "missing exact package plans")
    require(set(images) == {image_name(name) for name in FAMILIES}, "missing release images")
    approved = exception_policy()
    checked = {}
    for tag, row in images.items():
        current = image_metadata(tag)
        image_id = row["id"]
        require(current["id"] == image_id, "image tag has changed since build")
        verify_provenance(directory, image_id, row["provenance"])
        if image_id not in checked:
            scan = row["scan"]
            verify_scan(directory, image_id, scan, approved)
            checked[image_id] = scan
    atomic_json(
        manifest,
        {
            "created": datetime.now(UTC).isoformat(),
            "status": "PASS",
            "fingerprint": metadata["fingerprint"],
            "source_pins": metadata["source_pins"],
            "package_plans": metadata["package_plans"],
            "images": images,
            "unique_scans": checked,
        },
    )
    print(f"Release evidence manifest stored in {manifest}")


def check_actions(workflows):
    for path in workflows:
        data = yaml.safe_load(path.read_text())
        # PyYAML's YAML 1.1 resolver treats the key "on" as a boolean.
        events = data.get("on", data.get(True))
        require("pull_request_target" not in events, "privileged pull_request_target is forbidden")
        require(data.get("permissions") == {"contents": "read"}, "excess workflow permissions")
        for job in data["jobs"].values():
            require(
                job.get("permissions", {"contents": "read"}) == {"contents": "read"}
                and job.get("runs-on") == "ubuntu-24.04",
                "unexpected runner or job permissions",
            )
            for step in job["steps"]:
                if "uses" in step:
                    require(
                        re.fullmatch(r"[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}", step["uses"]),
                        "GitHub Action is not pinned to a full commit SHA",
                    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "release"))
    args = parser.parse_args()
    try:
        if args.action == "check":
            exception_policy()
            check_actions(sorted((ROOT / ".github/workflows").glob("*.yml")))
            print("Exception schema, pinned Actions and read-only workflow permissions verified")
        else:
            release()
    except (LabError, OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        print(f"Security gate closed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
