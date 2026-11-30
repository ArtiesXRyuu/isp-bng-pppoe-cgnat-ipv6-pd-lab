"""Validate exact-image vulnerability, SBOM and build provenance evidence."""

import argparse
import hashlib
import json
import re
import sys
import tomllib
from datetime import UTC, date, datetime, timedelta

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
    require(not approved, "release exceptions require independently verified human approval")
    return approved


def package_inventory(report):
    os_release = report["Metadata"]["OS"]
    require(
        os_release["Family"] == "ubuntu"
        and os_release["Name"] == "24.04"
        and not os_release.get("EOSL"),
        "missing or unsupported Ubuntu package scan",
    )
    packages = set()
    targets = {}
    required_os = False
    for result in report["Results"]:
        target = result["Target"]
        rows = result.get("Packages")
        require(isinstance(rows, list) and rows, "missing Trivy target package inventory")
        require(
            target not in targets and not result.get("ModifiedFindings"),
            "duplicate target or filtered vulnerability results",
        )
        required_os |= result.get("Class") == "os-pkgs" and result.get("Type") == "ubuntu"
        entries = set()
        for package in rows:
            identifier = package["Identifier"]["PURL"]
            name, version = package["Name"], package["Version"]
            release, epoch = package.get("Release"), package.get("Epoch", 0)
            require(
                identifier.startswith("pkg:")
                and isinstance(name, str)
                and name
                and isinstance(version, str)
                and version
                and type(epoch) is int
                and epoch >= 0,
                "malformed Trivy package record",
            )
            installed = (f"{epoch}:" if epoch else "") + version
            if release:
                installed += f"-{release}"
            entries.add((name, installed, identifier))
            packages.add(identifier)
        targets[target] = entries
    require(required_os and packages, "Ubuntu OS packages were not scanned")
    return packages, targets


def findings(report, image_id, approved):
    require(
        DIGEST.fullmatch(image_id) and report["Metadata"]["ImageID"] == image_id,
        "Trivy artifact does not match the inspected image ID",
    )
    require(not approved, "release exceptions require independently verified human approval")
    require(
        report["ArtifactType"] == "container_image" and report["SchemaVersion"] == 2,
        "unsupported Trivy image report format",
    )
    _, inventories = package_inventory(report)
    output = []
    for target in report["Results"]:
        vulnerabilities = target.get("Vulnerabilities", [])
        require(isinstance(vulnerabilities, list), "malformed vulnerability collection")
        for finding in vulnerabilities:
            package = finding["PkgName"]
            installed = finding["InstalledVersion"]
            vulnerability = finding["VulnerabilityID"]
            severity = finding["Severity"]
            fixed = finding.get("FixedVersion")
            require(
                isinstance(vulnerability, str)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]+", vulnerability)
                and severity in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
                and (fixed is None or isinstance(fixed, str)),
                "malformed vulnerability record",
            )
            require(
                (package, installed, finding["PkgIdentifier"]["PURL"])
                in inventories[target["Target"]],
                "vulnerability disagrees with the installed package inventory",
            )
            output.append(
                {
                    "target": target["Target"],
                    "package": package,
                    "installed": installed,
                    "cve": vulnerability,
                    "fixed": fixed,
                    "severity": severity,
                    "exception": False,
                    "blocks": severity == "CRITICAL",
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


def timestamp(value):
    result = datetime.fromisoformat(value)
    require(result.tzinfo is not None, "evidence timestamp lacks a timezone")
    return result


def database_metadata(info, pinned, *, now=None):
    now = now or datetime.now(UTC)
    db = info["VulnerabilityDB"]
    require(
        info["Version"] == pinned and type(db.get("Version")) is int and db["Version"] == 2,
        "Trivy version or vulnerability DB schema differs from the pin",
    )
    updated, downloaded, next_update = (
        timestamp(db[key]) for key in ("UpdatedAt", "DownloadedAt", "NextUpdate")
    )
    require(
        updated <= downloaded <= now + timedelta(seconds=30)
        and updated < next_update
        and next_update > now,
        "Trivy vulnerability database is stale or has invalid timestamps",
    )
    return db


def validate_scan_evidence(row, report, sbom, image_id, pinned, *, now=None):
    now = now or datetime.now(UTC)
    db = database_metadata(row["version_info"], pinned, now=now)
    started, created, finished = map(timestamp, (row["date"], report["CreatedAt"], row["finished"]))
    require(
        row["scanner"] == f"Version: {pinned}" and report["Trivy"]["Version"] == pinned,
        "Trivy report version differs from the pin",
    )
    require(
        now - timedelta(hours=24) <= started <= created <= finished <= now
        and timestamp(db["UpdatedAt"]) <= created < timestamp(db["NextUpdate"])
        and timestamp(db["DownloadedAt"]) <= created + timedelta(seconds=30),
        "scan time is stale, future, or inconsistent with the vulnerability database",
    )
    sbom_components(sbom, image_id)
    # Trivy's CycloneDX converter emits PURLs for packages and separate
    # components without PURLs for the container root, OS and lockfiles.
    actual = {item["purl"] for item in sbom["components"] if item.get("purl")}
    expected, _ = package_inventory(report)
    require(actual == expected, "CycloneDX and Trivy package inventories differ")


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
    report = artifact(directory, row["report"])
    sbom = artifact(directory, row["sbom"])
    require(
        not any(item["blocks"] for item in findings(report, image_id, approved)),
        "unexcepted critical vulnerability",
    )
    validate_scan_evidence(row, report, sbom, image_id, load_lock()["stage02"]["trivy"]["version"])


def verify_provenance(directory, image_id, row, base_digest=None, grafana_digest=None):
    value = artifact(directory, row)
    provenance = (
        value.get("buildx.build.provenance") or value["buildx.build.provenance/linux/amd64"]
    )
    descriptor = value["containerimage.descriptor"]
    invocation = provenance["invocation"]
    metadata = provenance["metadata"]
    base_digest = base_digest or load_lock()["stage02"]["ubuntu_image"]["linux_amd64_manifest"]
    require(
        value.get("containerimage.config.digest") == image_id
        and DIGEST.fullmatch(value.get("containerimage.digest", ""))
        and descriptor.get("digest") == value["containerimage.digest"]
        and descriptor.get("mediaType")
        in {
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        }
        and type(descriptor.get("size")) is int
        and descriptor["size"] > 0
        and re.fullmatch(r"[^/]+/[^/]+/[a-z0-9]+", value["buildx.build.ref"])
        and provenance["buildType"] == "https://mobyproject.org/buildkit@v1"
        and invocation["configSource"]["entryPoint"] == "Dockerfile"
        and invocation["parameters"]["frontend"] == "dockerfile.v0"
        and invocation["environment"]["platform"] == "linux/amd64"
        and bool(metadata["buildInvocationID"])
        and timestamp(metadata["buildStartedOn"])
        <= timestamp(metadata["buildFinishedOn"])
        <= datetime.now(UTC)
        and any(
            item["uri"].startswith("pkg:docker/")
            and "ubuntu@" in item["uri"]
            and item["digest"].get("sha256") == base_digest.removeprefix("sha256:")
            for item in provenance["materials"]
        ),
        "Buildx provenance is incomplete or belongs to another image or base",
    )

    if grafana_digest:
        require(
            any(
                item["uri"].startswith("pkg:docker/")
                and "grafana/grafana@" in item["uri"]
                and item["digest"].get("sha256") == grafana_digest.removeprefix("sha256:")
                for item in provenance["materials"]
            ),
            "Buildx provenance lacks the pinned Grafana material",
        )


def release(*, write=True):
    from automation.images import (
        GENERATED,
        METADATA,
        RELEASE_FAMILIES,
        build_fingerprint,
        build_inputs,
        image_metadata,
        source_pins,
    )
    from automation.stage02 import image_name

    directory = GENERATED / "security"
    manifest = directory / "release-manifest.json"
    if write:
        manifest.unlink(missing_ok=True)
    lock = load_lock()
    gate(lock, "release")
    metadata = json.loads(METADATA.read_text())
    require(metadata["fingerprint"] == build_fingerprint(), "stale image build")
    images = metadata["images"]
    require(metadata["package_plans"] == build_inputs(lock, True), "stale exact package plans")
    require(
        metadata["source_pins"] == source_pins(lock, True), "stale source pins in build evidence"
    )
    require(
        set(images) == {image_name(name) for name in RELEASE_FAMILIES}, "missing release images"
    )
    approved = exception_policy()
    checked = {}
    for tag, row in images.items():
        current = image_metadata(tag)
        image_id = row["id"]
        require(current["id"] == image_id, "image tag has changed since build")
        grafana = (
            lock["runtime"]["monitoring"]["grafana_image"].split("@")[1]
            if tag == image_name("monitoring")
            else None
        )
        verify_provenance(directory, image_id, row["provenance"], grafana_digest=grafana)
        if image_id not in checked:
            scan = row["scan"]
            verify_scan(directory, image_id, scan, approved)
            checked[image_id] = scan
    evidence = {
        "created": datetime.now(UTC).isoformat(),
        "status": "PASS",
        "fingerprint": metadata["fingerprint"],
        "source_pins": metadata["source_pins"],
        "package_plans": metadata["package_plans"],
        "images": images,
        "unique_scans": checked,
    }
    if write:
        atomic_json(manifest, evidence)
        print(f"Release evidence manifest stored in {manifest}")
    return evidence


def dependency_fallback(requirements, project):
    def normalize(name):
        return re.sub(r"[-_.]+", "-", name).lower()

    locked = {}
    for record in requirements.read_text().replace(chr(92) + "\n", " ").splitlines():
        record = record.strip()
        if not record or record.startswith("#"):
            continue
        match = re.fullmatch(
            r"([A-Za-z0-9][A-Za-z0-9_.-]*)==([A-Za-z0-9][A-Za-z0-9.+!-]*)"
            r"(?:\s+--hash=sha256:[0-9a-f]{64})+",
            record,
        )
        require(match, "dependency fallback found a missing pin, hash or forbidden source")
        name, version = match.groups()
        package = normalize(name)
        require(package not in locked, "duplicate dependency lock entry")
        locked[package] = version
    document = tomllib.loads(project.read_text())
    for spec in document["project"]["dependencies"] + document["dependency-groups"]["dev"]:
        name, version = spec.split("==")
        require(
            locked.get(normalize(name)) == version, "project and hash-locked dependencies differ"
        )
    return len(locked)


def check_actions(workflows):
    for path in workflows:
        data = yaml.safe_load(path.read_text())
        # PyYAML's YAML 1.1 resolver treats the key "on" as a boolean.
        events = data.get("on", data.get(True))
        require("pull_request_target" not in events, "privileged pull_request_target is forbidden")
        require(data.get("permissions") == {"contents": "read"}, "excess workflow permissions")
        for job_id, job in data["jobs"].items():
            require(
                job.get("permissions", {"contents": "read"}) == {"contents": "read"},
                "unexpected runner or job permissions",
            )
            if job.get("runs-on") != "ubuntu-24.04":
                from automation.reporting.workflow import check_trusted

                check_trusted(path, events, job_id, job)
            for step in job["steps"]:
                if "uses" in step:
                    require(
                        re.fullmatch(r"[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}", step["uses"]),
                        "GitHub Action is not pinned to a full commit SHA",
                    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "release", "dependency-fallback"))
    args = parser.parse_args()
    try:
        if args.action == "check":
            exception_policy()
            check_actions(sorted((ROOT / ".github/workflows").glob("*.yml")))
            print("Exception schema, pinned Actions and read-only workflow permissions verified")
        elif args.action == "dependency-fallback":
            count = dependency_fallback(ROOT / "requirements-dev.txt", ROOT / "pyproject.toml")
            print(f"Static dependency fallback checked {count} exact pins and SHA-256 locks")
        else:
            release()
    except (LabError, OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        print(f"Security gate closed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
