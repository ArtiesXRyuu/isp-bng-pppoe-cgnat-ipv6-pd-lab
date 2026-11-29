"""Fail closed when release evidence, approval or scanner identity is missing."""

import json
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from automation.runtime import LabError
from automation.security_gate import (
    check_actions,
    checksum,
    dependency_fallback,
    exception_policy,
    findings,
    sbom_components,
    validate_scan_evidence,
    verify_provenance,
    verify_scan,
)

IMAGE = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64


@pytest.fixture
def exception_row():
    return {
        "image": IMAGE,
        "package": "libexample1",
        "installed_version": "1.1-2",
        "cve": "CVE-2099-4242",
        "owner": "maintainer",
        "approved_by": "reviewer",
        "approved": True,
        "approval": "https://github.com/example/lab/pull/2#pullrequestreview-1",
        "expires": date.today() + timedelta(days=14),
        "controls": "Ingress is scoped",
        "justification": "A dated package fix is pending",
    }


@pytest.mark.parametrize(
    "field,value",
    [
        ("approved", False),
        ("approval", ""),
        ("image", "*"),
        ("package", "lib*"),
        ("expires", date(2000, 1, 1)),
        ("approved_by", "MAINTAINER"),
    ],
)
def test_invalid_exception_blocks(tmp_path, exception_row, field, value):
    target = tmp_path / "exceptions.yml"
    target.write_text(yaml.safe_dump({"exceptions": [exception_row | {field: value}]}))
    with pytest.raises(LabError, match="invalid, expired, wildcard or unapproved"):
        exception_policy(target)


PURL = "pkg:deb/ubuntu/libexample1@1.1-2?distro=ubuntu-24.04"
PIN = "0.76.2"


@pytest.fixture
def scan_evidence():
    now = datetime.now(UTC)
    before = (now - timedelta(minutes=2)).isoformat()
    after = (now + timedelta(minutes=2)).isoformat()
    record = {
        "scanner": f"Version: {PIN}",
        "date": before,
        "finished": before,
        "version_info": {
            "Version": PIN,
            "VulnerabilityDB": {
                "Version": 2,
                "UpdatedAt": before,
                "DownloadedAt": before,
                "NextUpdate": after,
            },
        },
    }
    report = {
        "SchemaVersion": 2,
        "Trivy": {"Version": PIN},
        "CreatedAt": before,
        "Metadata": {"ImageID": IMAGE, "OS": {"Family": "ubuntu", "Name": "24.04"}},
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "ubuntu",
                "Class": "os-pkgs",
                "Type": "ubuntu",
                "Packages": [
                    {"Name": "libexample1", "Version": "1.1-2", "Identifier": {"PURL": PURL}}
                ],
                "Vulnerabilities": [
                    {
                        "PkgName": "libexample1",
                        "VulnerabilityID": "CVE-2099-4242",
                        "InstalledVersion": "1.1-2",
                        "FixedVersion": "1.2-1",
                        "Severity": "CRITICAL",
                        "PkgIdentifier": {"PURL": PURL},
                    }
                ],
            }
        ],
    }
    sbom = {
        "bomFormat": "CycloneDX",
        "metadata": {
            "component": {
                "properties": [
                    {"name": "aquasecurity:trivy:ImageID", "value": IMAGE},
                ]
            }
        },
        "components": [{"name": "libexample1", "purl": PURL}],
    }
    return record, report, sbom, now


def test_critical_gate_is_image_and_package_specific(tmp_path, exception_row, scan_evidence):
    target = tmp_path / "exceptions.yml"
    target.write_text(yaml.safe_dump({"exceptions": [exception_row]}))
    with pytest.raises(LabError, match="independently verified"):
        exception_policy(target)
    _, report, _, _ = scan_evidence
    assert findings(report, IMAGE, set())[0]["blocks"]
    claimed = {(IMAGE, "libexample1", "1.1-2", "CVE-2099-4242")}
    with pytest.raises(LabError, match="independently verified"):
        findings(report, IMAGE, claimed)
    with pytest.raises(LabError, match="inspected image"):
        findings(report, OTHER, set())
    report["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1.1-3"
    with pytest.raises(LabError, match="installed package"):
        findings(report, IMAGE, set())


@pytest.mark.parametrize(
    "bad",
    [
        "future",
        "stale-db",
        "version",
        "missing-packages",
        "filtered",
        "malformed",
        "sbom-extra",
        "sbom-version",
        "wrong-image",
    ],
)
def test_scan_integrity_failures_are_rejected(scan_evidence, bad):
    record, report, sbom, now = scan_evidence
    result = report["Results"][0]
    validate_scan_evidence(record, report, sbom, IMAGE, PIN, now=now)
    if bad == "future":
        report["CreatedAt"] = (now + timedelta(hours=1)).isoformat()
    if bad == "stale-db":
        record["version_info"]["VulnerabilityDB"]["NextUpdate"] = record["date"]
    if bad == "version":
        report["Trivy"]["Version"] = "0.0.0"
    if bad == "missing-packages":
        del result["Packages"]
    if bad == "filtered":
        result["ModifiedFindings"] = [{"Status": "ignored"}]
    if bad == "malformed":
        result["Vulnerabilities"][0]["Severity"] = "broken"
    if bad == "sbom-extra":
        sbom["components"].append({"name": "unrelated", "purl": "pkg:deb/ubuntu/unrelated@1"})
    if bad == "sbom-version":
        sbom["components"][0]["purl"] = PURL.replace("1.1-2", "1.1-3")
    with pytest.raises(LabError):
        if bad in {"filtered", "malformed", "wrong-image"}:
            findings(report, OTHER if bad == "wrong-image" else IMAGE, set())
        else:
            validate_scan_evidence(record, report, sbom, IMAGE, PIN, now=now)


def test_security_artifacts_are_required(tmp_path, scan_evidence):
    record, report, sbom, _ = scan_evidence
    report["Results"][0]["Vulnerabilities"][0]["Severity"] = "LOW"
    record.update(status="PASS", image_id=IMAGE)
    for name, value in (("report", report), ("sbom", sbom)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(value))
        record[name] = {"file": path.name, "sha256": checksum(path)}
    verify_scan(tmp_path, IMAGE, record, set())
    (tmp_path / "sbom.json").unlink()
    with pytest.raises(LabError, match="missing or changed evidence"):
        verify_scan(tmp_path, IMAGE, record, set())


@pytest.mark.parametrize("drift", [None, "material", "subject", "descriptor", "build"])
def test_local_provenance_has_a_correlated_image_and_base(tmp_path, drift):
    stamp = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    provenance = {
        "containerimage.config.digest": OTHER if drift == "subject" else IMAGE,
        "containerimage.digest": OTHER,
        "containerimage.descriptor": {
            "digest": IMAGE if drift == "descriptor" else OTHER,
            "size": 1486,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
        },
        "buildx.build.ref": "default/default/buildrecord",
        "buildx.build.provenance": {
            "buildType": "https://mobyproject.org/buildkit@v1",
            "invocation": {
                "configSource": {"entryPoint": "Dockerfile"},
                "parameters": {"frontend": "dockerfile.v0"},
                "environment": {"platform": "linux/amd64"},
            },
            "metadata": {
                "buildInvocationID": "" if drift == "build" else "reference",
                "buildStartedOn": stamp,
                "buildFinishedOn": stamp,
            },
            "materials": [
                {
                    "uri": "pkg:docker/ubuntu@24.04?platform=linux%2Famd64",
                    "digest": {"sha256": OTHER[7:] if drift == "material" else IMAGE[7:]},
                }
            ],
        },
    }
    path = tmp_path / "proof.json"
    path.write_text(json.dumps(provenance))
    ref = {"file": path.name, "sha256": checksum(path)}
    if drift is None:
        verify_provenance(tmp_path, IMAGE, ref, base_digest=IMAGE)
    else:
        with pytest.raises(LabError, match="provenance"):
            verify_provenance(tmp_path, IMAGE, ref, base_digest=IMAGE)


def test_private_dependency_review_fallback_checks_exact_pins(tmp_path):
    requirements = tmp_path / "requirements.txt"
    project = tmp_path / "pyproject.toml"
    project.write_text(
        '[project]\ndependencies = ["Example==1.2"]\n[dependency-groups]\ndev = []\n'
    )
    locked = "example==1.2 --hash=sha256:" + "a" * 64
    requirements.write_text(locked)
    assert dependency_fallback(requirements, project) == 1
    for bad in ("example>=1.2", "example==1.2", "--extra-index-url https://example.test"):
        requirements.write_text(bad)
        with pytest.raises(LabError, match="pin, hash or forbidden"):
            dependency_fallback(requirements, project)


def test_sbom_must_have_exact_image_and_components():
    result = {
        "bomFormat": "CycloneDX",
        "metadata": {"component": {"name": IMAGE}},
        "components": [{"name": "pkg"}],
    }
    assert sbom_components(result, IMAGE) == 1
    with pytest.raises(LabError, match="uncorrelated"):
        sbom_components(result, OTHER)
    with pytest.raises(LabError, match="packages"):
        sbom_components(result | {"components": []}, IMAGE)


def test_unpinned_action_and_privileged_trigger_rejected(tmp_path):
    workflow = Path(tmp_path, "bad.yml")
    action = "actions/checkout@11bd71901bbe5b1630ceea73d27597564c9af683"
    data = {
        "on": ["pull_request"],
        "permissions": {"contents": "read"},
        "jobs": {"check": {"runs-on": "ubuntu-24.04", "steps": [{"uses": action}]}},
    }
    workflow.write_text(yaml.safe_dump(data))
    check_actions([workflow])
    workflow.write_text(yaml.safe_dump(data | {"on": ["pull_request_target"]}))
    with pytest.raises(LabError, match="pull_request_target"):
        check_actions([workflow])
    workflow.write_text(yaml.safe_dump(data).replace(action, "actions/checkout@main"))
    with pytest.raises(LabError, match="pinned"):
        check_actions([workflow])
