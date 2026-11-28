"""Fail closed when release evidence, approval or scanner identity is missing."""

from datetime import date, timedelta
from pathlib import Path

import pytest
import yaml

from automation.runtime import LabError
from automation.security_gate import check_actions, exception_policy, findings, sbom_components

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


def test_critical_gate_is_image_and_package_specific(tmp_path, exception_row):
    target = tmp_path / "exceptions.yml"
    target.write_text(yaml.safe_dump({"exceptions": [exception_row]}))
    approved = exception_policy(target)
    report = {
        "Metadata": {"ImageID": IMAGE},
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "ubuntu",
                "Vulnerabilities": [
                    {
                        "PkgName": "libexample1",
                        "VulnerabilityID": "CVE-2099-4242",
                        "InstalledVersion": "1.1-2",
                        "FixedVersion": "1.2-1",
                        "Severity": "CRITICAL",
                    }
                ],
            }
        ],
    }
    assert findings(report, IMAGE, set())[0]["blocks"]
    assert not findings(report, IMAGE, approved)[0]["blocks"]
    with pytest.raises(LabError, match="inspected image"):
        findings(report, OTHER, approved)
    report["Results"][0]["Vulnerabilities"][0]["InstalledVersion"] = "1.1-3"
    assert findings(report, IMAGE, approved)[0]["blocks"]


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
