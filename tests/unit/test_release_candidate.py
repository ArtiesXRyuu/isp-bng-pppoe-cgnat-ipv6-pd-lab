import json
import subprocess
from contextlib import nullcontext
from datetime import UTC, datetime

import pytest

from automation import release_candidate as candidate
from automation import security_gate, services, validation
from automation.images import RELEASE_FAMILIES
from automation.reporting import cli, manifest, matrix, results, summary
from automation.runtime import LabError
from automation.stage02 import image_name


def test_source_checksum_scope_rejects_drift(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", tmp_path], check=True)
    (tmp_path / "source").write_text("tracked input\n")
    (tmp_path / "ignored").write_text("private and outside the index\n")
    subprocess.run(["git", "-C", tmp_path, "add", "source"], check=True)
    monkeypatch.setattr(candidate, "source_document", lambda hashes: {"source": hashes})
    monkeypatch.setattr(candidate, "check_docs", lambda _: None)
    document, checksums = candidate.payloads(tmp_path)
    (tmp_path / "release").mkdir()
    (tmp_path / candidate.MANIFEST).write_text(document)
    (tmp_path / candidate.CHECKSUMS).write_text(checksums)
    assert candidate.payloads(tmp_path) == (document, checksums)
    assert "release/manifest.json" in checksums and "release/checksums.txt" not in checksums
    assert "ignored" not in checksums
    assert candidate.verify(tmp_path)["source"]["source"]
    (tmp_path / "source").write_text("changed\n")
    with pytest.raises(ValueError, match="stale"):
        candidate.verify(tmp_path)


@pytest.mark.parametrize(
    "markdown,diagnostic",
    [
        ("lab_make made-up APPLY=1\n", "no Make target"),
        ("lab_make up PROFILE=smoke\n", "explicit APPLY"),
        ("[Broken](absent.md)\n", "broken local link"),
    ],
)
def test_document_check_rejects_invalid_instructions(monkeypatch, tmp_path, markdown, diagnostic):
    monkeypatch.setattr(candidate, "OPERATOR_DOCS", ("README.md",))
    (tmp_path / "README.md").write_text(markdown)
    (tmp_path / "Makefile").write_text("up:\n")
    with pytest.raises(ValueError, match=diagnostic):
        candidate.check_docs(tmp_path)


def test_up_requires_explicit_apply(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["up", "--profile", "smoke"])
    monkeypatch.setattr(services, "up", lambda *_: pytest.fail("mutated without approval"))
    with pytest.raises(SystemExit) as error:
        services.main()
    assert error.value.code == 2 and "explicit --apply" in capsys.readouterr().err


@pytest.mark.parametrize("case", ["healthy", "rollback", "foreign", "monitoring"])
def test_service_order_and_ownership(tmp_path, monkeypatch, case):
    monkeypatch.setattr(services, "STATE_ROOT", tmp_path)
    monkeypatch.setattr(services, "require_root", lambda _: None)
    monkeypatch.setattr(services, "exclusive", nullcontext)
    monkeypatch.delenv("ISP_VALIDATION_RUN", raising=False)
    monkeypatch.setattr(services, "verify_images", lambda **_: None)
    profile = "full" if case == "monitoring" else "smoke"
    path = tmp_path / profile
    record = {"profile": profile, "instance": "b" * 32}
    called = []

    def action(*argv, env, **_):
        name = argv[3]
        called.append(name)
        if name == "deploy":
            path.mkdir()
            record["validation_run"] = "c" * 32 if case == "foreign" else env["ISP_VALIDATION_RUN"]
            (path / "instance.json").write_text(json.dumps(record))
        if name == "configure-ipv6" and case == "rollback":
            raise LabError("IPv6 setup failed")
        if name == "configure-monitoring":
            assert argv[-2:] == ("--instance", record["instance"])
            raise LabError("metrics startup failed")
        if name == "destroy":
            assert argv[-2:] == ("--instance", record["instance"])
            (path / "instance.json").unlink()
            path.rmdir()

    monkeypatch.setattr(services, "run", action)
    if case == "healthy":
        assert services.up(profile) == record["instance"]
        assert called == [
            "preflight",
            "deploy",
            "configure-aaa",
            "configure-cgnat",
            "configure-ipv6",
            "configure-bgp",
            "configure-pppoe",
            "healthcheck",
        ]
    else:
        with pytest.raises(LabError):
            services.up(profile, monitoring=case == "monitoring")
        assert ("destroy" in called) == (case == "rollback")
        assert path.exists() == (case != "rollback")
    if path.exists():
        with pytest.raises(LabError, match="profiles to be empty"):
            services.up(profile)


def test_current_image_identity_and_complete_runtime_set_required(monkeypatch):
    images = {image_name(name): {"id": f"sha256:{name}"} for name in RELEASE_FAMILIES}
    witness = dict.fromkeys(("fingerprint", "source_pins", "package_plans", "unique_scans"), {})
    witness["images"] = images
    monkeypatch.setattr(security_gate, "release", lambda **_: witness)
    tag = next(iter(images))
    cli.verify_build(witness, [({tag}, {tag: images[tag]})])
    with pytest.raises(ValueError, match="runtime image set"):
        cli.verify_build(witness, [({tag}, {})])
    with pytest.raises(ValueError, match="runtime image set"):
        cli.verify_build(witness, [({tag}, {tag: {"id": "wrong"}})])
    with pytest.raises(ValueError, match="changed since"):
        cli.verify_build({**witness, "fingerprint": "old"}, [])


def test_release_aggregate_uses_same_profile_and_negative_preflight(monkeypatch, capsys):
    identity = {
        "dirty": False,
        "commit": "a" * 40,
        "configuration_hash": "b" * 64,
        "dependency_lock_hash": "c" * 64,
    }

    def run_info(mode, profile, rows, status=results.PASS):
        return (
            {
                **identity,
                "mode": mode,
                "profile": profile,
                "images": {},
                "finished": datetime.now(UTC).isoformat(),
            },
            {"status": status, "suites": rows, "acceptance": {"T04": results.PASS}},
        )

    def row(key, status=results.PASS, **fields):
        return {"id": key, "status": status, **fields}

    runs = {
        "source": run_info("validate", "smoke", [row("lint"), row("unit"), row("candidate")]),
        "ref": run_info("userspace", "smoke", [row("postgresql")]),
        "negative": run_info(
            "smoke", "smoke", [row("preflight", results.BLOCKED, exit=1)], results.BLOCKED
        ),
        "positive": run_info(
            "full", "full", [row("preflight"), row("security", results.FAIL)], results.FAIL
        ),
        "build": run_info(
            "build", "full", [row("build-prerequisites", results.BLOCKED)], results.BLOCKED
        ),
    }
    monkeypatch.setattr(validation, "fingerprint", lambda: identity)
    monkeypatch.setattr(manifest, "open_run", lambda _, run: run)
    monkeypatch.setattr(manifest, "verify", runs.__getitem__)
    monkeypatch.setattr(cli, "current_native_review", lambda _: False)
    assert cli.release(["source", "ref", "negative", "build"]) == 2
    data = json.loads(capsys.readouterr().out)
    assert data["quality"] == results.PASS
    for states in data["acceptance"].values():
        assert states["T04"] == states["C03"] == states["Z05"] == results.PASS
        assert states["Z01"] == states["Z03"] == states["Z04"] == results.BLOCKED
    assert cli.release(list(runs)) == 1
    assert json.loads(capsys.readouterr().out)["acceptance"]["full"]["Z03"] == results.FAIL
    runs["ref"][0]["commit"] = "d" * 40
    assert cli.release(["ref"]) == 2
    assert "stale" in capsys.readouterr().out
    with pytest.raises(ValueError, match="unique run IDs"):
        cli.release([])


def test_matrix_uses_lifecycle_of_the_requested_profile_only():
    rows = matrix.matrix()
    assert {key for key in rows if key.startswith("Z")} == {f"Z{n:02}" for n in range(1, 6)}
    smoke = matrix.evaluate(rows, {"lifecycle": results.PASS}, "smoke")
    full = matrix.evaluate(rows, {"lifecycle": results.PASS}, "full")
    assert smoke["Z02"] == results.PASS and full["Z02"] == results.NOT_RUN
    assert smoke["Z03"] == results.NOT_RUN
    assert (
        summary.aggregate_acceptance(
            {
                "smoke": {"Z01": results.PASS, "Z03": results.BLOCKED},
                "full": {"Z01": results.PASS, "Z03": results.NOT_RUN},
            }
        )
        == results.PASS
    )
