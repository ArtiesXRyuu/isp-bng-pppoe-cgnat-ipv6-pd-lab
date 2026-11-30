"""Stage 11 evidence, execution and fail-closed ownership regressions."""

import json
import os
import sys
from dataclasses import asdict

import pytest
import yaml

from automation import validation
from automation.ipam.validate import load_inventory
from automation.log_pipeline import atomic_bytes
from automation.nat_events import atomic_json
from automation.performance_validation import correlate_capacity
from automation.reporting import manifest, matrix, results
from automation.reporting.workflow import LABELS, TRUSTED_IF, check_trusted
from automation.runtime import LabError
from automation.scale import LEVELS, check_pressure, cohort, percentile
from automation.stage02 import ROOT
from automation.throughput import SESSION_KEYS, Trial


def xml(node="", *, tests=1, failure=0, skipped=0, error=0, second=""):
    return (
        f'<testsuites><testsuite tests="{tests}" failures="{failure}" skipped="{skipped}" errors="{error}">'
        f'<testcase classname="runtime" name="test_unit_case[private-account]" time="0.4">{node}</testcase>'
        f"{second}</testsuite></testsuites>"
    ).encode()


def test_junit_records_selected_execution_only_and_sanitizes():
    body = results.parse_junit(xml())
    assert body == [
        {"name": "test_unit_case", "status": results.PASS, "reason": "", "seconds": 0.4}
    ]
    assert b"private-account" not in results.junit_for_report(body)
    assert (
        results.parse_junit(xml('<skipped message="runtime missing"/>', skipped=1))[0]["status"]
        == results.BLOCKED
    )
    assert (
        results.parse_junit(xml('<skipped message="INCONCLUSIVE"/>', skipped=1))[0]["status"]
        == results.INCONCLUSIVE
    )
    assert (
        results.parse_junit(xml('<skipped type="pytest.xfail"/>', skipped=1))[0]["status"]
        == results.FAIL
    )


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"<testsuites",
        b'<!DOCTYPE x [<!ENTITY t "attacker">]><testsuites/>',
        xml(tests=2),
        xml(
            second='<testcase classname="runtime" name="test_unit_case[private-account]" time="0"/>',
            tests=2,
        ),
        xml().replace(b'time="0.4"', b'time="nan"'),
        b'<testsuite tests="0" failures="0" skipped="0" errors="0"/>',
    ],
)
def test_malformed_duplicate_and_collection_only_junit_is_rejected(body):
    with pytest.raises(ValueError):
        results.parse_junit(body)


def test_status_precedence_and_nonzero_wrapper():
    assert results.aggregate([]) == results.NOT_RUN
    assert (
        results.aggregate([results.PASS, results.INCONCLUSIVE, results.BLOCKED]) == results.BLOCKED
    )
    assert results.aggregate([results.BLOCKED, results.FAIL]) == results.FAIL
    assert results.EXIT_CODES[results.PASS] == 0
    assert all(
        results.EXIT_CODES[state]
        for state in (results.BLOCKED, results.NOT_RUN, results.INCONCLUSIVE, results.FAIL)
    )


def test_matrix_requires_all_mandatory_scoped_evidence(tmp_path):
    original = matrix.matrix()
    assert len(original) == 59
    states = matrix.evaluate(
        original, {"l2": results.PASS, "preflight-observed-block": results.PASS}, "smoke"
    )
    assert states["L03"] == results.SKIPPED
    assert states["T04"] == results.PASS
    assert states["T01"] == results.NOT_RUN
    assert states["C02"] == results.NOT_RUN
    states = matrix.evaluate(original, {"performance": results.PASS}, "full")
    assert states["R04"] == results.INCONCLUSIVE
    del original["S05"]
    path = tmp_path / "matrix.yml"
    path.write_text(yaml.safe_dump({"version": 1, "acceptance": original}))
    with pytest.raises(ValueError, match="missing or unexpected"):
        matrix.matrix(path)


def test_invalid_implementation_reference_is_rejected(tmp_path):
    original = matrix.matrix()
    original["P01"]["implementation"]["selector"] = "test_missing_fixture"
    path = tmp_path / "matrix.yml"
    path.write_text(yaml.safe_dump({"version": 1, "acceptance": original}))
    with pytest.raises(ValueError, match="nonexistent"):
        matrix.matrix(path)


def evidence_run(tmp_path):
    home = tmp_path / ("1" * 32)
    home.mkdir(mode=0o700)
    (home / "private").mkdir(mode=0o700)
    report = {
        "version": 1,
        "run_id": home.name,
        "mode": "static",
        "profile": "smoke",
        "status": "PASS",
        "seconds": 1,
        "test_counts": {},
        "executed_tests": 0,
        "suites": [
            {
                "id": "lint",
                "status": "PASS",
                "exit": 0,
                "seconds": 1,
                "evidence": "PASS",
                "execution": "PASS",
                "cleanup": "NOT RUN",
                "reason": "internal-detail",
            }
        ],
        "acceptance": dict.fromkeys(matrix.matrix(), "NOT RUN"),
        "missing_acceptance": list(matrix.matrix()),
    }
    items = {
        "summary.json": json.dumps(report).encode(),
        "report.md": b"summary",
        "commands.jsonl": b'{"id":"lint","program":"make","exit":0}\n',
        "private/keys.json": b'{"private_user":"SUB-999","password":"secret-test-value"}',
    }
    for relative, content in items.items():
        atomic_bytes(home / relative, content)
    data = {
        "version": 1,
        "run_id": home.name,
        "repository": "ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab",
        "commit": "a" * 40,
        "dirty": True,
        "inventory_hash": "c" * 64,
        "configuration_hash": "d" * 64,
        "dependency_lock_hash": "e" * 64,
        "mapping_digests": {"smoke": "a" * 64, "full": "b" * 64},
        "profile": "smoke",
        "mode": "static",
        "started": "2026-01-01T08:00:00+00:00",
        "finished": "2026-01-01T08:00:01+00:00",
        "seconds": 1,
        "complete": True,
        "status": "PASS",
        "images": {},
        "host": {"system": "Linux", "release": "1", "arch": "x86_64", "distribution": "fixture"},
        "tools": {},
        "commands": "commands.jsonl",
        "acceptance_ids": list(matrix.matrix()),
        "artifacts": [
            manifest.describe(home, p, "private" if p.startswith("private/") else "operational")
            for p in items
        ],
    }
    manifest.seal(home, data)
    return home


def test_private_export_and_schema(tmp_path):
    home = evidence_run(tmp_path)
    info, report = manifest.verify(home)
    assert info["dirty"] and report["status"] == results.PASS
    out = tmp_path / "upload"
    manifest.shareable(home, out)
    assert {p.name for p in out.iterdir()} == {"summary.json", "hashes.json"}
    assert "SUB-999" not in (out / "summary.json").read_text()
    assert "internal-detail" not in (out / "summary.json").read_text()
    with pytest.raises(ValueError, match="must be new"):
        manifest.shareable(home, out)


@pytest.mark.parametrize(
    "fault", ["checksum", "missing", "symlink", "hardlink", "traversal", "unfinished"]
)
def test_bad_evidence_is_refused(tmp_path, fault):
    home = evidence_run(tmp_path)
    target = home / "report.md"
    if fault == "checksum":
        atomic_bytes(target, b"another body")
    elif fault == "missing":
        target.unlink()
    elif fault in {"symlink", "hardlink"}:
        content = home / "private/keys.json"
        target.unlink()
        if fault == "symlink":
            target.symlink_to(content)
        else:
            os.link(content, target)
    elif fault == "traversal":
        with pytest.raises(ValueError, match="traverses"):
            manifest.read_entry(home, "private/../summary.json")
        return
    else:
        (home / "manifest.sha256").unlink()
    with pytest.raises((ValueError, OSError)):
        manifest.verify(home)


def test_timeout_reaps_child_and_propagates_failure():
    status, stdout, why = validation.execute(
        (sys.executable, "-c", "import time; print('starting', flush=True); time.sleep(10)"),
        validation.child_environment(),
        0.15,
        cwd=ROOT,
    )
    assert status < 0 and b"starting" in stdout and why == "timeout"
    status, _, why = validation.execute(
        (sys.executable, "-c", "raise SystemExit(5)"), validation.child_environment(), 2
    )
    assert (status, why) == (5, "")


def test_cleanup_refuses_foreign_instance_and_retains_owned(tmp_path, monkeypatch):
    monkeypatch.setattr(validation, "STATE", tmp_path)
    path = tmp_path / "full"
    path.mkdir(mode=0o700)
    atomic_json(
        path / "instance.json",
        {"instance": "a" * 32, "validation_run": "b" * 32, "profile": "full"},
    )
    monkeypatch.setattr(validation, "execute", lambda *_: pytest.fail("should not call Destroy"))
    assert validation.cleanup("full", "c" * 32, False) == (results.BLOCKED, None)
    assert validation.cleanup("full", "b" * 32, True) == (results.SKIPPED, None)
    assert path.exists()


def test_privileged_workflow_only_accepts_approved_main_scope():
    job = {
        "runs-on": LABELS,
        "if": TRUSTED_IF,
        "environment": "isp-lab-approved",
        "timeout-minutes": 90,
        "steps": [],
    }
    check_trusted("integration.yml", {"workflow_dispatch": {}}, "owned-kernel", job)
    with pytest.raises(LabError):
        check_trusted("integration.yml", {"pull_request": {}}, "owned-kernel", job)
    with pytest.raises(LabError):
        check_trusted(
            "integration.yml",
            {"workflow_dispatch": {}},
            "owned-kernel",
            {**job, "if": "github.ref != ''"},
        )


@pytest.mark.parametrize("size", LEVELS)
def test_scale_inventory_isolated_and_unique(size):
    inventory = load_inventory()
    before = json.dumps(inventory)
    selected, limits = cohort(inventory, size, "a" * 32)
    assert len(selected) == size
    assert all(
        len({getattr(row, k) for row in selected}) == size
        for k in ("account", "terminal", "namespace", "mac")
    )
    assert limits == {"ipv4": 110, "pd": 128, "deterministic_slots": 110}
    assert json.dumps(inventory) == before
    assert all(row.account != "SUB-006" for row in selected)


def test_scale_pool_pressure_and_nearest_rank():
    assert percentile([5, 1, 3, 2, 4], 50) == 3
    assert percentile([5, 1, 3, 2, 4], 95) == 5
    assert percentile([], 99) is None
    inventory = load_inventory()
    inventory["pools"]["per_bng"][0]["ipv4_end"] = "100.64.0.18"
    with pytest.raises(ValueError):
        cohort(inventory, 10, "a" * 32)
    base = {"throttled_usec": 1, "memory_events": 0, "memory_current": 10, "memory_max": 100}
    with pytest.raises(LabError, match="pressure"):
        check_pressure(base, {**base, "memory_events": 1}, 1)


def test_capacity_accepts_only_same_generation_geometry_and_resource_headroom():
    initial = {
        **dict.fromkeys(SESSION_KEYS, "valid"),
        "profile": "basic",
        "policy_revision": "rev-1",
        "upload_kbps": 5000,
    }
    raised = {**initial, "profile": "standard", "policy_revision": "rev-2", "upload_kbps": 20000}
    restored = {**initial, "policy_revision": "rev-3"}
    trial = Trial(4, "upload", 1)
    sample = {
        "exit": 0,
        "session": raised,
        "trial": asdict(trial),
        "cpu": {"bng": {"throttled_usec": 0, "memory_pressure_events": 0, "quota": None}},
        "tc": {"classifier": "u32/all"},
        "receiver_bps": 18000000,
    }
    assert (
        correlate_capacity(sample, initial, raised, restored, trial)["session"]["policy_revision"]
        == "rev-3"
    )
    assert (
        correlate_capacity(sample, initial, raised, {**restored, "class": "restarted"}, trial)
        is None
    )
    assert correlate_capacity(sample, initial, raised, restored, Trial(6, "upload", 1)) is None


def test_release_rejects_dirty_before_consulting_remote(tmp_path, monkeypatch, capsys):
    from automation.reporting import cli

    local = tmp_path / "artifacts"
    local.mkdir()
    evidence = evidence_run(local)
    monkeypatch.setattr(cli, "ROOT", tmp_path)
    monkeypatch.setattr(cli, "current_native_review", lambda *_: pytest.fail("no remote lookup"))
    assert cli.release([evidence.name]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == results.BLOCKED


def test_release_preserves_actual_quality_failure(monkeypatch, capsys):
    from datetime import UTC, datetime

    from automation.reporting import cli

    identity = {
        "dirty": False,
        "commit": "a" * 40,
        "configuration_hash": "b" * 64,
        "dependency_lock_hash": "c" * 64,
    }
    record = {
        **identity,
        "finished": datetime.now(UTC).isoformat(),
        "mode": "static",
        "profile": "smoke",
        "images": {},
    }
    report = {"status": results.FAIL, "suites": [{"id": "lint", "status": results.FAIL}]}
    monkeypatch.setattr(validation, "fingerprint", lambda: identity)
    monkeypatch.setattr(manifest, "open_run", lambda _, run_id: run_id)
    monkeypatch.setattr(manifest, "verify", lambda _: (record, report))
    monkeypatch.setattr(cli, "current_native_review", lambda _: False)

    assert cli.release(["failed-static"]) == 1
    decision = json.loads(capsys.readouterr().out)
    assert decision["status"] == decision["quality"] == results.FAIL
    assert "recorded codebase quality check failed" in decision["blockers"]


def test_scale_seed_contract_checks_exact_canonical_and_temporary_accounts(monkeypatch):
    from types import SimpleNamespace

    from automation.scale import ScaleSeedDatabase

    seed = ScaleSeedDatabase(SimpleNamespace(execute=None, row=None), ["SUB-101"])
    expected = "\n".join(("t", *(f"SUB-{n:03}" for n in range(1, 7)), "SUB-101"))
    monkeypatch.setattr(seed, "psql", lambda _: expected)
    assert seed.seed_ready()
    monkeypatch.setattr(seed, "psql", lambda _: expected + "\nSUB-102")
    assert not seed.seed_ready()


def test_process_crash_overrides_a_passing_junit(tmp_path, monkeypatch):
    root = evidence_run(tmp_path)

    def crash(argv, *_):
        junit = next(arg.split("=", 1)[1] for arg in argv if arg.startswith("--junitxml="))
        atomic_bytes(type(root)(junit), xml())
        return -11, b"fixture crash", ""

    monkeypatch.setattr(validation, "execute", crash)
    row, paths, _ = validation.run_suite(
        validation.pytest_suite("fixture", ("tests/unit",)),
        root,
        "smoke",
        root.name,
        False,
        {},
    )
    assert row["status"] == results.FAIL and row["exit"] == -11
    assert "junit-fixture.xml" in paths


def test_failed_readiness_does_not_launch_runtime(tmp_path, monkeypatch):
    execute = []

    def probe(argv, _env, _limit):
        execute.append(argv)
        return 1, b"BLOCKED /dev/ppp: missing device\n", ""

    monkeypatch.setattr(validation, "execute", probe)
    (tmp_path / "private").mkdir(mode=0o700)
    observed, file = validation.preflight("full", {}, tmp_path)
    assert observed["status"] == results.BLOCKED and observed["exit"] == 1
    assert observed["reason"] == "/dev/ppp"
    assert file == "private/preflight.log" and len(execute) == 1 and "--probe" not in execute[0]


def test_sigterm_supervisor_reaps_group(tmp_path):
    import signal
    import subprocess
    import time

    flag = tmp_path / "ready"
    program = (
        "from automation import validation as a; import sys; "
        "a.install_signal_handler(); "
        "status, out, reason = a.execute((sys.executable, '-c', sys.argv[2], sys.argv[1]), {}, 12); "
        "print(status, reason, flush=True)"
    )
    worker = "import sys,time; from pathlib import Path; Path(sys.argv[1]).touch(); time.sleep(10)"
    with subprocess.Popen(
        [sys.executable, "-c", program, str(flag), worker],
        stdout=subprocess.PIPE,
        text=True,
    ) as supervisor:
        try:
            deadline = time.monotonic() + 5
            while not flag.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            assert flag.exists()
            supervisor.send_signal(signal.SIGTERM)
            outcome, _ = supervisor.communicate(timeout=7)
            assert outcome.strip() == "-15 interrupted"
        finally:
            if supervisor.poll() is None:
                supervisor.kill()
                supervisor.wait(timeout=3)
