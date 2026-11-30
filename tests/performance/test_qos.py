"""Explicitly opt-in R04/R05 measurements on the existing Stage 08 deployment."""

import json
import os
import subprocess
import sys
from contextlib import ExitStack

import pytest

from automation.lifecycle import STATE_ROOT, docker_endpoint, lab_lock
from automation.nat_events import atomic_json
from automation.pppoe import poll
from automation.qos import ERRORS, inspect
from automation.throughput import (
    Trial,
    owned_bench,
    policy_revision,
    reserve,
    summarize,
    temporary_plan,
)

PROFILE = os.getenv("ISP_QOS_PROFILE")
CAPACITY = os.getenv("ISP_QOS_CAPACITY") == "1"
SUBSCRIBER_CAPACITY = os.getenv("ISP_QOS_SUBSCRIBER_CAPACITY") == "1"
pytestmark = pytest.mark.skipif(PROFILE is None, reason="explicit owned Stage 08 opt-in required")


@pytest.fixture(scope="module")
def bench(tmp_path_factory):
    assert os.geteuid() == 0
    docker_endpoint()
    from automation.validation import runtime_scope

    owner = os.getenv("ISP_VALIDATION_RUN")
    path = STATE_ROOT / PROFILE

    def action(*args):
        subprocess.run(
            [sys.executable, "-m", "automation.lifecycle", *args, "--profile", PROFILE, "--apply"],
            check=True,
            timeout=340,
            stdout=subprocess.DEVNULL,
        )

    try:
        if owner:
            assert not path.exists()
            action("deploy", "--bgp")
            for name in ("configure-aaa", "configure-cgnat", "configure-ipv6", "configure-bgp"):
                action(name)
            flags = ("--full-fixture",) if PROFILE == "full" else ()
            action("configure-pppoe", "--aaa", "--connect-all", *flags)
        with ExitStack() as stack:
            with lab_lock(wait=8):
                runtime = owned_bench(PROFILE, tmp_path_factory.mktemp("stage08-qos"))
                stack.enter_context(reserve(runtime.path))
            assert runtime.bgp.status()["ready"]
            if owner:
                poll(
                    lambda: runtime.ipv6.status(runtime.fixture)["ready"],
                    "owned dual-stack PD",
                    150,
                )
            yield runtime
    finally:
        if owner and (scope := runtime_scope(path, owner)):
            action("destroy", "--instance", scope["instance"])


def select(bench, profile):
    active = [
        sub
        for sub in bench.fixture.book["subscribers"]
        if bench.aaa.db.subscriber_state(sub) == "active"
    ]
    assert active
    return next(
        (sub for sub in active if bench.aaa.db.subscriber(sub)["profile"] == profile), active[0]
    )


def ready(bench, sub, plan):
    def observed():
        try:
            with lab_lock(wait=8):
                row = inspect(bench.fixture, sub, bench.info["instance"])
                policy = policy_revision(bench.aaa.db, sub)
            return (
                {**row, "policy_revision": policy["revision"]}
                if (row["profile"] == policy["profile"] == plan)
                else None
            )
        except ERRORS:
            return None

    return poll(observed, "SQL, NAS and shared dual-stack tc state", 20)


def evaluate(bench, sub, trials, baseline):
    if SUBSCRIBER_CAPACITY and len(trials) == 1:
        from automation.performance_validation import subscriber_capacity

        baseline = subscriber_capacity(bench, sub, trials[0])
    repetitions = [bench.measure(sub, trials) for _ in range(3)]
    return summarize(repetitions, baseline)


@pytest.mark.parametrize("profile", ["basic", "standard", "premium"])
def test_r04_rate_matrix_and_aggregate_qos(bench, profile):
    sub = select(bench, profile)
    original = bench.aaa.db.subscriber(sub)["profile"]
    report = {}
    with temporary_plan(bench, sub, profile) as applied:
        try:
            row = ready(bench, sub, profile)
        except ERRORS:
            bench.reconnect(sub)
            row = ready(bench, sub, profile)
            report["plan_application"] = {"mode": "reconnect", "subscriberctl": applied}
        for direction in ("upload", "download"):
            rate = row[f"{direction}_kbps"] * 1000
            baselines = {
                (family, streams): bench.capacity(family, direction, streams) if CAPACITY else None
                for family in (4, 6)
                for streams in (1, 4)
            }
            for (family, streams), baseline in baselines.items():
                key = f"{direction}-v{family}-tcp-{streams}"
                report[key] = evaluate(bench, sub, (Trial(family, direction, streams),), baseline)
            for family in (4, 6):
                trial = Trial(family, direction, 1, "udp", int(1.10 * rate))
                report[f"{direction}-v{family}-udp"] = evaluate(
                    bench,
                    sub,
                    (trial,),
                    baselines[family, 1],
                )
            dual = tuple(Trial(family, direction, 1, "udp", int(0.8 * rate)) for family in (4, 6))
            baseline = (
                min((baselines[family, 1] for family in (4, 6)), key=lambda x: x["receiver_bps"])
                if CAPACITY
                else None
            )
            report[f"{direction}-dual-udp"] = evaluate(bench, sub, dual, baseline)
            atomic_json(bench.output / f"r04-{profile}.json", report)
    ready(bench, sub, original)
    scenarios = [row for row in report.values() if "status" in row]
    assert len(scenarios) == 14 and all(row["status"] != "FAIL" for row in scenarios), report
    if any(row["status"] != "PASS" for row in scenarios):
        pytest.skip("R04 INCONCLUSIVE: capacity or measurement evidence is insufficient")


def identity(row):
    return row["class"], row["sid"], row["ifindex"]


def measure_profile(bench, subscriber, trials, snapshot):
    results = []
    for trial in trials:
        baseline = None
        if SUBSCRIBER_CAPACITY:
            from automation.performance_validation import scoped_evidence, subscriber_capacity

            baseline = subscriber_capacity(bench, subscriber, trial)
            measured_policy = scoped_evidence(bench, subscriber)
            assert identity(measured_policy) == identity(snapshot)
            assert measured_policy["profile"] == snapshot["profile"]
        else:
            measured_policy = snapshot
        repetitions = [bench.measure(subscriber, (trial,)) for _ in range(3)]
        assert all(identity(group[0]["session"]) == identity(snapshot) for group in repetitions)
        assert all(group[0]["session"]["profile"] == snapshot["profile"] for group in repetitions)
        assert all(
            group[0]["session"]["policy_revision"] == measured_policy["policy_revision"]
            for group in repetitions
        )
        verdict = summarize(repetitions, baseline)
        results.append({"trial": repetitions[0][0]["trial"], **verdict})
    return results


def test_r05_coa_changes_both_directions_and_restores(bench):
    sub = select(bench, "basic")
    original = bench.aaa.db.subscriber(sub)["profile"]
    if original != "basic":
        pytest.skip("R05 requires an active subscriber provisioned on Basic")
    report = {}
    try:
        with temporary_plan(bench, sub, "basic"):
            try:
                before = ready(bench, sub, "basic")
            except ERRORS:
                bench.reconnect(sub)
                before = ready(bench, sub, "basic")
                report["starting_profile_mode"] = "reconnect"
            trials = [
                Trial(family, direction, 1)
                for family in (4, 6)
                for direction in ("download", "upload")
            ]
            report["basic"] = measure_profile(bench, sub, trials, before)
            with temporary_plan(bench, sub, "standard") as during:
                report["upgrade"] = during
                verdict = during.get("runtime", "")
                if isinstance(verdict, str) and verdict.startswith("CoA-ACK;"):
                    changed = ready(bench, sub, "standard")
                    assert identity(changed) == identity(before)
                    report["upgrade_mode"] = "verified CoA"
                else:
                    report["upgrade_mode"] = "reconnect required"
                    bench.reconnect(sub)
                    changed = ready(bench, sub, "standard")
                    assert changed["class"] != before["class"]
                assert changed["policy_revision"] == during["sql"]["revision"]
                report["standard"] = measure_profile(bench, sub, trials, changed)
            restored = ready(bench, sub, "basic")
            assert (
                restored["policy_revision"] == report["upgrade"]["restoration"]["sql"]["revision"]
            )
            report["restore_mode"] = (
                "same session" if identity(restored) == identity(changed) else "new session"
            )
            report["restored_basic"] = measure_profile(bench, sub, trials, restored)
            assert restored["tc"]["classifier"] == "u32/all"
            verdicts = report["basic"] + report["standard"] + report["restored_basic"]
            assert all(row["status"] != "FAIL" for row in verdicts), verdicts
            revert = report["upgrade"].get("restoration", {}).get("runtime", "")
            assert isinstance(revert, str)
            if (
                report["upgrade_mode"] != "verified CoA"
                or report["restore_mode"] != "same session"
                or not revert.startswith("CoA-ACK;")
            ):
                pytest.fail(
                    "R05 requires authenticated in-session CoA both ways. Evidence retained."
                )
    finally:
        atomic_json(bench.output / "r05.json", report)
        assert bench.aaa.db.subscriber(sub)["profile"] == original
        ready(bench, sub, original)
    print(json.dumps({"evidence": "r05.json"}))
    if any(row["status"] != "PASS" for row in verdicts):
        pytest.skip("R05 INCONCLUSIVE: qualifying subscriber-path capacity is incomplete")
