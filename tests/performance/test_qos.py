"""Explicitly opt-in R04/R05 measurements on the existing Stage 08 deployment."""

import json
import os
from contextlib import ExitStack

import pytest

from automation.lifecycle import docker_endpoint, lab_lock
from automation.nat_events import atomic_json
from automation.pppoe import poll
from automation.qos import ERRORS, inspect
from automation.throughput import Trial, classify, owned_bench, reserve, temporary_plan

PROFILE = os.getenv("ISP_QOS_PROFILE")
CAPACITY = os.getenv("ISP_QOS_CAPACITY") == "1"
pytestmark = pytest.mark.skipif(PROFILE is None, reason="explicit owned Stage 08 opt-in required")


@pytest.fixture(scope="module")
def bench(tmp_path_factory):
    assert os.geteuid() == 0
    docker_endpoint()
    with ExitStack() as stack:
        with lab_lock(wait=8):
            runtime = owned_bench(PROFILE, tmp_path_factory.mktemp("stage08-qos"))
            stack.enter_context(reserve(runtime.path))
        assert runtime.bgp.status()["ready"]
        yield runtime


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
            return row if row["profile"] == plan else None
        except ERRORS:
            return None

    return poll(observed, "SQL, NAS and shared dual-stack tc state", 20)


def evaluate(bench, sub, trials, baseline):
    results = [bench.measure(sub, trials) for _ in range(3)]
    target = results[0][0]["target_bps"]
    assert all(one["target_bps"] == target for pair in results for one in pair)
    assert all(one["session"] == results[0][0]["session"] for pair in results for one in pair)
    value = classify(
        [sum(one["receiver_bps"] for one in pair) for pair in results],
        target,
        baseline["receiver_bps"] if baseline else None,
        enforced=True,
        measured=True,
        contended=any(
            cpu["throttled_usec"] > 250_000
            for pair in results
            for one in pair
            for cpu in one["cpu"].values()
        ),
    )
    return {
        **value,
        "raw": [[one["raw"] for one in pair] for pair in results],
        "offered_bps": [trial.offered_bps for trial in trials],
    }


@pytest.mark.parametrize("profile", ["basic", "standard", "premium"])
def test_r04_rate_matrix_and_aggregate_qos(bench, profile):
    sub = select(bench, profile)
    original = bench.aaa.db.subscriber(sub)["profile"]
    report = {}
    with temporary_plan(bench, sub, profile, restore=bench.restore_plan) as applied:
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


def test_r05_coa_changes_both_directions_and_restores(bench):
    sub = select(bench, "basic")
    original = bench.aaa.db.subscriber(sub)["profile"]
    report = {}
    try:
        with temporary_plan(bench, sub, "basic", restore=bench.restore_plan):
            before = ready(bench, sub, "basic")
            trials = [
                Trial(family, direction, 1)
                for family in (4, 6)
                for direction in ("download", "upload")
            ]
            report["basic"] = [bench.measure(sub, (trial,))[0] for trial in trials]
            with temporary_plan(bench, sub, "standard", restore=bench.restore_plan) as during:
                report["upgrade"] = during
                verdict = during.get("runtime", "")
                assert isinstance(verdict, str) and verdict.startswith("CoA-ACK;"), verdict
                changed = ready(bench, sub, "standard")
                assert (changed["class"], changed["sid"], changed["ifindex"]) == (
                    before["class"],
                    before["sid"],
                    before["ifindex"],
                )
                report["standard"] = [bench.measure(sub, (trial,))[0] for trial in trials]
            restored = ready(bench, sub, "basic")
            report["restored_basic"] = [bench.measure(sub, (trial,))[0] for trial in trials]
            assert (
                restored["class"] == before["class"] and restored["tc"]["classifier"] == "u32/all"
            )
            for low, high, back in zip(
                report["basic"], report["standard"], report["restored_basic"], strict=True
            ):
                assert high["receiver_bps"] > low["receiver_bps"]
                assert back["receiver_bps"] < high["receiver_bps"]
    finally:
        atomic_json(bench.output / "r05.json", report)
        assert bench.aaa.db.subscriber(sub)["profile"] == original
        ready(bench, sub, original)
    print(json.dumps({"evidence": "r05.json"}))
