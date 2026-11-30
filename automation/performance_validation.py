"""Measure elevated-rate subscriber headroom through existing audited CoA and QoS."""

import os
from dataclasses import asdict, replace
from time import monotonic

from automation.lifecycle import lab_lock
from automation.pppoe import poll
from automation.qos import ERRORS
from automation.throughput import SESSION_KEYS, plan_record, temporary_plan

NEXT = {"basic": "standard", "standard": "premium"}
IDENTITY = tuple(key for key in SESSION_KEYS if key not in {"profile", "policy_revision"})


def correlate_capacity(measurement, before, elevated, restored, trial):
    """Never promote a transit, different session, or contended measurement."""
    observed = measurement["session"]
    if (
        not all(before[k] == elevated[k] == restored[k] == observed[k] for k in IDENTITY)
        or (observed["profile"], observed["policy_revision"])
        != (elevated["profile"], elevated["policy_revision"])
        or any(
            measurement["trial"][k] != getattr(trial, k)
            for k in ("family", "direction", "protocol", "streams")
        )
        or measurement["exit"] != 0
        or not measurement["cpu"]
        or measurement["tc"].get("classifier") != "u32/all"
        or restored["profile"] != before["profile"]
        or elevated[f"{trial.direction}_kbps"] <= before[f"{trial.direction}_kbps"]
        or any(
            row["throttled_usec"] > 250_000
            or row["memory_pressure_events"]
            or row["quota"] is not None
            and row["cores"] >= 0.95 * row["quota"] / row["period"]
            for row in measurement["cpu"].values()
        )
    ):
        return None
    return {
        **measurement,
        "scope": "subscriber",
        "method": "owned-elevated-coa",
        "session": {key: restored[key] for key in SESSION_KEYS},
        "trial": asdict(trial),
        "capacity_policy": {
            "profile": elevated["profile"],
            "revision": elevated["policy_revision"],
            "restore_revision": restored["policy_revision"],
        },
    }


def scoped_evidence(bench, subscriber, profile=None):
    with lab_lock(wait=8):
        bench.verify()
        witness = bench.subscriber_evidence(subscriber)
    if profile is None or witness["profile"] == profile:
        return witness
    return None


def subscriber_capacity(bench, subscriber, trial):
    """Only the isolated Stage 11 harness can request the temporary elevation."""
    marker = os.getenv("ISP_VALIDATION_RUN")
    if not marker or bench.info.get("validation_run") != marker:
        return None
    before = scoped_evidence(bench, subscriber)
    start = monotonic()
    target = NEXT.get(before["profile"])
    intent = bench.path / "stage08-plan.json"
    if not target or (intent.exists() and plan_record(bench.path)["state"] != "complete"):
        return None

    def verify(profile):
        try:
            return scoped_evidence(bench, subscriber, profile)
        except ERRORS:
            return None

    acquired = None
    with temporary_plan(bench, subscriber, target) as change:
        runtime = change.get("runtime", "")
        if isinstance(runtime, str) and runtime.startswith("CoA-ACK;"):
            elevated = poll(lambda: verify(target), "elevated same-session QoS", 20)
            if all(before[key] == elevated[key] for key in IDENTITY):
                cap_trial = trial
                if trial.protocol == "udp":
                    cap_trial = replace(
                        trial, offered_bps=int(elevated[f"{trial.direction}_kbps"] * 1100)
                    )
                (row,) = bench.measure(subscriber, (cap_trial,))
                acquired = row, elevated
    restored = scoped_evidence(bench, subscriber, before["profile"])
    if not restored or acquired is None or monotonic() - start > 180:
        return None
    result = correlate_capacity(acquired[0], before, acquired[1], restored, trial)
    if result is not None:
        from automation.nat_events import atomic_json
        from automation.stage02 import ROOT

        # This normalized baseline and its indexed raw sample remain private.
        if bench.output.is_relative_to(ROOT / "artifacts"):
            atomic_json(bench.output / (result["raw"].replace(".raw.", ".capacity.")), result)
    return result
