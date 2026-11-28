import json
import subprocess
from types import SimpleNamespace

import pytest

from automation import throughput
from automation.runtime import LabError
from automation.throughput import Trial, classify, parse_measurement


def payload():
    report = {"seconds": 25, "bits_per_second": 24_000_000, "bytes": 75000000}
    return {
        "start": {
            "test_start": {
                "protocol": "TCP",
                "reverse": 1,
                "num_streams": 4,
                "duration": 25,
                "omit": 3,
            },
            "connected": [{"remote_host": "::1"}],
            "version": "iperf 3.18",
            "connecting_to": {"host": "::1", "port": 5201},
        },
        "end": {
            "sum_sent": {**report, "retransmits": 2, "bits_per_second": 25_000_000},
            "sum_received": report,
            "cpu_utilization_percent": {
                "host_total": 5.1,
                "remote_total": 8.2,
            },
        },
        "intervals": [{}, {}],
    }


def test_primary_goodput_is_receiver_and_reverse_is_download():
    trial = Trial(6, "download", 4)
    result = parse_measurement(json.dumps(payload()), trial)
    assert result["receiver_bps"] == 24_000_000
    assert result["sender_bps"] == 25_000_000 and result["retransmissions"] == 2
    with pytest.raises(ValueError):
        parse_measurement(json.dumps(payload()), Trial(4, "download", 4))
    with pytest.raises(ValueError):
        parse_measurement(json.dumps(payload()), Trial(6, "upload", 4))


@pytest.mark.parametrize("bad", [25_000_000, "NaN", None, -10])
def test_invalid_or_incomplete_output_does_not_supply_evidence(bad):
    record = payload()
    if bad == 25_000_000:
        record["end"]["sum_received"]["seconds"] = 3
    else:
        record["end"]["sum_received"]["bits_per_second"] = bad
    with pytest.raises(ValueError):
        parse_measurement(json.dumps(record), Trial(6, "download", 4))


@pytest.mark.parametrize(
    ("values", "capacity", "enforced", "measured", "blocked", "state"),
    [
        ([97, 100, 103], 120, True, True, False, "PASS"),
        ([97, 100, 103], 118, True, True, False, "INCONCLUSIVE"),
        ([97, 100, 103], None, True, True, False, "INCONCLUSIVE"),
        ([70, 100, 103], 120, True, True, False, "FAIL"),
        ([97, 100, 118], None, True, True, False, "FAIL"),
        ([97, 100, 103], 120, False, True, False, "FAIL"),
        ([97, 100, 103], 120, True, False, False, "INCONCLUSIVE"),
        ([], None, False, False, True, "BLOCKED"),
    ],
)
def test_capacity_and_runtime_classification(values, capacity, enforced, measured, blocked, state):
    assert (
        classify(values, 100, capacity, enforced=enforced, measured=measured, blocked=blocked)[
            "status"
        ]
        == state
    )


def test_reservation_prevents_destroy_without_holding_global_lock(tmp_path):
    with throughput.reserve(tmp_path):
        with pytest.raises(LabError, match="active Stage 08"):
            throughput.mutation_available(tmp_path)
    throughput.mutation_available(tmp_path)


def test_timeout_records_failure(tmp_path):
    bench = throughput.Bench.__new__(throughput.Bench)
    bench.output, bench.rows = tmp_path, {"host": {}}

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[1], kwargs["timeout"])

    bench.execute = timeout
    with pytest.raises(LabError, match="timed out"):
        bench.run_raw("host", "::1", 5201, Trial(6, "upload", 1))
    (record,) = tmp_path.glob("*.failure.json")
    assert json.loads(record.read_text())["status"] == "timeout"


def test_profile_restored_even_if_plan_test_fails(monkeypatch, tmp_path):
    context = {"profile": "basic", "revision": "current"}
    restored = []
    bench = SimpleNamespace(
        profile="smoke",
        path=tmp_path,
        output=tmp_path,
        info={"instance": "test"},
        aaa=SimpleNamespace(db=None),
        bgp=SimpleNamespace(state=lambda: {"identity": "deployment"}),
        restore_plan=lambda user, plan: restored.append((user, plan)),
    )
    calls = []

    def change(profile, user, plan, *, operation, restoring=False):
        assert throughput.plan_record(tmp_path)["state"] == "pending"
        assert throughput.plan_record(tmp_path)["operation"] == operation
        calls.append((profile, user, plan, restoring))
        context["profile"] = plan
        return {"sql": context.copy(), "runtime": "CoA-ACK; verified"}

    monkeypatch.setattr(throughput, "change_plan", change)
    monkeypatch.setattr(throughput, "policy_revision", lambda db, sub: context.copy())
    with pytest.raises(RuntimeError):
        with throughput.temporary_plan(bench, "SUB-001", "standard") as applied:
            raise RuntimeError("failed test")
    assert calls == [("smoke", "SUB-001", "standard", False), ("smoke", "SUB-001", "basic", True)]
    assert restored == [("SUB-001", "basic")]
    assert applied["restoration"]["sql"]["profile"] == "basic"
    assert throughput.plan_record(tmp_path)["state"] == "complete"


def test_summary_rejects_session_replacement_and_wrong_capacity():
    trial = {
        "family": 6,
        "direction": "download",
        "streams": 1,
        "offered_bps": None,
        "protocol": "tcp",
    }
    result = {
        "instance": "test",
        "generation": "g",
        "session": {"class": "first"},
        "trial": trial,
        "target_bps": 25_000_000,
        "receiver_bps": 24_000_000,
        "raw": "trial.raw.json",
        "exit": 0,
        "cpu": {"bng": {"cores": 0.1, "quota": 100000, "period": 100000, "throttled_usec": 0}},
    }
    baseline = {
        "instance": "test",
        "trial": trial,
        "receiver_bps": 32_000_000,
        "scope": "subscriber",
        "session": result["session"],
        "generation": "g",
    }
    assert throughput.summarize([[result]] * 3, baseline)["status"] == "PASS"
    with pytest.raises(LabError, match="session"):
        throughput.summarize(
            [[result], [result], [{**result, "session": {"class": "second"}}]], baseline
        )
    with pytest.raises(LabError, match="different lab"):
        throughput.summarize([[result]] * 3, {**baseline, "instance": "different"})


def test_summary_checks_cpu_capacity_pressure():
    trial = {"family": 4, "direction": "upload", "streams": 1, "offered_bps": None}
    row = {
        "instance": "test",
        "generation": "g",
        "session": {"class": "first"},
        "trial": trial,
        "target_bps": 5_000_000,
        "receiver_bps": 4_700_000,
        "raw": "trial.raw.json",
        "exit": 0,
        "cpu": {"bng": {"cores": 0.96, "quota": 100000, "period": 100000, "throttled_usec": 0}},
    }
    baseline = {"instance": "test", "trial": trial, "receiver_bps": 7_000_000}
    assert throughput.summarize([[row]] * 3, baseline)["status"] == "INCONCLUSIVE"


@pytest.mark.parametrize("delay", [0.05, 10, 27])
def test_dual_stack_rates_require_receiver_overlap(delay):
    def row(start):
        return {
            "receiver_intervals": [[second, second + 1, 1_000_000] for second in range(25)],
            "seconds": 25,
            "earliest_measurement_start": start,
            "latest_measurement_start": start + 0.02,
            "measured_interval_start": [start, start + 0.02],
            "measured_interval_end": [start + 25, start + 25.02],
        }

    result = throughput.shared_goodput([row(10), row(10 + delay)])
    if delay > 5:
        assert result is None
    else:
        assert 24 <= result["seconds"] <= 25
        assert result["lower_bps"] <= 16_000_000 <= result["upper_bps"]


@pytest.mark.parametrize("fault", ["duplicate", "missing", "ended", "sender"])
def test_measured_iperf_intervals_reject_invalid_sequences(fault):
    samples = [
        {"sum": {"start": i, "end": i + 1, "bytes": 10, "omitted": False, "sender": False}}
        for i in range(3)
    ]
    if fault == "duplicate":
        samples.append(samples[-1])
    elif fault == "missing":
        samples.pop(1)
    elif fault == "ended":
        samples[1]["sum"]["end"] = 1
    elif fault == "sender":
        samples[1]["sum"]["sender"] = True
    with pytest.raises(LabError):
        throughput.intervals({"intervals": samples}, sender=False, omitted=0)


def test_plan_reservation_survives_process_lock_release(tmp_path):
    record = tmp_path / "stage08-plan.json"
    record.write_text('{"state":"pending"}')
    with pytest.raises(LabError, match="recovery is pending"):
        with throughput.reserve(tmp_path):
            pass
    with throughput.reserve(tmp_path, recovery=True):
        with pytest.raises(LabError, match="active Stage 08"):
            throughput.mutation_available(tmp_path)


def test_counter_integrity_rejects_unrelated_or_reset_workloads():
    row = {
        "sender_bytes": 2_000_000,
        "sender_intervals": [[0, 1, 2_000_000]],
        "sender_warmup_bytes": 0,
        "lost_packets": 0,
    }
    trial = Trial(4, "upload", 1, "udp", 16_000_000)
    with pytest.raises(LabError, match="counters"):
        throughput.correlate_counters(
            [row],
            [trial],
            {
                "upstream": {"bytes": 10, "packets": 2, "drops": 0},
            },
        )
    with pytest.raises(LabError, match="reset"):
        throughput.tc_delta(
            {"tc": {"upstream": {"bytes": 500}, "downstream": {"bytes": 500}}},
            {"tc": {"upstream": {"bytes": 10}, "downstream": {"bytes": 10}}},
        )
