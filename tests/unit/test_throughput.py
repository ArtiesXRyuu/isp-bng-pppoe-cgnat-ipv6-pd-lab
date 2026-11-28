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


def test_profile_restored_even_if_plan_test_fails(monkeypatch):
    context = {"profile": "basic"}
    bench = SimpleNamespace(
        profile="smoke",
        aaa=SimpleNamespace(db=SimpleNamespace(subscriber=lambda user: context.copy())),
    )
    calls = []

    def change(profile, user, plan):
        calls.append((profile, user, plan))
        context["profile"] = plan

    monkeypatch.setattr(throughput, "change_plan", change)
    with pytest.raises(RuntimeError):
        with throughput.temporary_plan(bench, "SUB-001", "standard"):
            raise RuntimeError("failed test")
    assert calls == [("smoke", "SUB-001", "standard"), ("smoke", "SUB-001", "basic")]
