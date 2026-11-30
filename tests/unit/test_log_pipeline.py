import json
from datetime import UTC, datetime, timedelta

import pytest
from jsonschema import ValidationError

from automation import log_pipeline as log

OBSERVED = datetime(2026, 1, 1, tzinfo=UTC).timestamp()


def event(timestamp=OBSERVED, *, kind="gap", source="nat", event_at=None):
    return log.event(
        scope="1" * 32,
        config="a" * 64,
        mapping="b" * 64,
        node="cgn-01",
        source=source,
        kind=kind,
        observed=timestamp,
        event_at=event_at,
    )


def test_schema_privacy_and_actual_timestamp_distinction():
    time = OBSERVED - 2
    item = event(event_at=time)
    assert item["event_time"] < item["observed_time"] and item["quality"] == "incomplete"
    assert item["mapping_sha256"] == "b" * 64
    assert event()["event_time"] is None
    assert item["event_id"] == event(OBSERVED + 1, event_at=time)["event_id"]
    with pytest.raises(ValidationError):
        log.validator().validate({**item, "radius_class": "private"})


def test_rotation_deduplication_and_crash_recovery(tmp_path, monkeypatch):
    monkeypatch.setattr(log, "SEGMENT_BYTES", 850)
    monkeypatch.setattr(log, "SEGMENTS", 2)
    store = log.Store(tmp_path / "ops")
    history = [event(OBSERVED + offset) for offset in range(5)]
    store.append(history[:4], OBSERVED + 4)
    (store.path / "checkpoint.json").unlink()
    counts = store.append(history[3:], OBSERVED + 5)
    assert counts == {"committed": 1, "duplicates_or_expired": 1}
    assert len(store.segments()) == 2
    assert all(path.stat().st_mode & 0o777 == 0o600 for path in store.segments())
    assert json.loads((store.path / "checkpoint.json").read_text())["serial"] == 5


def test_age_expiration_retains_out_of_order_observation_and_never_touches_private_evidence(
    tmp_path,
):
    evidence = tmp_path / "private"
    evidence.write_text("original")
    store = log.Store(tmp_path / "ops")
    store.append([event(OBSERVED + 50), event(OBSERVED + 1)], OBSERVED + 50)
    cutoff = OBSERVED + timedelta(days=7).total_seconds() + 10
    store.append([], cutoff)
    assert store.load(store.segments()[0]) == [event(OBSERVED + 50)]
    assert evidence.read_text() == "original"


def test_disk_error_classification():
    import errno

    assert log.failure_category(OSError(errno.ENOSPC, "hidden")) == "storage-exhausted"
    assert log.failure_category(ValueError("secret")) == "invalid-record"
