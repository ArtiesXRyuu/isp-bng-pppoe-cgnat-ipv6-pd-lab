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


def test_log_clock_jumps_do_not_prune_on_the_next_cycle(tmp_path):
    store = log.Store(tmp_path / "ops")
    store.append([event()], OBSERVED, clock={"boot": "a", "mono": 10})
    jumped = OBSERVED + 45 * 86400
    store.append([], jumped, clock={"boot": "a", "mono": 11})
    store.append([], jumped + 1, clock={"boot": "a", "mono": 12})
    store.append([], OBSERVED - 2, clock={"boot": "a", "mono": 13})
    assert store.load(store.segments()[0]) == [event()]


def test_rotation_survives_enospc_before_publish_and_committed_pending_file(tmp_path, monkeypatch):
    import errno

    monkeypatch.setattr(log, "SEGMENTS", 1)
    monkeypatch.setattr(log, "SEGMENT_BYTES", 850)
    store = log.Store(tmp_path / "ops")
    store.append([event()], OBSERVED)
    real_write = log.atomic_bytes

    def fail(path, content):
        if path.name.endswith(".pending"):
            raise OSError(errno.ENOSPC, "fixture")
        real_write(path, content)

    monkeypatch.setattr(log, "atomic_bytes", fail)
    with pytest.raises(OSError):
        store.append([event(OBSERVED + 1)], OBSERVED + 1)
    assert store.load(store.segments()[0]) == [event()]
    real_write(
        store.path / ".ops-000000000002.jsonl.pending", log.Store.encode([event(OBSERVED + 1)])
    )
    assert store.append([event(OBSERVED + 1)], OBSERVED + 2)["committed"] == 0
    assert store.load(store.segments()[0]) == [event(OBSERVED + 1)]


@pytest.mark.parametrize("fault", ["hardlink", "symlink", "oversize", "partial", "mode"])
def test_bad_storage_is_rejected_without_deleting_existing_evidence(tmp_path, fault):
    store = log.Store(tmp_path / "ops")
    store.append([event()], OBSERVED)
    segment = store.path / "ops-000000000002.jsonl"
    original = store.segments()[0]
    if fault == "hardlink":
        import os

        os.link(original, segment)
    elif fault == "symlink":
        segment.symlink_to(original)
    else:
        segment.touch(mode=0o600)
        segment.write_bytes(b"x" * (log.SEGMENT_BYTES + 1) if fault == "oversize" else b"{}")
        if fault == "mode":
            segment.chmod(0o644)
    with pytest.raises((OSError, ValueError)):
        store.append([], OBSERVED + 20)
    assert original.exists()
