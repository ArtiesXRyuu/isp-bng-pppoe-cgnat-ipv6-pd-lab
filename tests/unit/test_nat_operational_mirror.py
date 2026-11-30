import hashlib
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from automation import log_pipeline
from automation.nat_events import atomic_json, segment_name
from automation.observability import retained_nat_gaps

STAMP = datetime(2026, 1, 1, tzinfo=UTC)
RUN = "b" * 32
GEN = "c" * 32
DIGEST = "a" * 64


def fixture(tmp_path, serials):
    manifest = []
    for seq, count in serials:
        path = tmp_path / segment_name(seq)
        records = [
            {
                "type": "GAP",
                "integrity": "incomplete",
                "segment": seq,
                "offset": offset + 1,
                "deployment": RUN,
                "deployment_generation": GEN,
                "mapping_sha256": DIGEST,
                "observed_utc": STAMP.isoformat(),
                "raw_account": "MUST-NOT-LEAVE-PRIVATE-STORE",
            }
            for offset in range(count)
        ]
        body = log_pipeline.Store.encode(records)
        log_pipeline.atomic_bytes(path, body)
        manifest.append(
            {"serial": seq, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
        )
    atomic_json(
        tmp_path / "segments.json",
        {"version": 1, "last_serial": manifest[-1]["serial"], "segments": manifest},
    )
    cgn = SimpleNamespace(
        evidence_dir=tmp_path, generation=GEN, mapping=SimpleNamespace(digest=DIGEST)
    )
    cgn.configured = lambda: cgn
    return SimpleNamespace(instance=RUN, cgn=cgn)


def test_mirror_resume_across_segments_and_identical_timestamps(tmp_path):
    values = fixture(tmp_path, [(1, 80), (2, 90), (3, 2)])
    first, cursor, complete = retained_nat_gaps(values, STAMP.timestamp(), DIGEST, None)
    assert (len(first), cursor["serial"], cursor["offset"], complete) == (128, 2, 48, False)
    second, recovered, complete = retained_nat_gaps(values, STAMP.timestamp(), DIGEST, cursor)
    assert (len(second), recovered["serial"], complete) == (44, 3, True)
    assert len({row["event_id"] for row in first + second}) == 172
    assert b"MUST-NOT-LEAVE" not in log_pipeline.Store.encode(first + second)
    assert retained_nat_gaps(values, STAMP.timestamp(), DIGEST, recovered)[0] == []


def test_mirror_reports_retention_gap_and_rejects_mutated_anchor(tmp_path):
    values = fixture(tmp_path, [(3, 2), (4, 3)])
    records, cursor, complete = retained_nat_gaps(values, STAMP.timestamp(), DIGEST, None)
    assert records[0]["event_type"] == "mirror-discontinuity"
    assert cursor["gap"] and not complete
    with pytest.raises(ValueError, match="anchor"):
        retained_nat_gaps(values, STAMP.timestamp(), DIGEST, {**cursor, "digest": "d" * 64})
    wanted = tmp_path / segment_name(4)
    wanted.write_bytes(b"corrupt")
    with pytest.raises(ValueError, match="invalid sealed"):
        retained_nat_gaps(values, STAMP.timestamp(), DIGEST, None)
