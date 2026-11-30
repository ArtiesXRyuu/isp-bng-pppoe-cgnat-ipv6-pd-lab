"""Bounded private JSONL telemetry. Attribution remains in its original stores."""

import errno
import hashlib
import json
import os
import re
import tempfile
from datetime import UTC, datetime, timedelta

from jsonschema import Draft202012Validator, FormatChecker

from automation.nat_events import atomic_json, sync_directory
from automation.stage02 import ROOT

SCHEMA = ROOT / "schemas/observability-event.schema.json"
SEGMENT = re.compile(r"ops-([0-9]{12})\.jsonl")
RETENTION = timedelta(days=7)
SEGMENT_BYTES = 128 * 1024
SEGMENTS = 12
EVIDENCE = {
    "bng": "accel-cli",
    "aaa": "radius-accounting",
    "pd": "pd-coverage",
    "nat": "conntrack",
    "grants": "grant-journal",
    "bgp": "frr",
    "qos": "tc-validation",
    "recovery": "ownership-journal",
    "release": "release-gate",
}
KINDS = {
    "source-available",
    "source-unavailable",
    "measurement-increased",
    "measurement-decreased",
    "gap",
    "gap-cleared",
    "clock-discontinuity",
}


def validator():
    return Draft202012Validator(json.loads(SCHEMA.read_text()), format_checker=FormatChecker())


def utc(timestamp):
    return (
        datetime.fromtimestamp(timestamp, UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def event(*, scope, config, mapping, node, source, kind, observed, event_at=None):
    if source not in EVIDENCE or kind not in KINDS:
        raise ValueError("unrecognized operational telemetry event")
    payload = {
        "schema_version": 1,
        "event_time": utc(event_at) if event_at is not None else None,
        "observed_time": utc(observed),
        "source_node": node,
        "event_type": kind,
        "severity": "warning"
        if kind in {"gap", "source-unavailable", "clock-discontinuity"}
        else "info",
        "lab_run": scope,
        "config_sha256": config,
        "mapping_sha256": mapping if source in {"nat", "grants"} else None,
        "evidence_source": EVIDENCE[source],
        "quality": "incomplete"
        if kind in {"gap", "source-unavailable", "clock-discontinuity"}
        else ("source-timestamp" if event_at is not None else "observation"),
    }
    identity = {
        key: value for key, value in payload.items() if key != "observed_time" or event_at is None
    }
    payload["event_id"] = hashlib.sha256(
        json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    validator().validate(payload)
    return payload


def atomic_bytes(path, payload):
    fd, temp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(payload)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, path)
        sync_directory(path.parent)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


class Store:
    def __init__(self, path):
        self.path = path
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid():
            raise ValueError("operational log directory must be owned and private")

    def segments(self):
        return sorted(path for path in self.path.iterdir() if SEGMENT.fullmatch(path.name))

    def load(self, path):
        if (
            not path.is_file()
            or path.is_symlink()
            or path.stat().st_nlink != 1
            or path.stat().st_uid != os.geteuid()
            or path.stat().st_mode & 0o077
            or path.stat().st_size > SEGMENT_BYTES
        ):
            raise ValueError("invalid operational log segment")
        check = validator()
        result = []
        for line in path.read_bytes().splitlines():
            row = json.loads(line)
            check.validate(row)
            result.append(row)
        return result

    def append(self, records, observed):
        """Caller serializes writers. Committed segments also recover a lost checkpoint."""
        now = datetime.fromtimestamp(observed, UTC)
        cutoff = now - RETENTION
        keep, seen = [], set()
        segments = self.segments()
        serial = int(SEGMENT.fullmatch(segments[-1].name)[1]) if segments else 0
        check = validator()
        for path in segments:
            retained = [
                record
                for record in self.load(path)
                if datetime.fromisoformat(record["observed_time"]) >= cutoff
            ]
            if retained:
                keep.append((path, retained))
                seen.update(row["event_id"] for row in retained)
            else:
                path.unlink()
        pending = []
        for row in records:
            check.validate(row)
            if (
                row["event_id"] not in seen
                and datetime.fromisoformat(row["observed_time"]) >= cutoff
            ):
                seen.add(row["event_id"])
                pending.append(row)
        # A segment is written before its checkpoint. The checkpoint is advisory.
        counts = {"committed": 0, "duplicates_or_expired": len(records) - len(pending)}
        if keep:
            path, tail = keep.pop()
            current = self.encode(tail)
            if path.read_bytes() != current:
                atomic_bytes(path, current)
        else:
            path, current = None, b""
        for segment, rows in keep:
            retained = self.encode(rows)
            if segment.read_bytes() != retained:
                atomic_bytes(segment, retained)
        for record in pending:
            line = self.encode([record])
            if len(current) + len(line) > SEGMENT_BYTES or path is None:
                existing = self.segments()
                if len(existing) >= SEGMENTS:
                    existing[0].unlink()
                    sync_directory(self.path)
                serial += 1
                path = self.path / f"ops-{serial:012d}.jsonl"
                current = b""
            current += line
            atomic_bytes(path, current)
            counts["committed"] += 1
        atomic_json(
            self.path / "checkpoint.json", {"serial": serial, "observed_time": utc(observed)}
        )
        return counts

    @staticmethod
    def encode(rows):
        return b"".join(
            (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
            for record in rows
        )


def failure_category(exc):
    if isinstance(exc, OSError):
        return "storage-exhausted" if exc.errno in (errno.ENOSPC, errno.EDQUOT) else "storage-error"
    return "invalid-record"
