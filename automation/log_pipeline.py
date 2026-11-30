"""Bounded private JSONL telemetry. Attribution remains in its original stores."""

import errno
import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import UTC, datetime, timedelta
from functools import cache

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
    "mirror-discontinuity",
    "nat-flow-opened",
}


@cache
def validator():
    return Draft202012Validator(json.loads(SCHEMA.read_text()), format_checker=FormatChecker())


def utc(timestamp):
    return (
        datetime.fromtimestamp(timestamp, UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def event(*, scope, config, mapping, node, source, kind, observed, event_at=None, evidence=None):
    if source not in EVIDENCE or kind not in KINDS:
        raise ValueError("unrecognized operational telemetry event")
    payload = {
        "schema_version": 1,
        "event_time": utc(event_at) if event_at is not None else None,
        "observed_time": utc(observed),
        "source_node": node,
        "event_type": kind,
        "severity": "warning"
        if kind in {"gap", "source-unavailable", "clock-discontinuity", "mirror-discontinuity"}
        else "info",
        "lab_run": scope,
        "config_sha256": config,
        "mapping_sha256": mapping if source in {"nat", "grants"} else None,
        "evidence_source": EVIDENCE[source],
        "quality": "incomplete"
        if kind in {"gap", "source-unavailable", "clock-discontinuity", "mirror-discontinuity"}
        else ("source-timestamp" if event_at is not None else "observation"),
    }
    identity = {
        key: value for key, value in payload.items() if key != "observed_time" or event_at is None
    }
    if evidence is not None:
        identity = {"source": source, "scope": scope, "evidence": evidence}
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


def private_bytes(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        details = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_nlink != 1
            or details.st_uid != os.geteuid()
            or stat.S_IMODE(details.st_mode) != 0o600
        ):
            raise ValueError("operational evidence must be an owned private regular file")
        data = file.read(limit + 1)
    if len(data) > limit:
        raise ValueError("operational evidence exceeds its byte limit")
    return data


class Store:
    def __init__(self, path):
        self.path = path
        path.mkdir(mode=0o700, exist_ok=True)
        if path.is_symlink() or path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid():
            raise ValueError("operational log directory must be owned and private")

    def segments(self):
        return sorted(path for path in self.path.iterdir() if SEGMENT.fullmatch(path.name))

    def load(self, path):
        raw = private_bytes(path, SEGMENT_BYTES)
        if not raw or not raw.endswith(b"\n"):
            raise ValueError("partial operational log segment")
        check = validator()
        result = []
        for line in raw.splitlines():
            row = json.loads(line)
            check.validate(row)
            result.append(row)
        return result

    def checkpoint(self, name):
        try:
            return json.loads(private_bytes(self.path / name, 4096))
        except FileNotFoundError:
            return None

    def rotate(self, serial, content):
        target = self.path / f"ops-{serial:012d}.jsonl"
        pending = self.path / f".{target.name}.pending"
        atomic_bytes(pending, content)
        self.finish_rotation(pending, target)

    def finish_rotation(self, pending, target):
        segment = self.segments()
        if target.exists() or (segment and segment[-1].name >= target.name):
            raise ValueError("invalid or duplicate rotation serial")
        self.load(pending)
        if len(segment) == SEGMENTS:
            segment[0].unlink()
            sync_directory(self.path)
        os.replace(pending, target)
        sync_directory(self.path)

    def recover(self):
        if len(self.segments()) > SEGMENTS:
            raise ValueError("excess operational log segments")
        pending = [
            p
            for p in self.path.iterdir()
            if re.fullmatch(r"\.ops-[0-9]{12}\.jsonl\.pending", p.name)
        ]
        if len(pending) > 1:
            raise ValueError("ambiguous operational rotation")
        if pending:
            for path in self.segments():
                self.load(path)
            item = pending[0]
            self.finish_rotation(item, self.path / item.name[1:-8])

    def append(self, records, observed, *, clock=None):
        """Commit data before advancing checkpoints. Validate before deleting any data."""
        self.recover()
        segments = self.segments()
        loaded = [(path, self.load(path)) for path in segments]
        check = validator()
        for row in records:
            check.validate(row)
            if len(self.encode([row])) > SEGMENT_BYTES:
                raise ValueError("operational record exceeds segment limit")
        try:
            checkpoint = self.checkpoint("checkpoint.json")
            if checkpoint and (
                not isinstance(checkpoint, dict) or type(checkpoint["serial"]) is not int
            ):
                raise ValueError("invalid checkpoint")
        except (ValueError, KeyError, TypeError):
            checkpoint = None

        age_basis = observed
        if clock is not None:
            old = (checkpoint or {}).get("clock")
            if (
                isinstance(old, dict)
                and old.get("boot") == clock["boot"]
                and type(old.get("mono")) in (int, float)
                and 0 <= old["mono"] <= clock["mono"]
                and type(old.get("basis")) in (int, float)
                and 0 <= old["basis"] <= 2**40
            ):
                age_basis = min(observed, old["basis"] + clock["mono"] - old["mono"])
            elif loaded:
                age_basis = min(
                    observed,
                    *(
                        datetime.fromisoformat(row["observed_time"]).timestamp()
                        for _, rows in loaded
                        for row in rows
                    ),
                )
        cutoff = datetime.fromtimestamp(age_basis, UTC) - RETENTION
        serial = int(SEGMENT.fullmatch(segments[-1].name)[1]) if segments else 0
        if checkpoint and 0 <= checkpoint["serial"] < 10**12:
            serial = max(serial, checkpoint["serial"])
        keep = [
            (path, [r for r in rows if datetime.fromisoformat(r["observed_time"]) >= cutoff])
            for path, rows in loaded
        ]
        seen = {row["event_id"] for _, rows in keep for row in rows}
        pending = []
        for row in records:
            if (
                row["event_id"] not in seen
                and datetime.fromisoformat(row["observed_time"]) >= cutoff
            ):
                seen.add(row["event_id"])
                pending.append(self.encode([row]))

        for (path, original), (_, rows) in zip(loaded, keep, strict=True):
            if not rows:
                path.unlink()
                sync_directory(self.path)
            elif rows != original:
                atomic_bytes(path, self.encode(rows))
        tail = next(
            ((path, self.encode(rows)) for path, rows in reversed(keep) if rows), (None, b"")
        )
        path, current = tail
        dirty, new = False, False

        def flush():
            if dirty and new:
                self.rotate(serial, current)
            elif dirty:
                atomic_bytes(path, current)

        for line in pending:
            if path is None or len(current) + len(line) > SEGMENT_BYTES:
                flush()
                serial += 1
                if serial >= 10**12:
                    raise ValueError("operational rotation serial exhausted")
                path, current, new = self.path / f"ops-{serial:012d}.jsonl", b"", True
            current += line
            dirty = True
        flush()
        atomic_json(
            self.path / "checkpoint.json",
            {
                "serial": serial,
                "observed_time": utc(observed),
                **({"clock": {**clock, "basis": age_basis}} if clock is not None else {}),
            },
        )
        return {"committed": len(pending), "duplicates_or_expired": len(records) - len(pending)}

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
