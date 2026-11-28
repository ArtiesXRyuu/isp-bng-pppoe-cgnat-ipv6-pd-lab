import json
import socket
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from urllib.request import urlopen

import pytest

from automation.internet_service import EchoHandler, HTTPServer, serve_udp
from automation.ipam.validate import load_inventory
from automation.nat_allocator.allocator import allocate
from automation.nat_allocator.render import render
from automation.nat_events import Evidence, Reconcile, parse, sealed_records, segments
from automation.nat_trace import INCOMPLETE, lookup, trace, utc_timestamp
from automation.runtime import LabError

TIME = datetime(2026, 1, 1, 12, tzinfo=UTC)
INSTANCE = "a" * 32
GENERATION = "b" * 32
CONN = (
    "ipv4 2 tcp 6 120 SYN_SENT src=100.64.0.10 dst=203.0.113.10 sport=34567 dport=8080 "
    "[UNREPLIED] src=203.0.113.10 dst=198.51.100.10 sport=8080 dport=1040 mark=513 use=1 id=900"
)


@pytest.mark.parametrize("event", ["NEW", "UPDATE", "DESTROY"])
def test_parse_translated_transport_original_and_reply(event):
    record = parse(f"[{event}] {CONN}")
    assert record["type"] == event
    assert record["inside_ipv4"] == "100.64.0.10" and record["inside_port"] == 34567
    assert record["external_ipv4"] == "198.51.100.10" and record["external_port"] == 1040
    assert record["mark"] == 513 and record["conntrack_id"] == "900"
    assert record["flow"] == parse(CONN, snapshot=True)["flow"]


def test_kernel_timestamp_is_optional_and_normalized():
    timed = CONN.replace(" use=1", " [start=Thu Jan  1 12:00:00 2026] use=1")
    assert parse("[NEW] " + timed)["kernel_timestamp"] == TIME.isoformat()
    assert parse("[UPDATE] " + timed)["kernel_timestamp"] is None
    assert parse("[NEW] " + CONN)["kernel_timestamp"] is None


def test_parse_icmp_and_reject_incomplete_candidate():
    text = (
        "[NEW] ipv4 2 icmp 1 29 src=100.64.0.10 dst=203.0.113.10 type=8 code=0 id=10000 "
        "src=203.0.113.10 dst=198.51.100.10 type=0 code=0 id=32343 mark=513 id=333"
    )
    record = parse(text)
    assert (record["protocol"], record["inside_port"], record["external_port"]) == (
        "icmp",
        10000,
        32343,
    )
    assert record["conntrack_id"] == "333"
    with pytest.raises(ValueError):
        parse("[NEW] " + CONN.replace("mark=513", "mark=0"))
    assert parse("[NEW] " + CONN.replace("100.64.0.10", "172.31.0.3")) is None


def test_rotation_and_reconcile_gaps_are_private_and_bounded(tmp_path):
    log = Evidence(tmp_path, {"deployment": INSTANCE}, 720, 2)
    audit = Reconcile(log)
    row = parse("[NEW] " + CONN)
    audit.record(row)
    audit.record(row)
    audit.dirty.clear()
    audit.reconcile(set())
    audit.record({**row, "type": "DESTROY"})
    log.seal()
    parts = segments(tmp_path)
    assert len(parts) == 2
    for path in parts:
        assert path.stat().st_size <= 720 and path.stat().st_mode & 0o777 == 0o600
    records = [json.loads(line) for path in parts for line in path.read_text().splitlines()]
    assert any(e["type"] == "GAP" and e["known_drops"] is None for e in records)


@pytest.mark.parametrize("value", ["2026-01-01T12:00:00", "2026-01-01T12:00:00+03:00"])
def test_trace_requires_utc(value):
    with pytest.raises(ValueError, match="explicit UTC"):
        utc_timestamp(value)
    assert utc_timestamp("2026-01-01T12:00:00Z") == TIME


def event(kind, seconds, digest, **record):
    return {
        **parse("[NEW] " + CONN),
        "type": kind,
        "event_id": str(seconds),
        "deployment": INSTANCE,
        "deployment_generation": GENERATION,
        "cgn": "CGN-01",
        "generation": "one",
        "mapping_version": 1,
        "mapping_sha256": digest,
        "integrity": "observed",
        "evidence_source": {"CHECKPOINT": "netlink-snapshot", "GAP": "collector"}.get(
            kind, "netlink-event"
        ),
        "observed_utc": (TIME + timedelta(seconds=seconds)).isoformat(),
        "kernel_timestamp": (TIME + timedelta(seconds=seconds)).isoformat()
        if kind in {"NEW", "DESTROY"}
        else None,
        **record,
    }


def flow_records(digest):
    return [
        event("NEW", -5, digest),
        event("DESTROY", 5, digest),
        event(
            "CHECKPOINT",
            20,
            digest,
            clean_since=(TIME - timedelta(seconds=10)).isoformat(),
            covered_until=(TIME + timedelta(seconds=10)).isoformat(),
            integrity="reconciled",
        ),
    ]


SUBSCRIBER = {"result": "unique-verified-match", "username": "SUB-001", "class": "test-class"}


def database(result=SUBSCRIBER, count=1):
    class Database:
        calls = []

        def psql(self, sql, role):
            self.calls.append((sql, role))
            return "\n".join([json.dumps(result)] * 3 + [str(count)])

    return Database()


def case(path, rows_change=None, result=SUBSCRIBER):
    mapping = allocate(load_inventory(), "smoke")
    directory = path / "generations" / GENERATION
    directory.mkdir(parents=True)
    (directory / "mapping.json").write_text(render(mapping)[0])
    (directory / "generation.json").write_text(
        json.dumps(
            {
                "generation": GENERATION,
                "deployment": INSTANCE,
                "profile": "smoke",
                "mapping_sha256": mapping.digest,
                "mapping_version": 1,
            }
        )
    )
    rows = flow_records(mapping.digest)
    if rows_change:
        rows = rows_change(rows, mapping.digest)
    log = Evidence(directory, {}, 16384, 8)
    for row in rows:
        log.write(row)
    log.seal()
    (directory / "grants.json").write_text(
        json.dumps(
            {
                "generation": GENERATION,
                "history": {
                    "513": {
                        "subscriber": "SUB-001",
                        "node": "bng-01",
                        "class": "test-class",
                        "inside": "100.64.0.10",
                        "mark": 513,
                        "ingress": "bng1",
                        "block_id": 1,
                        "granted_at": TIME.timestamp() - 10,
                        "retired_at": TIME.timestamp() + 10,
                        "lease_until": TIME.timestamp() + 10,
                        "verified_through": TIME.timestamp() + 10,
                    }
                },
            }
        )
    )
    state = path / "cgnat.json"
    state.write_text(json.dumps({"generation": GENERATION}))
    db = database(result)
    return SimpleNamespace(
        instance=INSTANCE,
        mapping=mapping,
        storage=path,
        state=state,
        aaa=SimpleNamespace(db=db),
        options={"clock_tolerance_seconds": 2},
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda rows, _: rows[1:],
        lambda rows, _: [rows[0], rows[2]],
        lambda rows, _: rows[:2],
        lambda rows, _: [*rows, rows[0]],
        lambda rows, digest: [*rows, event("GAP", 3, digest, since=TIME.isoformat())],
        lambda rows, _: [{**rows[0], "mapping_version": 2}, *rows[1:]],
        lambda rows, digest: [
            *rows,
            event("NEW", 0, digest, generation="two", flow="other", mark=1025),
        ],
        lambda rows, _: [*rows[:2], {**rows[2], "clean_since": TIME.isoformat()}],
    ],
)
def test_missing_conflicting_or_uncertain_evidence_skips_sql(tmp_path, change):
    cgnat = case(tmp_path, change)
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == INCOMPLETE
    assert not cgnat.aaa.db.calls


@pytest.mark.parametrize(
    "outcome",
    [
        "no-match",
        "incomplete-interval",
        "ambiguous-match",
        "conflicting-allocation",
    ],
)
def test_sql_uncertainty_prevents_identity(tmp_path, outcome):
    cgnat = case(tmp_path, result={"result": outcome})
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == {"result": outcome}


def test_trace_sql_role_same_class_and_wrong_tuple(tmp_path):
    cgnat = case(tmp_path)
    trace_at = TIME.isoformat()
    match = trace(cgnat, "198.51.100.10", 1040, "tcp", trace_at)
    assert (match["subscriber"], match["class"]) == ("SUB-001", "test-class")
    sql, role = cgnat.aaa.db.calls[0]
    assert role == "isp_report" and "REPEATABLE READ READ ONLY" in sql and "radcheck" not in sql
    assert trace(cgnat, "198.51.100.11", 1040, "tcp", trace_at) == {"result": "no-mapping"}
    assert trace(cgnat, "198.51.100.10", 1023, "tcp", trace_at) == {"result": "no-mapping"}
    assert trace(cgnat, "198.51.100.10", 1040, "udp", trace_at) == INCOMPLETE
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", trace_at, 2) == {
        "result": "mapping-version-mismatch"
    }
    cgnat.aaa.db = database({**SUBSCRIBER, "class": "reassigned"})
    conflict = trace(cgnat, "198.51.100.10", 1040, "tcp", trace_at)
    assert conflict == {"result": "conflicting-allocation"}
    assert lookup(database(count=2), "100.64.0.10", TIME, timedelta(seconds=2)) == conflict


def test_http_observes_source_and_correlation_via_local_socket():
    with HTTPServer(("127.0.0.1", 0), EchoHandler) as server:
        server.timeout = 2
        worker = threading.Thread(target=server.handle_request)
        worker.start()
        try:
            with urlopen(
                f"http://127.0.0.1:{server.server_port}/echo/http-1", timeout=2
            ) as response:
                body = json.load(response)
        finally:
            worker.join(3)
    assert body["remote_ipv4"] == body["server_ipv4"] == "127.0.0.1"
    assert body["remote_port"] > 0 and body["id"] == "http-1" and body["protocol"] == "tcp"
    assert utc_timestamp(body["utc"])


def test_udp_echo_observes_transport_and_does_not_amplify():
    stop = threading.Event()
    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp,
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client,
    ):
        udp.bind(("127.0.0.1", 0))
        worker = threading.Thread(target=serve_udp, args=(udp, stop))
        worker.start()
        try:
            client.settimeout(1)
            client.sendto(b"udp-1".ljust(256), udp.getsockname())
            data = client.recv(512)
            assert len(data) <= 256
            body = json.loads(data)
            assert body["remote_port"] == client.getsockname()[1]
            assert body["id"] == "udp-1" and body["protocol"] == "udp"
            client.settimeout(0.1)
            for rejected in (b"tiny", b"x" * 513):
                client.sendto(rejected, udp.getsockname())
                with pytest.raises(TimeoutError):
                    client.recv(512)
        finally:
            stop.set()
            worker.join(1)


@pytest.mark.parametrize("kind,seconds", [("NEW", -1), ("DESTROY", 2), ("DESTROY", 1)])
def test_trace_requires_full_flow_containment(tmp_path, kind, seconds):
    def change(rows, digest):
        return [event(kind, seconds, digest) if row["type"] == kind else row for row in rows]

    cgnat = case(tmp_path, change)
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == INCOMPLETE
    assert not cgnat.aaa.db.calls


@pytest.mark.parametrize(
    "field,seconds",
    [
        ("granted_at", -1),
        ("retired_at", 2),
        ("lease_until", 2),
        ("verified_through", 1),
    ],
)
def test_trace_requires_contained_confirmed_grant(tmp_path, field, seconds):
    cgnat = case(tmp_path)
    path = tmp_path / "generations" / GENERATION / "grants.json"
    journal = json.loads(path.read_text())
    journal["history"]["513"][field] = TIME.timestamp() + seconds
    path.write_text(json.dumps(journal))
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == INCOMPLETE
    assert not cgnat.aaa.db.calls


def test_trace_rejects_missing_destroy_kernel_timestamp_and_sql_errors(tmp_path):
    def change(rows, _):
        return [{**r, "kernel_timestamp": None} if r["type"] == "DESTROY" else r for r in rows]

    cgnat = case(tmp_path / "no-kernel", change)
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == INCOMPLETE
    cgnat = case(tmp_path / "sql")

    def fail(*args):
        raise LabError("SQL reporting session failed")

    cgnat.aaa.db = SimpleNamespace(psql=fail)
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == INCOMPLETE


def test_trace_historical_mapping_selection_does_not_use_active_mapping(tmp_path):
    cgnat = case(tmp_path)
    cgnat.state.write_text(json.dumps({"generation": "c" * 32}))
    cgnat.mapping = allocate(load_inventory(), "full")
    assert trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat()) == INCOMPLETE
    result = trace(cgnat, "198.51.100.10", 1040, "tcp", TIME.isoformat(), generation=GENERATION)
    assert result["result"] == "unique-verified-match"
    assert result["deployment_generation"] == GENERATION


@pytest.mark.parametrize("damage", ["delete", "truncate", "replace", "gap"])
def test_sealed_segment_reader_rejects_storage_damage(tmp_path, damage):
    log = Evidence(tmp_path, {}, 8192, 4)
    for index in range(3):
        log.write({"type": "CHECKPOINT", "index": index})
        log.seal()
    parts = segments(tmp_path)
    assert len(sealed_records(tmp_path)) == 3
    if damage == "delete":
        parts[1].unlink()
    elif damage == "truncate":
        parts[1].write_bytes(parts[1].read_bytes()[:-1])
    elif damage == "replace":
        parts[1].write_bytes(parts[1].read_bytes().replace(b'"index":1', b'"index":8'))
    else:
        manifest = tmp_path / "segments.json"
        document = json.loads(manifest.read_text())
        document["segments"].pop(1)
        manifest.write_text(json.dumps(document))
    with pytest.raises((ValueError, FileNotFoundError)):
        sealed_records(tmp_path)


def test_retention_and_uncommitted_rotation(tmp_path):
    log = Evidence(tmp_path, {}, 8192, 2)
    for index in range(3):
        log.write({"type": "CHECKPOINT", "index": index})
        log.seal()
    assert [r["segment"] for r in sealed_records(tmp_path)] == [2, 3]
    (tmp_path / "events-000000000004.jsonl").write_text("uncommitted")
    restarted = Evidence(tmp_path, {}, 8192, 2)
    assert len(sealed_records(tmp_path)) == 2
    restarted.write({"type": "GAP"})
    assert len(sealed_records(tmp_path)) == 2
    restarted.seal()
    assert [r["segment"] for r in sealed_records(tmp_path)] == [3, 4]


def test_snapshot_transitions_cannot_cancel_each_other_into_clean_evidence(tmp_path):
    log = Evidence(tmp_path, {}, 8192, 8)
    audit = Reconcile(log)
    row = parse("[NEW] " + CONN)
    audit.record(row)
    audit.record({**row, "type": "DESTROY"})
    audit.reconcile(set())
    records = sealed_records(tmp_path)
    assert any(e.get("reason") == "snapshot-overlapped-transitions" for e in records)
    assert audit.clean_since is None
    audit.dirty.clear()
    audit.reconcile(set())
    assert audit.clean_since is not None


def test_snapshot_cannot_advance_coverage_after_unknown_event(tmp_path):
    log = Evidence(tmp_path, {}, 8192, 8)
    audit = Reconcile(log)
    began = "2025-01-01T00:00:00+00:00"
    audit.record({**parse("[NEW] " + CONN), "type": "UNRECOGNIZED"})
    audit.reconcile(set(), began)
    assert audit.clean_since is None
    assert any(e.get("reason") == "unknown-event-type" for e in sealed_records(tmp_path))


def test_late_kernel_event_invalidates_previous_checkpoint_time(tmp_path):
    log = Evidence(tmp_path, {}, 8192, 8)
    audit = Reconcile(log)
    audit.reconcile(set())
    audit.record({**parse("[NEW] " + CONN), "kernel_timestamp": TIME.isoformat()})
    log.seal()
    assert audit.clean_since is None
    assert any(
        row.get("reason") == "event-delivered-after-covered-checkpoint"
        and row["since"] == TIME.isoformat()
        for row in sealed_records(tmp_path)
    )
