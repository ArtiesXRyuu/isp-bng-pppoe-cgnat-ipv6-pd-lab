import json
import struct
import subprocess
from pathlib import Path

import pytest

from automation import l2_evidence as evidence
from automation.ipam.validate import load_inventory
from automation.l2_frames import (
    DISCOVERY,
    DOT1AD,
    DOT1Q,
    SESSION,
    describe,
    ethernet,
    identity,
    pado,
)
from automation.render_access import C_MTU, make_access_plan
from automation.runtime import LabError

SOURCE = "02:21:13:00:00:01"
TARGET = "02:21:13:00:00:02"
COOKIE = b"unique-host-uniq"
TAGS = [(DOT1AD, 2001), (DOT1Q, 101)]


@pytest.fixture(scope="module", params=["smoke", "full"])
def access(request):
    return make_access_plan(request.param, load_inventory())


def packet_file(path, records=()):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    path.write_bytes(
        header
        + b"".join(struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame for frame in records)
    )
    return path


def tagged(reference, tags):
    return reference[:12] + b"".join(struct.pack("!HH", *tag) for tag in tags) + reference[12:]


def test_pado_headers_and_hostuniq():
    frame = pado(COOKIE, SOURCE, TARGET, service=b"test service")
    assert frame[:12] == bytes.fromhex((TARGET + SOURCE).replace(":", ""))
    assert frame[12:18] == b"\x88\x63\x11\x07\x00\x00"
    assert frame[20:24] == b"\x01\x02\x00\x13"
    assert frame[24:43] == b"isp-stage03-fixture"
    assert b"\x01\x01\x00\x0ctest service" in frame
    assert identity(frame)[:2] == (7, COOKIE)
    assert identity(ethernet(COOKIE, TARGET))[1] == identity(frame)[1]
    with pytest.raises(ValueError, match="payload length"):
        identity(frame[:-1])


@pytest.mark.parametrize("reply", [False, True])
def test_forward_and_reverse_exact_wire_identity(tmp_path, reply):
    reference = pado(COOKIE, SOURCE, TARGET) if reply else ethernet(COOKIE, SOURCE)
    point = ("agg-01", "access1")
    path = packet_file(tmp_path / "wire.pcap", [tagged(reference, TAGS)])
    evidence.expect({point: path}, point, COOKIE, TAGS, DISCOVERY, reference=reference)
    packet_file(path, [tagged(reference, TAGS[::-1])])
    with pytest.raises(LabError, match="unexpected on-wire tag"):
        evidence.expect({point: path}, point, COOKIE, TAGS, DISCOVERY, reference=reference)
    wrong_mac = bytes(12) + reference[12:]
    packet_file(path, [tagged(wrong_mac, TAGS)])
    with pytest.raises(LabError, match="wrong MAC"):
        evidence.expect({point: path}, point, COOKIE, TAGS, DISCOVERY, reference=reference)


def test_valid_foreign_vlans_on_wrong_trunk(access):
    circuits = access["circuits"]
    paths = list(evidence.trunk_paths(access))
    assert len(paths) == (2 if access["profile"] == "smoke" else 4)
    assert {endpoint[1] for agg, peer, _ in paths for endpoint in (agg, peer)} >= {
        "uplink",
        "access1",
        "bng1",
        "access0",
    }
    agg, peer, allowed = next(row for row in paths if row[0][1] == "access1")
    assert (agg, peer) == (("agg-01", "access1"), ("asw-01", "uplink"))
    bad = evidence.make_negatives(circuits[0], circuits[1], "trunk", circuits, allowed)
    assert len({token for token, _ in bad.values()}) == len(bad)
    if access["profile"] == "full":
        assert describe(bad["valid-foreign-s2002-c104"][1])[0] == [(DOT1AD, 2002), (DOT1Q, 104)]
        assert describe(bad["mismatched-s2001-c104"][1])[0] == [(DOT1AD, 2001), (DOT1Q, 104)]


def test_unintended_cpe_leakage_fails_with_correlated_pado(tmp_path):
    point = ("cpe-02", "wan0")
    path = packet_file(tmp_path / "wan.pcap", [ethernet(COOKIE, TARGET)])
    evidence.no_delivery({point: path}, [point], COOKIE, code=7)
    packet_file(path, [pado(COOKIE, SOURCE, TARGET)])
    with pytest.raises(LabError, match="unintended"):
        evidence.no_delivery({point: path}, [point], COOKIE, code=7)


def test_mtu_session_payload_in_both_directions(tmp_path):
    point = ("agg-01", "access1")
    for source, target in ((SOURCE, TARGET), (TARGET, SOURCE)):
        reference = ethernet(COOKIE, source, target, size=C_MTU)
        wire = tagged(reference, TAGS)
        assert len(wire) == 1522 and len(wire) + 4 == 1526
        path = packet_file(tmp_path / "mtu.pcap", [wire])
        evidence.expect({point: path}, point, COOKIE, TAGS, SESSION, C_MTU, reference)
        with pytest.raises(LabError, match="unexpected Ethernet payload size"):
            evidence.expect({point: path}, point, COOKIE, TAGS, SESSION, C_MTU + 1)


def test_all_selected_circuits_directions_and_bng_roles(tmp_path, monkeypatch, access):
    monkeypatch.setattr(evidence, "ARTIFACTS", tmp_path)
    forwards, reverses = [], []

    def forward(directory, access, rows, circuit, capture, size=None):
        forwards.append((circuit["subscriber"], size))

    def reverse(directory, access, rows, circuit, bng, capture, *, learned=True, size=None):
        reverses.append((circuit["subscriber"], bng, learned, size))

    monkeypatch.setattr(evidence, "forward", forward)
    monkeypatch.setattr(evidence, "reverse", reverse)
    monkeypatch.setattr(evidence, "negative", lambda *args: None)
    evidence.exercise(access, {}, "fixture", lambda: None)
    expected = {c["subscriber"] for c in access["circuits"]}
    assert {c for c, size in forwards if size == C_MTU} == expected
    assert set(reverses) == {
        (sub, bng, learned, size)
        for sub in expected
        for bng in access["bngs"]
        for learned, size in [(True, None), (False, None), (True, C_MTU)]
    }
    report = json.loads(next(tmp_path.glob("*/results.json")).read_text())
    assert report["L03"] == ("PASS" if access["profile"] == "full" else "NOT RUN")


@pytest.mark.parametrize("kind", ["header", "record", "payload", "wire-length"])
def test_malformed_pcap_rejected(tmp_path, kind):
    path = packet_file(tmp_path / "invalid.pcap")
    data = path.read_bytes()
    if kind == "header":
        data = data[:15]
    if kind == "record":
        data += bytes(11)
    if kind == "payload":
        data += struct.pack("<IIII", 0, 0, 50, 50) + bytes(15)
    if kind == "wire-length":
        data += struct.pack("<IIII", 0, 0, 20, 50) + bytes(20)
    path.write_bytes(data)
    with pytest.raises(LabError):
        list(evidence.frames(path))


def test_capture_limit_and_kernel_loss_rejected(tmp_path):
    path = packet_file(tmp_path / "limited.pcap", [ethernet(COOKIE, SOURCE)])
    log = tmp_path / "capture.log"
    log.write_text("1 packet captured\n0 packets dropped by kernel\n")
    evidence.verify_capture(path, log, 2)
    with pytest.raises(LabError, match="capture limit reached"):
        evidence.verify_capture(path, log, 1)
    log.write_text("1 packet captured\n2 packets dropped by kernel\n")
    with pytest.raises(LabError, match="kernel capture drops"):
        evidence.verify_capture(path, log, 2)


def test_capture_readiness_rejects_timeout_and_exits(tmp_path):
    class Worker:
        code = None

        def poll(self):
            return self.code

    worker = Worker()
    log = tmp_path / "waiting.log"
    log.touch()
    with pytest.raises(LabError, match="readiness deadline"):
        evidence.wait_ready([(worker, log)], deadline=0)
    worker.code = 3
    with pytest.raises(LabError, match="exited unexpectedly"):
        evidence.wait_ready([(worker, log)], deadline=10)


def test_capture_cleanup_closes_stdin_and_kills_stuck_worker(tmp_path):
    class Worker:
        stdin = (tmp_path / "stdin").open("wb")
        killed = False

        def wait(self, timeout):
            if not self.killed:
                raise subprocess.TimeoutExpired("capture", timeout)
            return -9

        def kill(self):
            self.killed = True

    worker = Worker()
    evidence.stop_captures([(worker, Path("unused"))])
    assert worker.stdin.closed and worker.killed


def test_live_positive_rejects_missing_capture_even_if_runtime_verified(
    tmp_path, monkeypatch, access
):
    monkeypatch.setattr(evidence, "ARTIFACTS", tmp_path)

    def no_wire_proof(*args, **kwargs):
        raise LabError("expected marker absent")

    monkeypatch.setattr(evidence, "forward", no_wire_proof)
    with pytest.raises(LabError, match="expected marker absent"):
        evidence.exercise(access, {}, "fixture", lambda: None)
    report = json.loads(next(tmp_path.glob("*/results.json")).read_text())
    assert report["L01"] == "PASS"
    assert report["L02"] == "FAIL"
    assert report["L03"] == report["L04"] == report["L05"] == "NOT RUN"


def test_negative_coverage_all_ports_and_circuits(tmp_path, monkeypatch, access):
    observed, isolated = set(), set()

    def ingress(directory, rows, source, guarded, listeners, fixtures, capture):
        observed.add(guarded)
        assert fixtures
        if guarded in {("agg-01", "access1"), ("asw-01", "uplink")} and access["profile"] == "full":
            assert "valid-foreign-s2002-c104" in fixtures

    def cross(directory, access, rows, circuit, capture):
        isolated.add(circuit["subscriber"])

    monkeypatch.setattr(evidence, "verified_ingress", ingress)
    monkeypatch.setattr(evidence, "cross_subscriber", cross)
    results = {}
    evidence.negative(tmp_path, access, {}, {}, results)
    assert isolated == {row["subscriber"] for row in access["circuits"]}
    assert observed == {
        endpoint for a, b, _ in evidence.trunk_paths(access) for endpoint in (a, b)
    } | {(row["switch"], row["port"]) for row in access["circuits"]}
    assert all(status == "PASS" for status in results.values())


def test_capture_wrapper_graceful_stop_and_cleanup(tmp_path, monkeypatch):
    import os
    import shutil
    import sys

    if not shutil.which("timeout"):
        pytest.skip("coreutils timeout unavailable")
    program = tmp_path / "tcpdump"
    program.write_text(f"""#!{sys.executable}
import signal
import struct
import sys

def stop(*_):
    print("0 packets captured", file=sys.stderr)
    print("0 packets dropped by kernel", file=sys.stderr)
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop)
sys.stdout.buffer.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
sys.stdout.buffer.flush()
print("listening on wan0", file=sys.stderr)
while True:
    signal.pause()
""")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    command = evidence.capture_command

    def local_command(*args):
        argv = command(*args)
        return argv[argv.index("timeout") :]

    monkeypatch.setattr(evidence, "capture_command", local_command)
    points = [("cpe-01", "wan0")]
    rows = {"cpe-01": {"Id": "test"}}
    # No socket is opened. The real wrapper controls a simulated tcpdump process.
    with evidence.recording(tmp_path / "ok", rows, points, seconds=1) as paths:
        assert paths[points[0]].exists()
    with (
        pytest.raises(RuntimeError, match="forced failure"),
        evidence.recording(tmp_path / "failed", rows, points, seconds=1),
    ):
        raise RuntimeError("forced failure")
    assert "0 packets captured" in (tmp_path / "failed/cpe-01-wan0.log").read_text()


def test_port_activation_follows_all_filter_verification(tmp_path, monkeypatch, access):
    from automation import access as layer

    events = []
    monkeypatch.setattr(layer, "empty_interfaces", lambda *args: None)
    monkeypatch.setattr(layer, "prepare_node", lambda *args: events.append("filters"))
    monkeypatch.setattr(layer, "verify_node", lambda *args, **kw: events.append("verified"))

    def execute(node):
        def command(*args):
            events.append(args[-1])

        return command

    layer.configure_access(tmp_path, access, execute)
    assert "up" in events
    assert max(i for i, entry in enumerate(events) if entry == "filters") < events.index("up")
    assert events[events.index("up") - 1] == "verified"
