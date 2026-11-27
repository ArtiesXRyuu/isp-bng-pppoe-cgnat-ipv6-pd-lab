"""Bounded lab-only packet captures and runtime L01–L05 evidence."""

import json
import struct
import subprocess
import sys
import time
import uuid
from contextlib import ExitStack, contextmanager

from automation.access import DROP_PREF, ensure, specs, tc_filters
from automation.l2_frames import (
    BROADCAST,
    DISCOVERY,
    DOT1AD,
    DOT1Q,
    SESSION,
    describe,
    ethernet,
    negative_fixtures,
)
from automation.lab_namespace import namespace_run
from automation.render_access import C_MTU
from automation.runtime import DOCKER, LabError, docker, local_docker_env
from automation.stage02 import ROOT

ARTIFACTS = ROOT / "artifacts"


def evidence_dir(access, instance):
    directory = ARTIFACTS / f"l2-{access['profile']}-{instance}-{uuid.uuid4().hex[:8]}"
    directory.mkdir(mode=0o700, parents=True)
    return directory


def capture_command(row, interface, seconds, count):
    return [
        *DOCKER,
        "exec",
        "--user",
        "0:0",
        row["Id"],
        "timeout",
        "-k",
        "2s",
        "-s",
        "INT",
        f"{seconds}s",
        "tcpdump",
        "-i",
        interface,
        "-p",
        "-U",
        "-s",
        "0",
        "-nn",
        "-c",
        str(count),
        "-w",
        "-",
    ]


@contextmanager
def recording(directory, rows, points, seconds=3, count=256):
    ensure(1 <= seconds <= 60 and 1 <= count <= 4096, "capture duration/count outside safe bounds")
    directory.mkdir(mode=0o700, exist_ok=True)
    with ExitStack() as stack:
        workers = []
        paths = {}
        try:
            for node, interface in dict.fromkeys(points):
                name = f"{node}-{interface}"
                path, log = directory / f"{name}.pcap", directory / f"{name}.log"
                paths[node, interface] = path
                out = stack.enter_context(path.open("wb"))
                err = stack.enter_context(log.open("w"))
                proc = subprocess.Popen(
                    capture_command(rows[node], interface, seconds, count),
                    stdout=out,
                    stderr=err,
                    env=local_docker_env(),
                )
                workers.append((proc, log))
            deadline = time.monotonic() + min(2, seconds)
            while workers:
                logs = [log.read_text(errors="replace") for _, log in workers]
                if all("listening on " in line for line in logs):
                    ensure(all(proc.poll() is None for proc, _ in workers), "capture exited early")
                    break
                ensure(
                    time.monotonic() < deadline and all(p.poll() is None for p, _ in workers),
                    f"capture did not become ready: {logs}",
                )
                time.sleep(0.02)
            yield paths
            for proc, log in workers:
                ensure(proc.wait(seconds + 4) in {0, 124}, f"capture failed: {log.read_text()}")
        finally:
            for proc, _ in workers:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def capture_one(access, rows, instance, args):
    node = (args.node or "").lower()
    ensure(
        args.interface in specs(access).get(node, {}),
        "capture requires a configured access data-plane node/interface",
    )
    directory = evidence_dir(access, instance)
    with recording(directory, rows, [(node, args.interface)], args.seconds, args.count):
        pass
    print(f"Capture evidence: {directory}")


def frames(path):
    with path.open("rb") as stream:
        header = stream.read(24)
        endian = {
            b"\xd4\xc3\xb2\xa1": "<",
            b"\xa1\xb2\xc3\xd4": ">",
            b"\x4d\x3c\xb2\xa1": "<",
            b"\xa1\xb2\x3c\x4d": ">",
        }.get(header[:4])
        ensure(endian and len(header) == 24, f"{path}: invalid pcap header")
        ensure(
            struct.unpack_from(endian + "I", header, 20)[0] & 0xFFFF == 1,
            f"{path}: capture is not Ethernet",
        )
        while record := stream.read(16):
            ensure(len(record) == 16, f"{path}: truncated pcap record")
            captured, wire = struct.unpack_from(endian + "II", record, 8)
            ensure(captured <= 65536 and captured == wire, f"{path}: invalid or truncated frame")
            data = stream.read(captured)
            ensure(len(data) == captured, f"{path}: incomplete pcap frame")
            yield data


def matching(path, marker):
    return [frame for frame in frames(path) if marker in frame]


def expect(paths, point, marker, tags, ethertype, size=None):
    found = matching(paths[point], marker)
    ensure(found, f"{point}: expected marker absent in {paths[point]}")
    for frame in found:
        actual_tags, actual_type, actual_size = describe(frame)
        ensure(
            actual_tags == tags and actual_type == ethertype,
            f"{point}: unexpected on-wire tag order/type {actual_tags}/{actual_type:#x}",
        )
        ensure(size is None or actual_size == size, f"{point}: unexpected Ethernet payload size")


def transmit(rows, point, frame, oversized=False):
    node, interface = point
    result = namespace_run(
        rows[node],
        sys.executable,
        "-m",
        "automation.l2_frames",
        interface,
        frame.hex(),
        check=False,
    )
    if oversized:
        ensure(
            result.returncode == 3 and "EMSGSIZE" in result.stderr,
            f"{point}: expected an MTU send failure, got {result.returncode}: {result.stderr}",
        )
    else:
        ensure(result.returncode == 0, f"{point}: raw fixture send failed: {result.stderr}")


def marker():
    return f"isp-stage03-{uuid.uuid4().hex}".encode()


def point_list(access, circuit):
    switch = circuit["switch"]
    by_point = {
        (circuit["cpe"], circuit["wan"]): False,
        (switch, circuit["port"]): False,
        (switch, access["switches"][switch]["uplink"]): True,
        (access["aggregation"]["node"], circuit["agg_port"]): True,
    }
    for bng, table in access["bngs"].items():
        end = table[circuit["subscriber"]]
        by_point[access["aggregation"]["node"], end["agg_port"]] = True
        by_point[bng, end["trunk"]] = True
        by_point[bng, end["inner"]] = False
    return by_point


def positive(directory, access, rows, circuit, size=None):
    token = marker()
    points = point_list(access, circuit)
    source = circuit["cpe"], circuit["wan"]
    frame = ethernet(token, circuit["mac"], size=size)
    with recording(directory, rows, points) as paths:
        transmit(rows, source, frame)
    tags = [(DOT1AD, circuit["s_vlan"]), (DOT1Q, circuit["c_vlan"])]
    for point, tagged in points.items():
        expect(
            paths,
            point,
            token,
            tags if tagged else [],
            DISCOVERY if size is None else SESSION,
            size,
        )
    if size is not None:
        # Veth/frame evidence omits the 4-byte Ethernet FCS.
        ensure(len(frame) == 14 + C_MTU, "invalid fixture Ethernet boundary")
        transmit(rows, source, ethernet(marker(), circuit["mac"], size=C_MTU + 1), oversized=True)


def drops(rows, point):
    node, interface = point
    allow = tc_filters(
        lambda *args: docker("exec", "--user", "0:0", rows[node]["Id"], *args),
        interface,
        stats=True,
    )
    rules = [item for item in allow if item["pref"] == DROP_PREF]
    ensure(len(rules) == 1, f"{point}: expected one runtime catch-all counter")
    action = rules[0]["options"]["actions"][0]
    return int(action["stats"]["packets"])


def negative_burst(directory, rows, source, guarded, listeners, fixtures, token):
    before = drops(rows, guarded)
    with recording(directory, rows, [source, *listeners]) as paths:
        for frame in fixtures.values():
            transmit(rows, source, frame)
    after = drops(rows, guarded)
    ensure(
        len(matching(paths[source], token)) == len(fixtures),
        f"{source}: not all injected fixtures were captured",
    )
    ensure(after - before >= len(fixtures), f"{guarded}: missing ingress drop counter evidence")
    ensure(
        not any(matching(paths[point], token) for point in listeners),
        f"{guarded}: invalid fixture leaked to an unrelated interface",
    )
    (directory / "counter.json").write_text(
        json.dumps(
            {
                "guarded": guarded,
                "before": before,
                "after": after,
                "cases": list(fixtures),
            },
            indent=2,
        )
    )


def negative(directory, access, rows):
    circuit, other = access["circuits"][:2]
    switch = circuit["switch"]
    source = circuit["cpe"], circuit["wan"]
    agg = access["aggregation"]["node"]
    switch_trunk = switch, access["switches"][switch]["uplink"]
    agg_trunk = agg, circuit["agg_port"]
    home_end = access["bngs"][circuit["home"]][circuit["subscriber"]]
    home = circuit["home"], home_end["inner"]
    other_wans = [(row["cpe"], row["wan"]) for row in access["circuits"][1:]]
    management = [(name, "eth0") for name in {circuit["cpe"], circuit["home"], switch, agg}]
    token = marker()
    with recording(
        directory / "cross-subscriber", rows, [source, home, *other_wans, *management]
    ) as paths:
        for target in (BROADCAST, other["mac"]):
            transmit(rows, source, ethernet(token, circuit["mac"], target))
    for point in (source, home):
        ensure(len(matching(paths[point], token)) == 2, f"{point}: positive controls failed")
    ensure(
        not any(matching(paths[point], token) for point in other_wans + management),
        "permitted subscriber frames leaked to another circuit or management",
    )

    cases = (
        ("customer", source, (switch, circuit["port"]), [home, *other_wans, *management]),
        ("trunk-at-agg", switch_trunk, agg_trunk, [home, *other_wans, *management]),
        ("trunk-at-asw", agg_trunk, switch_trunk, [source, *other_wans, *management]),
        (
            "trunk-at-bng",
            (agg, home_end["agg_port"]),
            (circuit["home"], home_end["trunk"]),
            [home, *other_wans, *management],
        ),
    )
    for name, sender, guarded, listeners in cases:
        token = marker()
        fixtures = negative_fixtures(circuit, other["mac"], token)
        negative_burst(
            directory / name,
            rows,
            sender,
            guarded,
            listeners,
            fixtures["customer" if name == "customer" else "trunk"],
            token,
        )


def exercise(access, rows, instance, verify_runtime):
    directory = evidence_dir(access, instance)
    evidence = {
        "L01": "NOT RUN",
        "L02": "NOT RUN",
        "L03": "NOT RUN",
        "L04": "NOT RUN",
        "L05": "NOT RUN",
        "ppp_mtu_mru_negotiation": "NOT RUN",
    }
    case = "L01"
    try:
        verify_runtime()
        evidence["L01"] = "PASS"
        for switch, case in (("asw-01", "L02"), ("asw-02", "L03")):
            circuits = [row for row in access["circuits"] if row["switch"] == switch]
            for circuit in circuits:
                positive(directory / circuit["subscriber"], access, rows, circuit)
            if circuits:
                evidence[case] = "PASS"
        case = "L04"
        isolation = directory / "isolation"
        isolation.mkdir(mode=0o700)
        negative(isolation, access, rows)
        evidence["L04"] = "PASS"
        case = "L05"
        positive(directory / "mtu", access, rows, access["circuits"][0], size=C_MTU)
        evidence["L05"] = "PASS"
    except (LabError, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        evidence[case] = "FAIL"
        evidence["error"] = str(exc)
        raise
    finally:
        (directory / "results.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(f"Layer 2 evidence: {directory} ({evidence})")
