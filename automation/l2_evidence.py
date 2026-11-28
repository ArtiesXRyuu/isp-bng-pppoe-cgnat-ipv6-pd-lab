"""Bounded lab-only packet captures and runtime L01–L05 evidence."""

import json
import re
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
    identity,
    negative_fixtures,
    pado,
)
from automation.lab_namespace import namespace_run
from automation.render_access import C_MTU
from automation.runtime import DOCKER, LabError, docker, local_docker_env
from automation.stage02 import ROOT

ARTIFACTS = ROOT / "artifacts"


def evidence_dir(access, instance):
    ARTIFACTS.mkdir(mode=0o700, exist_ok=True)
    ensure(not ARTIFACTS.is_symlink() and ARTIFACTS.is_dir(), "unsafe artifact root")
    directory = ARTIFACTS / f"l2-{access['profile']}-{instance}-{uuid.uuid4().hex[:8]}"
    directory.mkdir(mode=0o700)
    return directory


# Docker's timer is a remote backstop if the controller dies. Its stdin also
# lets the controller finish an ordinary capture early and reap tcpdump.
CAPTURE_SCRIPT = """
tcpdump "$@" &
child=$!
cleanup() { kill -TERM "$child" 2>/dev/null || :; wait "$child" || :; }
trap cleanup EXIT
trap 'exit 124' TERM HUP INT
IFS= read -r command && [ "$command" = stop ] || exit 1
kill -TERM "$child" || exit 1
wait "$child"
trap - EXIT
"""


def capture_command(row, interface, seconds, count):
    return [
        *DOCKER,
        "exec",
        "-i",
        "--user",
        "0:0",
        row["Id"],
        "timeout",
        "-k",
        "2s",
        f"{seconds}s",
        "sh",
        "-ec",
        CAPTURE_SCRIPT,
        "sh",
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


def ensure_running(workers):
    for proc, log in workers:
        ensure(
            proc.poll() is None and "packets captured" not in log.read_text(errors="replace"),
            f"capture exited unexpectedly: {log.read_text(errors='replace')}",
        )


def wait_ready(workers, deadline):
    while True:
        ensure_running(workers)
        ensure(time.monotonic() < deadline, "capture readiness deadline expired")
        if all("listening on " in log.read_text(errors="replace") for _, log in workers):
            return
        time.sleep(0.02)


def stop_captures(workers):
    # EOF without 'stop' is also understood by the remote cleanup trap.
    for proc, _ in workers:
        if proc.stdin is not None and not proc.stdin.closed:
            try:
                proc.stdin.close()
            except BrokenPipeError:
                pass
    deadline = time.monotonic() + 3
    for proc, _ in workers:
        try:
            proc.wait(max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(2)


def verify_capture(path, log, count, linktypes=(1,)):
    text = log.read_text(errors="replace")
    captured = re.search(r"(?m)^(\d+) packets? captured$", text)
    dropped = re.search(r"(?m)^(\d+) packets? dropped by kernel$", text)
    ensure(
        captured and dropped and int(dropped[1]) == 0,
        f"{path}: incomplete capture or kernel capture drops",
    )
    observed = sum(1 for _ in packets(path, linktypes))
    ensure(
        observed == int(captured[1]) and observed < count,
        f"{path}: pcap packet count mismatch or capture limit reached",
    )


@contextmanager
def recording(directory, rows, points, seconds=12, count=256, ready_timeout=8, linktypes=(1,)):
    ensure(
        1 <= seconds <= 60 and 1 <= ready_timeout <= 20 and 1 <= count <= 4096,
        "capture duration/count/readiness outside safe bounds",
    )
    directory.mkdir(mode=0o700, exist_ok=False)
    with ExitStack() as stack:
        workers, paths = [], {}
        started = time.monotonic()
        hard_limit = seconds + ready_timeout + 3
        try:
            for node, interface in dict.fromkeys(points):
                ensure(
                    time.monotonic() < started + ready_timeout, "capture readiness deadline expired"
                )
                name = f"{node}-{interface}"
                path, log = directory / f"{name}.pcap", directory / f"{name}.log"
                paths[node, interface] = path
                out = stack.enter_context(path.open("xb"))
                err = stack.enter_context(log.open("x"))
                proc = subprocess.Popen(
                    capture_command(rows[node], interface, hard_limit, count),
                    stdin=subprocess.PIPE,
                    stdout=out,
                    stderr=err,
                    env=local_docker_env(),
                )
                workers.append((proc, log))
            ensure(workers, "no capture points")
            wait_ready(workers, started + ready_timeout)
            deadline = time.monotonic() + seconds
            yield paths
            ensure(time.monotonic() <= deadline + 0.5, "capture activity deadline expired")
            # Reserve a drain interval within the original remote deadline.
            time.sleep(0.2)
            ensure(time.monotonic() < started + hard_limit - 1, "capture stop window expired")
            ensure_running(workers)
            for proc, _ in workers:
                proc.stdin.write(b"stop\n")
                proc.stdin.flush()
            for (proc, log), path in zip(workers, paths.values(), strict=True):
                remaining = max(0, started + hard_limit - time.monotonic())
                ensure(proc.wait(remaining) == 0, f"capture failed: {log.read_text()}")
                verify_capture(path, log, count, linktypes)
        finally:
            stop_captures(workers)


def capture_one(access, rows, instance, args):
    node = (args.node or "").lower()
    ensure(
        args.interface in specs(access).get(node, {}),
        "capture requires a configured access data-plane node/interface",
    )
    directory = evidence_dir(access, instance)
    with recording(
        directory / "capture",
        rows,
        [(node, args.interface)],
        args.seconds,
        args.count,
        args.ready_timeout,
    ):
        time.sleep(args.seconds)
    print(f"Capture evidence: {directory}")


def frames(path):
    return (frame for _, frame in packets(path))


def packets(path, linktypes=(1,)):
    with path.open("rb") as stream:
        header = stream.read(24)
        endian = {
            b"\xd4\xc3\xb2\xa1": "<",
            b"\xa1\xb2\xc3\xd4": ">",
            b"\x4d\x3c\xb2\xa1": "<",
            b"\xa1\xb2\x3c\x4d": ">",
        }.get(header[:4])
        ensure(endian and len(header) == 24, f"{path}: invalid pcap header")
        medium = struct.unpack_from(endian + "I", header, 20)[0] & 0xFFFF
        ensure(medium in linktypes, f"{path}: unsupported capture link type {medium}")
        major, minor = struct.unpack_from(endian + "HH", header, 4)
        snaplen = struct.unpack_from(endian + "I", header, 16)[0]
        ensure((major, minor) == (2, 4) and snaplen > 0, f"{path}: invalid pcap version or snaplen")
        while record := stream.read(16):
            ensure(len(record) == 16, f"{path}: truncated pcap record")
            captured, wire = struct.unpack_from(endian + "II", record, 8)
            ensure(
                (14 if medium == 1 else 1) <= captured <= min(snaplen, 65536) and captured == wire,
                f"{path}: invalid or truncated frame",
            )
            data = stream.read(captured)
            ensure(len(data) == captured, f"{path}: incomplete pcap frame")
            yield medium, data


def matching(path, marker, code=None):
    found = []
    for frame in frames(path):
        if marker not in frame:
            continue
        actual_code, correlation, _ = identity(frame)
        if (
            correlation.startswith(marker)
            and (describe(frame)[1] == SESSION or correlation == marker)
            and (code is None or actual_code == code)
        ):
            found.append(frame)
    return found


def expect(paths, point, marker, tags, ethertype, size=None, reference=None):
    code = identity(reference)[0] if reference is not None else None
    found = matching(paths[point], marker, code)
    ensure(found, f"{point}: expected marker absent in {paths[point]}")
    for frame in found:
        actual_tags, actual_type, actual_size = describe(frame)
        ensure(
            actual_tags == tags and actual_type == ethertype,
            f"{point}: unexpected on-wire tag order/type {actual_tags}/{actual_type:#x}",
        )
        ensure(size is None or actual_size == size, f"{point}: unexpected Ethernet payload size")
        if reference is not None:
            _, _, declared = identity(frame)
            offset = 12 + 4 * len(actual_tags)
            normalized = frame[:12] + frame[offset : offset + 8 + declared]
            ensure(
                normalized == reference,
                f"{point}: wrong MAC addresses or altered PPPoE fields",
            )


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


def wan(circuit):
    return circuit["cpe"], circuit["wan"]


def terminal(access, circuit, bng):
    return bng, access["bngs"][bng][circuit["subscriber"]]["inner"]


def wire_tags(circuit):
    return [(DOT1AD, circuit["s_vlan"]), (DOT1Q, circuit["c_vlan"])]


def monitor_wans(access, circuit):
    return [wan(row) for row in access["circuits"] if row != circuit]


def no_delivery(paths, points, token, code=None):
    leaked = [point for point in points if matching(paths[point], token, code)]
    ensure(not leaked, f"fixture leaked to unintended points: {leaked}")


def check_path(paths, points, token, circuit, frame, size=None):
    for point, tagged in points.items():
        expect(
            paths,
            point,
            token,
            wire_tags(circuit) if tagged else [],
            describe(frame)[1],
            size,
            reference=frame,
        )


def fdb_sample(access, rows, circuit, address):
    agg = access["aggregation"]
    asw = access["switches"][circuit["switch"]]
    switches = (
        (circuit["switch"], asw["bridge"], circuit["port"], circuit["c_vlan"]),
        (agg["node"], agg["bridge"], circuit["agg_port"], circuit["s_vlan"]),
    )
    evidence = []
    for node, bridge, port, vid in switches:
        dump = docker("exec", rows[node]["Id"], "bridge", "-j", "fdb", "show", "br", bridge)
        matches = [
            entry
            for entry in json.loads(dump.stdout)
            if entry.get("mac") == address and entry.get("vlan") == vid
        ]
        evidence.append((node, port, matches))
    return evidence


def verify_fdb(access, rows, circuit, address, learned):
    deadline = time.monotonic() + 1
    while True:
        evidence = fdb_sample(access, rows, circuit, address)
        if not learned:
            ensure(
                not any(matches for _, _, matches in evidence), f"{address}: unexpectedly learned"
            )
            return evidence
        if all(
            any(
                e["ifname"] == port and e.get("state") not in {"permanent", "static"}
                for e in matches
            )
            for _, port, matches in evidence
        ):
            return evidence
        ensure(time.monotonic() < deadline, f"{address}: expected per-VLAN FDB entry missing")
        time.sleep(0.05)


def mac_on(rows, point):
    node, interface = point
    output = docker("exec", rows[node]["Id"], "ip", "-j", "link", "show", "dev", interface)
    return json.loads(output.stdout)[0]["address"]


def reverse_points(access, circuit, bng, learned):
    points = point_list(access, circuit)
    if learned:
        for other, table in access["bngs"].items():
            if other == bng:
                continue
            peer = table[circuit["subscriber"]]
            del points[other, peer["trunk"]]
            del points[other, peer["inner"]]
            del points[access["aggregation"]["node"], peer["agg_port"]]
    return points


def forward(directory, access, rows, circuit, capture, size=None):
    token = marker()
    points = point_list(access, circuit)
    frame = ethernet(token, circuit["mac"], size=size)
    others = monitor_wans(access, circuit)
    with recording(directory, rows, [*points, *others], **capture) as paths:
        transmit(rows, wan(circuit), frame)
    check_path(paths, points, token, circuit, frame, size)
    no_delivery(paths, others, token)
    if size is not None:
        oversized_at(directory, rows, wan(circuit), circuit["mac"], BROADCAST)


def reverse(directory, access, rows, circuit, bng, capture, *, learned=True, size=None):
    token = marker()
    source = terminal(access, circuit, bng)
    source_mac = mac_on(rows, source)
    destination = (
        circuit["mac"] if learned else "02:" + bytes.fromhex(token[-10:].decode()).hex(":")
    )
    if not learned:
        ensure(
            destination not in {row["mac"] for row in access["circuits"]},
            "unknown-unicast fixture collided with a lab MAC",
        )
    frame = (
        pado(token, source_mac, destination)
        if size is None
        else ethernet(token, source_mac, destination, size=size)
    )
    points = reverse_points(access, circuit, bng, learned)
    all_points = point_list(access, circuit)
    unintended = list(all_points.keys() - points.keys()) + monitor_wans(access, circuit)
    with recording(directory, rows, [*points, *unintended], **capture) as paths:
        if size is None or learned:
            # PADO echoes this PADI's Host-Uniq. For session-format tests use a separate seed.
            seed = token if size is None else marker()
            transmit(rows, wan(circuit), ethernet(seed, circuit["mac"]))
        fdb = verify_fdb(access, rows, circuit, destination, learned)
        transmit(rows, source, frame)
    check_path(paths, points, token, circuit, frame, size)
    no_delivery(paths, unintended, token, identity(frame)[0])
    (directory / "fdb.json").write_text(
        json.dumps(
            {
                "destination": destination,
                "lookup": "learned" if learned else "unknown",
                "entries": fdb,
            },
            indent=2,
        )
    )
    if size is not None:
        oversized_at(directory, rows, source, source_mac, destination)


def oversized_at(directory, rows, point, source, destination):
    transmit(rows, point, ethernet(marker(), source, destination, size=C_MTU + 1), oversized=True)
    (directory / "oversize.json").write_text(
        json.dumps(
            {
                "rejected_at": point,
                "layer": "untagged AF_PACKET send before VLAN encapsulation",
                "payload_bytes": C_MTU + 1,
                "errno": "EMSGSIZE",
            },
            indent=2,
        )
    )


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


def verified_ingress(directory, rows, source, guarded, listeners, fixtures, capture):
    monitors = list(dict.fromkeys([source, guarded, *listeners]))
    before = drops(rows, guarded)
    with recording(directory, rows, monitors, **capture) as paths:
        for _, frame in fixtures.values():
            transmit(rows, source, frame)
    after = drops(rows, guarded)
    cases = {}
    try:
        for name, (token, frame) in fixtures.items():
            tags, ethertype, _ = describe(frame)
            offset = 12 + 4 * len(tags)
            reference = frame[:12] + frame[offset:]
            blocked_points = [point for point in listeners if point not in {source, guarded}]
            leaked = {
                f"{node}:{interface}": len(matching(paths[node, interface], token))
                for node, interface in blocked_points
            }
            cases[name] = {"marker": token.decode(), "forbidden_egress_counts": leaked}
            # AF_PACKET capture on the receiving veth precedes tc ingress.
            for point in (source, guarded):
                expect(paths, point, token, tags, ethertype, reference=reference)
            ensure(not any(leaked.values()), f"{guarded}: {name} leaked to forbidden interfaces")
        ensure(after - before >= len(fixtures), f"{guarded}: missing ingress drop counter evidence")
    finally:
        (directory / "counter.json").write_text(
            json.dumps(
                {
                    "guarded": guarded,
                    "before": before,
                    "after": after,
                    "cases": cases,
                },
                indent=2,
            )
        )


def trunk_paths(access):
    agg = access["aggregation"]["node"]
    by_access = {row["agg_port"]: row["switch"] for row in access["circuits"]}
    by_bng = {}
    for bng, table in access["bngs"].items():
        entry = next(iter(table.values()))
        by_bng[entry["agg_port"]] = (bng, entry["trunk"])
    for port, allowed in access["aggregation"]["ports"].items():
        if port in by_access:
            switch = by_access[port]
            peer = switch, access["switches"][switch]["uplink"]
        else:
            peer = by_bng[port]
        yield (agg, port), peer, {tuple(tag) for tag in allowed}


def unauthorized_pairs(circuits, allowed):
    pairs = {(c["s_vlan"], c["c_vlan"]) for c in circuits}
    cross = {(s, c) for s, _ in pairs for _, c in pairs} - pairs
    return {
        **{f"valid-foreign-s{s}-c{c}": (s, c) for s, c in sorted(pairs - allowed)},
        **{f"mismatched-s{s}-c{c}": (s, c) for s, c in sorted(cross - allowed)},
    }


def make_negatives(circuit, alternate, group, circuits=(), allowed=()):
    template = negative_fixtures(circuit, alternate["mac"], b"placeholder")[group]
    fixtures = {}
    for name in template:
        token = marker()
        fixtures[name] = (token, negative_fixtures(circuit, alternate["mac"], token)[group][name])
    if group == "customer":
        for name, tags in (
            ("foreign-c-vlan", [(DOT1Q, alternate["c_vlan"])]),
            ("foreign-pair", wire_tags(alternate)),
        ):
            token = marker()
            fixtures[name] = (token, ethernet(token, circuit["mac"], tags=tags))
    else:
        for name, (s, c) in unauthorized_pairs(circuits, allowed).items():
            token = marker()
            fixtures[name] = (
                token,
                ethernet(token, circuit["mac"], tags=[(DOT1AD, s), (DOT1Q, c)]),
            )
    return fixtures


def cross_subscriber(directory, access, rows, circuit, capture):
    home = terminal(access, circuit, circuit["home"])
    others = monitor_wans(access, circuit)
    management = [(node, "eth0") for node in specs(access)]
    # Destination entirely outside the source C-VLAN must not receive its unicast copy.
    targets = [BROADCAST] + [row["mac"] for row in access["circuits"] if row != circuit]
    fixtures = [(marker(), target) for target in targets]
    with recording(directory, rows, [wan(circuit), home, *others, *management], **capture) as paths:
        for token, target in fixtures:
            transmit(rows, wan(circuit), ethernet(token, circuit["mac"], target))
    for token, target in fixtures:
        for positive in (wan(circuit), home):
            expect(
                paths,
                positive,
                token,
                [],
                DISCOVERY,
                reference=ethernet(token, circuit["mac"], target),
            )
        no_delivery(paths, others + management, token)


def negative(directory, access, rows, capture, results):
    circuits = access["circuits"]
    # Monitor delivery at all CPE WANs and the BNG terminals relevant to each pair.
    wans = [wan(row) for row in circuits]
    for circuit in circuits:
        key = circuit["subscriber"]
        cross_subscriber(directory / f"cross-{key}", access, rows, circuit, capture)
        results[f"{key}/cross-subscriber"] = "PASS"
        alternate = next(row for row in circuits if row != circuit)
        fixtures = make_negatives(circuit, alternate, "customer")
        point = circuit["switch"], circuit["port"]
        terminals = [terminal(access, circuit, bng) for bng in access["bngs"]]
        management = [(n, "eth0") for n in {circuit["switch"], circuit["cpe"], circuit["home"]}]
        verified_ingress(
            directory / f"customer-{key}",
            rows,
            wan(circuit),
            point,
            [*wans, *terminals, *management],
            fixtures,
            capture,
        )
        results[f"{key}/customer-ingress"] = "PASS"
    for agg, peer, allowed in trunk_paths(access):
        circuit = next(row for row in circuits if (row["s_vlan"], row["c_vlan"]) in allowed)
        alternate = next(row for row in circuits if row != circuit)
        for source, guarded in ((agg, peer), (peer, agg)):
            key = "-".join(guarded)
            fixtures = make_negatives(circuit, alternate, "trunk", circuits, allowed)
            pairs = {
                tuple(vid for _, vid in describe(frame)[0][:2]) for _, frame in fixtures.values()
            }
            terminals = [
                terminal(access, row, bng)
                for bng in access["bngs"]
                for row in circuits
                if (row["s_vlan"], row["c_vlan"]) in pairs
            ]
            management = [(node, "eth0") for node in {source[0], guarded[0], circuit["home"]}]
            verified_ingress(
                directory / f"trunk-{key}",
                rows,
                source,
                guarded,
                [*wans, *terminals, *management],
                fixtures,
                capture,
            )
            results[f"{key}/trunk-ingress"] = "PASS"


def exercise(access, rows, instance, verify_runtime, capture=None):
    directory = evidence_dir(access, instance)
    evidence = dict.fromkeys(
        ("L01", "L02", "L03", "L04", "L05", "ppp_mtu_mru_negotiation"), "NOT RUN"
    )
    evidence["profile"] = access["profile"]
    evidence["subtests"] = {key: {} for key in ("L02", "L03", "L04", "L05")}
    capture = capture or {}
    case = "L01"
    subtest = None
    try:
        verify_runtime()
        evidence["L01"] = "PASS"
        for switch, case in (("asw-01", "L02"), ("asw-02", "L03")):
            for circuit in (row for row in access["circuits"] if row["switch"] == switch):
                key = circuit["subscriber"]
                subtest = f"{key}/forward-padi"
                forward(directory / f"{key}-forward", access, rows, circuit, capture)
                evidence["subtests"][case][subtest] = "PASS"
                for bng, table in access["bngs"].items():
                    role = table[key]["role"]
                    for learned in (True, False):
                        label = f"{key}-{bng}-{role}-{'learned' if learned else 'unknown'}"
                        subtest = label
                        reverse(
                            directory / label, access, rows, circuit, bng, capture, learned=learned
                        )
                        evidence["subtests"][case][subtest] = "PASS"
            if evidence["subtests"][case]:
                evidence[case] = "PASS"
        case, subtest = "L04", None
        negative(directory, access, rows, capture, evidence["subtests"][case])
        evidence[case] = "PASS"
        case = "L05"
        for circuit in access["circuits"]:
            key = circuit["subscriber"]
            subtest = f"{key}-mtu-forward"
            forward(directory / subtest, access, rows, circuit, capture, size=C_MTU)
            evidence["subtests"][case][subtest] = "PASS"
            for bng, table in access["bngs"].items():
                subtest = f"{key}-mtu-{bng}-{table[key]['role']}"
                reverse(directory / subtest, access, rows, circuit, bng, capture, size=C_MTU)
                evidence["subtests"][case][subtest] = "PASS"
        evidence[case] = "PASS"
    except (LabError, OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        evidence[case] = "FAIL"
        if subtest:
            evidence["subtests"][case][subtest] = "FAIL"
        evidence["error"] = str(exc)
        raise
    finally:
        (directory / "results.json").write_text(json.dumps(evidence, indent=2) + "\n")
        print(f"Layer 2 evidence: {directory} ({evidence})")
