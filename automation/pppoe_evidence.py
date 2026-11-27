"""Bounded daemon-traffic evidence. Shareable records omit authentication payloads."""

import json
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from ipaddress import IPv4Address
from tempfile import TemporaryDirectory

from automation.ipam.validate import load_inventory
from automation.l2_evidence import evidence_dir, packets, point_list, recording
from automation.l2_frames import DISCOVERY, DOT1AD, DOT1Q, SESSION, describe
from automation.lab_namespace import namespace_run
from automation.pppoe import (
    COLUMNS,
    SECRET_PATH,
    parse_sessions,
    poll,
    private_file,
    require,
    wait_session,
)
from automation.render_access import make_access_plan
from automation.render_pppoe import ICMP_PAYLOAD, RUN_DIR, SERVICE, TCP_MSS
from automation.runtime import LabError

DISCOVERY_CODES = {0x09: "PADI", 0x07: "PADO", 0x19: "PADR", 0x65: "PADS", 0xA7: "PADT"}
PPP_PROTOCOLS = {0xC021: "LCP", 0xC223: "CHAP", 0xC023: "PAP", 0x8021: "IPCP", 0x21: "IPv4"}
PPP_LINKTYPES = (1, 9, 12, 101, 113, 276)
TEST_PORT = 49153


def tags(data):
    result = {}
    while data:
        require(len(data) >= 4, "truncated discovery tag")
        tag, size = struct.unpack_from("!HH", data)
        require(size <= len(data) - 4, "truncated discovery value")
        if tag == 0:
            break
        if tag in {0x0101, 0x0102, 0x0103}:
            require(tag not in result, "duplicate discovery identity tag")
            result[tag] = data[4 : size + 4]
        data = data[size + 4 :]
    return result


def ipv4(data):
    if len(data) < 20 or data[0] >> 4 != 4:
        return {}
    offset = (data[0] & 15) * 4
    result = {"src_ip": str(IPv4Address(data[12:16])), "dst_ip": str(IPv4Address(data[16:20]))}
    if data[9] != 6 or offset < 20 or len(data) < offset + 20:
        return result
    tcp = data[offset:]
    result["ports"] = list(struct.unpack_from("!HH", tcp))
    result["tcp_flags"] = tcp[13]
    options = tcp[20 : (tcp[12] >> 4) * 4]
    while options:
        kind = options[0]
        if kind == 0:
            break
        if kind == 1:
            options = options[1:]
            continue
        if len(options) < 2 or not 2 <= options[1] <= len(options):
            break
        length = options[1]
        if kind == 2 and length == 4:
            result["mss"] = struct.unpack_from("!H", options, 2)[0]
        options = options[length:]
    return result


def ppp(data):
    if data.startswith(b"\xff\x03"):
        data = data[2:]
    if len(data) < 2:
        return {}
    proto = struct.unpack_from("!H", data)[0]
    if proto not in PPP_PROTOCOLS:
        return {}
    result = {"protocol": PPP_PROTOCOLS[proto]}
    payload = data[2:]
    if proto == 0x21:
        result.update(ipv4(payload))
    elif len(payload) >= 4:
        result["code"] = payload[0]
        if proto == 0xC021 and payload[0] in (1, 2):
            options = payload[4 : struct.unpack_from("!H", payload, 2)[0]]
            while len(options) >= 2 and 2 <= options[1] <= len(options):
                length = options[1]
                if options[0] == 1 and length == 4:
                    result["mru"] = struct.unpack_from("!H", options, 2)[0]
                options = options[length:]
    return result


def normalize(medium, frame):
    if medium in (12, 101):
        return {"protocol": "IPv4", **ipv4(frame)} if frame and frame[0] >> 4 == 4 else None
    if medium == 9:
        return ppp(frame) or None
    if medium in (113, 276):
        i = 14 if medium == 113 else 0
        offset = 16 if medium == 113 else 20
        if frame[i : i + 2] == b"\x08\x00":
            return {"protocol": "IPv4", **ipv4(frame[offset:])}
        return ppp(frame[offset:]) or None
    vlans, ethertype, length = describe(frame)
    if ethertype == 0x0800:
        return {"protocol": "IPv4", **ipv4(frame[14 + len(vlans) * 4 :])}
    if ethertype not in (DISCOVERY, SESSION):
        return None
    offset = 14 + len(vlans) * 4
    require(length >= 6, "truncated PPPoE header")
    version, code, sid, size = struct.unpack_from("!BBHH", frame, offset)
    require(version == 0x11 and size <= length - 6, "invalid PPPoE header")
    info = {"src": frame[6:12].hex(":"), "dst": frame[:6].hex(":"), "vlans": vlans, "sid": sid}
    data = frame[offset + 6 : offset + 6 + size]
    if ethertype == DISCOVERY and code in DISCOVERY_CODES:
        fields = tags(data)
        return {
            **info,
            "protocol": "discovery",
            "event": DISCOVERY_CODES[code],
            "service": fields.get(0x0101, b"").decode("ascii", errors="replace"),
            "ac": fields.get(0x0102, b"").decode("ascii", errors="replace"),
            "host_uniq": fields.get(0x0103, b"").hex(),
        }
    if ethertype == SESSION and sid and code == 0:
        return {**info, **ppp(data)}
    return None


def verify_discovery(events, mac, ac, nonce=None):
    if nonce is None:
        requests = [row for row in events if row.get("event") == "PADI" and row["src"] == mac]
        require(requests and requests[0]["host_uniq"], "missing PADI with Host-Uniq")
        nonce = requests[0]["host_uniq"]
    seq = {}
    position = -1
    for event in ("PADI", "PADO", "PADR", "PADS"):
        match = next(
            (
                (ix, row)
                for ix, row in enumerate(events)
                if ix > position and row.get("event") == event and row["host_uniq"] == nonce
            ),
            None,
        )
        require(match is not None, f"missing ordered, correlated {event}")
        position, row = match
        seq[event] = row
    server = seq["PADO"]["src"]
    require(
        seq["PADO"]["ac"] == ac and all(row["service"] == SERVICE for row in seq.values()),
        "unexpected Access Concentrator or Service-Name",
    )
    require(
        seq["PADI"]["src"] == seq["PADR"]["src"] == mac
        and seq["PADR"]["dst"] == server
        and seq["PADO"]["dst"] == seq["PADS"]["dst"] == mac
        and seq["PADS"]["src"] == server
        and seq["PADS"]["sid"] != 0,
        "incorrect PPPoE discovery endpoint or session context",
    )
    return nonce, server, seq["PADS"]["sid"]


def verify_negotiation(events, client, server, session):
    context = [
        row
        for row in events
        if row.get("sid") == session and {row.get("src"), row.get("dst")} == {client, server}
    ]
    offsets = []
    for protocol, code in (("LCP", 2), ("CHAP", 1), ("CHAP", 2), ("CHAP", 3), ("IPCP", 2)):
        found = next(
            (
                n
                for n, row in enumerate(context)
                if row.get("protocol") == protocol
                and row.get("code") == code
                and (not offsets or n > offsets[-1])
            ),
            None,
        )
        require(found is not None, f"missing ordered {protocol} code {code}")
        offsets.append(found)
    require(
        {
            row["src"]
            for row in context
            if row.get("protocol") == "LCP" and row.get("code") == 2 and row.get("mru") == 1492
        }
        == {client, server},
        "missing matched LCP MRU 1492 acknowledgments",
    )


@contextmanager
def collect(directory, fixture, points, *, seconds=40, count=1024, raw=False):
    directory.mkdir(mode=0o700)
    output = {}
    with TemporaryDirectory(dir=directory) as staging:
        from pathlib import Path

        target = directory / "raw" if raw else Path(staging) / "captures"
        with recording(
            target, fixture.rows, points, seconds=seconds, count=count, linktypes=PPP_LINKTYPES
        ) as paths:
            yield output
        for point, path in paths.items():
            output[point] = [
                row
                for medium, frame in packets(path, PPP_LINKTYPES)
                if (row := normalize(medium, frame)) is not None
            ]
    (directory / "protocol.json").write_text(
        json.dumps({":".join(key): rows for key, rows in output.items()}, indent=2) + "\n"
    )


def discover(directory, fixture, access, sub, *, raw=False, pap=False):
    circuit = fixture.book["subscribers"][sub]
    access_row = next(row for row in access["circuits"] if row["subscriber"] == sub)
    points = point_list(access, access_row)
    source = circuit["cpe"], circuit["wan"]
    fixture.disconnect(sub)
    with collect(directory, fixture, points, raw=raw) as evidence:
        fixture.connect(sub, once=True)
        session = wait_session(fixture, sub)
    nonce, server, sid = verify_discovery(
        evidence[source], circuit["mac"], fixture.book["bngs"][circuit["home"]]["ac"]
    )
    for point, tagged in points.items():
        replies = [
            row
            for row in evidence[point]
            if row.get("event") in {"PADO", "PADS"} and row.get("host_uniq") == nonce
        ]
        bng = point[0].startswith("bng-")
        standby_agg = point[0] == access["aggregation"]["node"] and point[1] in {
            access["bngs"][node][sub]["agg_port"]
            for node in access["bngs"]
            if node != circuit["home"]
        }
        if (bng and point[0] != circuit["home"]) or standby_agg:
            require(not replies, "unexpected standby BNG reply")
        else:
            expected = [(DOT1AD, circuit["s_vlan"]), (DOT1Q, circuit["c_vlan"])] if tagged else []
            require(
                replies and all(row["vlans"] == expected for row in replies),
                f"{point}: missing reply or wrong QinQ tags",
            )
    if not pap:
        verify_negotiation(evidence[source], circuit["mac"], server, sid)
    else:
        require(
            any(row.get("protocol") == "PAP" and row.get("code") == 2 for row in evidence[source]),
            "missing explicitly opted-in PAP acknowledgment",
        )
    return session


def negative(directory, fixture, sub, scenario):
    row = fixture.book["subscribers"][sub]
    node, iface = row["cpe"], row["wan"]
    point = node, iface
    fixture.disconnect(sub)
    password_changed = scenario in {"password", "unknown"}
    if password_changed:
        # Stash the original only inside the root-owned container.
        fixture.exec(node, "cp", "-p", SECRET_PATH, f"{RUN_DIR}/saved-secrets")
        name = "UNKNOWN-FIXTURE" if scenario == "unknown" else sub
        from secrets import token_hex

        secret = f"{name} {fixture.book['bngs'][row['home']]['ac']} {token_hex(24)} *\n"
        private_file(fixture.execute, fixture.rows[node], SECRET_PATH, secret)
    try:
        with collect(directory, fixture, [point], seconds=25) as events:
            fixture.connect(
                sub,
                once=True,
                user="UNKNOWN-FIXTURE" if scenario == "unknown" else None,
                service="invalid-fixture-service" if scenario == "service" else SERVICE,
            )
            poll(
                lambda: fixture.exec(node, "test", "-f", f"{RUN_DIR}/exit", check=False).returncode
                == 0,
                f"{scenario} pppd exit",
                20,
            )
            require(fixture.disconnected(sub), "negative fixture left usable IPv4 PPP state")
            require(
                not any(s["subscriber"] == sub for s in fixture.sessions()),
                "negative fixture left an active BNG session",
            )
        data = events[point]
        if scenario == "service":
            require(
                any(row.get("event") == "PADI" for row in data)
                and not any(row.get("event") == "PADO" for row in data),
                "missing invalid-service discovery rejection",
            )
        elif scenario == "pool":
            require(
                any(row.get("protocol") == "CHAP" and row.get("code") == 3 for row in data),
                "pool exhaustion did not reach successful CHAP",
            )
        else:
            require(
                any(row.get("protocol") == "CHAP" and row.get("code") == 4 for row in data),
                "missing CHAP failure",
            )
    finally:
        try:
            fixture.disconnect(sub)
        finally:
            if password_changed:
                fixture.exec(node, "mv", f"{RUN_DIR}/saved-secrets", SECRET_PATH)


def duplicate(directory, fixture, sub):
    original = fixture.book["subscribers"][sub]
    bng = original["home"]
    alternate = next(
        key
        for key, row in fixture.book["subscribers"].items()
        if key != sub and row["home"] == bng and row["account_status"] == "active"
    )
    node = fixture.book["subscribers"][alternate]["cpe"]
    first = wait_session(fixture, sub)
    fixture.disconnect(alternate)
    fixture.exec(node, "cp", "-p", SECRET_PATH, f"{RUN_DIR}/saved-secrets")
    try:
        secret = fixture.exec(original["cpe"], "cat", SECRET_PATH).stdout
        require(secret.split()[0] == sub, "invalid original fixture credential record")
        private_file(fixture.execute, fixture.rows[node], SECRET_PATH, secret)
        point = node, "wan0"
        with collect(directory, fixture, [point], seconds=30) as events:
            fixture.connect(alternate, once=True, user=sub)
            poll(
                lambda: fixture.exec(node, "test", "-f", f"{RUN_DIR}/exit", check=False).returncode
                == 0,
                "duplicate pppd exit",
                22,
            )
        require(fixture.disconnected(alternate), "duplicate session did not fail cleanly")
        require(
            wait_session(fixture, sub)["session_identity"] == first["session_identity"],
            "duplicate attempt replaced the original session",
        )
        require(
            any(row.get("protocol") == "CHAP" and row.get("code") == 4 for row in events[point]),
            "duplicate username did not reach CHAP denial",
        )
    finally:
        fixture.disconnect(alternate)
        fixture.exec(node, "mv", f"{RUN_DIR}/saved-secrets", SECRET_PATH)
        fixture.connect(alternate, once=True)
        wait_session(fixture, alternate)


def faults(directory, fixture, sub):
    circuit = fixture.book["subscribers"][sub]
    node, bng = circuit["cpe"], circuit["home"]
    original = wait_session(fixture, sub)
    with collect(directory / "disconnect", fixture, [(node, "wan0")]) as data:
        fixture.disconnect(sub)
    graceful = {
        "controlled_cleanup": True,
        "padt": any(frame.get("event") == "PADT" for frame in data[node, "wan0"]),
    }
    (directory / "termination.json").write_text(json.dumps(graceful))
    fixture.connect(sub, once=True)
    require(
        wait_session(fixture, sub)["session_identity"] != original["session_identity"],
        "reconnect did not establish a new session",
    )
    with collect(directory / "lcp", fixture, [(node, "wan0")], seconds=28) as events:
        require(fixture.worker(node, "fault-pause").returncode == 0, "could not pause pppd")
        try:

            def vacated():
                return not any(
                    row["username"] == sub
                    for row in parse_sessions(
                        fixture.cmd(bng, "show", "sessions", ",".join(COLUMNS))
                    )
                )

            poll(vacated, "LCP timeout removal at BNG", 21)
        finally:
            fixture.worker(node, "fault-resume")
            fixture.disconnect(sub)
    require(
        any(row.get("protocol") == "LCP" and row.get("code") == 9 for row in events[node, "wan0"]),
        "missing real LCP echo request",
    )
    fixture.connect(sub, once=True)
    wait_session(fixture, sub)
    fixture.stop(node, fault=True)
    poll(lambda: fixture.disconnected(sub), "CPE SIGKILL cleanup")
    fixture.disconnect(sub)
    fixture.connect(sub, once=True)
    wait_session(fixture, sub)


def data_path(directory, fixture, sub, raw=False):
    session = wait_session(fixture, sub)
    node, bng = session["cpe"], session["bng"]
    host, peer = fixture.book["subscribers"][sub]["host"], session["peer"]
    point = bng, session["bng_interface"]
    for size, expected in ((ICMP_PAYLOAD, True), (ICMP_PAYLOAD + 1, False)):
        ping = fixture.exec(
            host, "ping", "-4", "-M", "do", "-c", "1", "-W", "1", "-s", str(size), peer, check=False
        )
        require((ping.returncode == 0) == expected, f"unexpected IPv4 DF result for {size}")
    unreachable = fixture.exec(host, "ping", "-4", "-c", "1", "-W", "1", "192.0.2.123", check=False)
    require(unreachable.returncode != 0, "outside peer connectivity was permitted")
    server = (
        "import socket,sys; s=socket.socket(); s.settimeout(8);"
        "s.bind((sys.argv[1],int(sys.argv[2])));s.listen(1);"
        "c,a=s.accept(); c.settimeout(4); assert c.recv(16)==b'lab-probe';"
        "c.sendall(b'lab-ok'); print(a[0]); c.close(); s.close()"
    )
    client = (
        "import socket,sys; s=socket.create_connection((sys.argv[1],int(sys.argv[2])),4);"
        "s.sendall(b'lab-probe');assert s.recv(8)==b'lab-ok';s.close()"
    )
    with collect(directory, fixture, [point, (node, "wan0")], seconds=25, raw=raw) as events:
        with ThreadPoolExecutor(max_workers=1) as worker:
            listening = worker.submit(
                namespace_run,
                fixture.rows[bng],
                sys.executable,
                "-c",
                server,
                peer,
                str(TEST_PORT),
                timeout=12,
            )
            poll(
                lambda: fixture.exec(
                    bng, "ss", "-H", "-ltn", "sport", "=", f":{TEST_PORT}"
                ).stdout.strip(),
                "isolated PPP test listener",
                5,
            )
            namespace_run(fixture.rows[host], sys.executable, "-c", client, peer, str(TEST_PORT))
            require(
                listening.result().stdout.strip() == session["local"],
                "BNG did not observe CPE's dynamically assigned NAT source",
            )
    tcp = [
        row
        for row in events[node, "wan0"]
        if TEST_PORT in row.get("ports", ()) and row["tcp_flags"] & 2
    ]
    require(
        {row["tcp_flags"] & 0x12 for row in tcp} >= {2, 0x12}
        and all(0 < row.get("mss", 0) <= TCP_MSS for row in tcp),
        "missing bounded TCP SYN/SYN-ACK MSS evidence",
    )
    require(
        any(
            row.get("src_ip") == session["local"] and TEST_PORT in row.get("ports", ())
            for row in events[point]
        ),
        "PPP-interface capture lacks the translated TCP source",
    )


def acceptance(directory, fixture, access):
    result = dict.fromkeys(("P01", "P02", "P03", "P04", "P05"), "NOT RUN")
    meta = fixture.state()
    subscribers = list(fixture.book["subscribers"])
    eligible = [
        s
        for s in subscribers
        if meta["capacity"] or fixture.book["subscribers"][s]["account_status"] == "active"
    ]
    case = "P01"
    try:
        if meta["pap"]:
            discover(directory / "pap-explicit", fixture, access, eligible[0], pap=True)
            result["explicit_pap"] = "PASS"
            return
        if meta["pool_test"]:
            discover(directory / "pool-first", fixture, access, eligible[0])
            case = "P03"
            negative(directory / "pool-exhaustion", fixture, eligible[1], "pool")
            result["pool_exhaustion"] = "PASS"
            return
        for sub in eligible:
            session = discover(directory / sub, fixture, access, sub)
            node, peer = session["cpe"], session["peer"]
            fixture.exec(node, "ping", "-4", "-c", "1", "-W", "2", peer)
        result["P01"] = result["P02"] = "PASS"
        case = "P03"
        for scenario in ("password", "unknown", "service"):
            negative(directory / scenario, fixture, eligible[0], scenario)
        for suspended in set(subscribers) - set(eligible):
            negative(directory / f"{suspended}-suspended", fixture, suspended, "suspended")
        if not meta["capacity"]:
            result["P03"] = "PASS"
        case = "P04"
        duplicate(directory / "duplicate", fixture, eligible[1])
        fault_dir = directory / "faults"
        fault_dir.mkdir(mode=0o700)
        faults(fault_dir, fixture, eligible[1])
        result["P04"] = "PASS"
        case = "P05"
        for sub in eligible:
            if sub not in {s["subscriber"] for s in fixture.sessions()}:
                fixture.connect(sub, once=True)
                wait_session(fixture, sub)
        require(
            {s["subscriber"] for s in fixture.sessions()} == set(eligible),
            "concurrent active subscriber set differs from policy",
        )
        for sub in eligible:
            data_path(directory / f"{sub}-data", fixture, sub)
        if fixture.book["profile"] == "smoke" or meta["capacity"]:
            result["P05"] = "PASS"
        result["concurrent"] = len(eligible)
    except (LabError, OSError, ValueError, struct.error, KeyboardInterrupt):
        result[case] = "FAIL"
        raise
    finally:
        (directory / "results.json").write_text(json.dumps(result, indent=2) + "\n")


def service_action(fixture, args, instance):
    access = make_access_plan(
        fixture.book["profile"], load_inventory(fixture.path / "inventory.json")
    )
    action = args.action.removeprefix("pppoe-")
    if action == "status":
        print(json.dumps(fixture.status(), indent=2))
        return
    if action == "test":
        directory = evidence_dir(access, instance)
        acceptance(directory, fixture, access)
        print(f"PPPoE acceptance evidence: {directory}")
        return
    require(args.subscriber in fixture.book["subscribers"], "select an inventory subscriber")
    sub = args.subscriber
    if action in {"disconnect", "reconnect"}:
        fixture.disconnect(sub)
    if action in {"connect", "reconnect"}:
        fixture.connect(sub)
        print(json.dumps(wait_session(fixture, sub), indent=2))
    if action == "capture":
        meta = fixture.state()
        require(not (args.retain_raw and meta["pap"]), "raw PAP capture is prohibited")
        directory = evidence_dir(access, instance)
        discover(
            directory / f"{sub}-discovery",
            fixture,
            access,
            sub,
            raw=args.retain_raw,
            pap=meta["pap"],
        )
        data_path(directory / f"{sub}-data", fixture, sub, raw=args.retain_raw)
        print(f"PPPoE capture evidence: {directory}")
