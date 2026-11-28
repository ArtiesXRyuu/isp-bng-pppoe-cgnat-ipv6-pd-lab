"""Bounded daemon-traffic evidence. Shareable records omit authentication payloads."""

import json
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from ipaddress import IPv4Address, ip_interface
from tempfile import TemporaryDirectory

from automation.ipam.validate import load_inventory
from automation.ipv6_evidence import ipv6
from automation.l2_evidence import evidence_dir, packets, point_list, recording
from automation.l2_frames import DISCOVERY, DOT1AD, DOT1Q, SESSION, describe
from automation.lab_namespace import namespace_run
from automation.lifecycle import drop_packets, gateway, ping
from automation.pppoe import (
    COLUMNS,
    SECRET_PATH,
    guard_defaults,
    host_defaults,
    parse_sessions,
    poll,
    private_file,
    require,
    wait_session,
)
from automation.render_access import make_access_plan
from automation.render_pppoe import ICMP_PAYLOAD, PPP_DEVICE, PPP_IP_MTU, RUN_DIR, SERVICE, TCP_MSS
from automation.runtime import LabError
from automation.topology import make_plan

DISCOVERY_CODES = {0x09: "PADI", 0x07: "PADO", 0x19: "PADR", 0x65: "PADS", 0xA7: "PADT"}
PPP_PROTOCOLS = {
    0xC021: "LCP",
    0xC223: "CHAP",
    0xC023: "PAP",
    0x8021: "IPCP",
    0x21: "IPv4",
    0x8057: "IPv6CP",
    0x57: "IPv6",
}
PPP_LINKTYPES = (1, 9, 12, 101, 113, 276)
TEST_PORT = 49153


def tags(data, *, offer=False):
    result = {}
    while data:
        require(len(data) >= 4, "truncated discovery tag")
        tag, size = struct.unpack_from("!HH", data)
        require(size <= len(data) - 4, "truncated discovery value")
        if tag == 0:
            require(size == 0, "invalid end-of-list tag")
            break
        if tag in {0x0101, 0x0102, 0x0103, 0x0104}:
            value = data[4 : size + 4]
            if tag == 0x0101 and offer:
                result.setdefault(tag, []).append(value)
            else:
                require(tag not in result, "duplicate discovery identity tag")
                result[tag] = value
        data = data[size + 4 :]
    return result


def ipv4(data):
    if len(data) < 20 or data[0] >> 4 != 4:
        return {}
    offset = (data[0] & 15) * 4
    result = {"src_ip": str(IPv4Address(data[12:16])), "dst_ip": str(IPv4Address(data[16:20]))}
    result["ip_protocol"] = data[9]
    if data[9] == 17 and offset >= 20 and len(data) >= offset + 8:
        if struct.unpack_from("!H", data, 6)[0] & 0x1FFF == 0:
            result["ports"] = list(struct.unpack_from("!HH", data, offset))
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


def configure_options(protocol, data):
    # The digest preserves exact option bytes and order without exporting opaque options.
    result = {"options": sha256(data).hexdigest(), "option_types": [], "option_hashes": []}
    kinds = set()
    while data:
        require(len(data) >= 2 and 2 <= data[1] <= len(data), "invalid PPP option length")
        kind, size = data[:2]
        result["option_types"].append(kind)
        result["option_hashes"].append(sha256(data[:size]).hexdigest())
        value, data = data[2:size], data[size:]
        if protocol == "LCP" and kind == 1:
            require(size == 4 and kind not in kinds, "invalid or duplicate LCP MRU")
            result["mru"] = int.from_bytes(value, "big")
        if protocol == "LCP" and kind == 3:
            require(size >= 4 and kind not in kinds, "invalid or duplicate LCP authentication")
            auth = int.from_bytes(value[:2], "big")
            if auth in {0xC023, 0xC223}:
                require(size == (5 if auth == 0xC223 else 4), "invalid LCP authentication length")
            result["auth"] = [auth, *value[2:3]]
        if protocol == "IPCP" and kind == 3:
            require(size == 6 and kind not in kinds, "invalid or duplicate IPCP address")
            result["address"] = str(IPv4Address(value))
        if protocol == "IPv6CP" and kind == 1:
            require(size == 10 and kind not in kinds, "invalid or duplicate IPv6CP IID")
            result["interface_id"] = value.hex()
        kinds.add(kind)
    return result


def ppp(data):
    if data.startswith(b"\xff\x03"):
        data = data[2:]
    require(data, "missing PPP protocol field")
    width = 1 if data[0] & 1 else 2
    require(len(data) >= width and data[width - 1] & 1, "invalid PPP protocol field")
    proto = int.from_bytes(data[:width], "big")
    if proto not in PPP_PROTOCOLS:
        return {}
    protocol = PPP_PROTOCOLS[proto]
    result = {"protocol": protocol}
    payload = data[width:]
    if protocol == "IPv4":
        return {**result, **ipv4(payload)}
    if protocol == "IPv6":
        return ipv6(payload)
    require(len(payload) >= 4, f"truncated {protocol} control header")
    code, identifier, size = struct.unpack_from("!BBH", payload)
    require(4 <= size <= len(payload), f"invalid {protocol} control length")
    body = payload[4:size]
    result.update(code=code, identifier=identifier)
    if protocol in {"LCP", "IPCP", "IPv6CP"} and 1 <= code <= 4:
        result.update(configure_options(protocol, body))
    if protocol == "CHAP" and code in {1, 2}:
        require(body and 0 < body[0] < len(body), "invalid CHAP value length")
        if code == 2:
            require(body[0] == 16, "invalid CHAP-MD5 response length")
    if protocol == "PAP":
        if code == 1:
            require(body and body[0] + 1 < len(body), "invalid PAP request length")
            password_offset = body[0] + 1
            require(
                password_offset + 1 + body[password_offset] == len(body),
                "invalid PAP password length",
            )
        elif code in {2, 3}:
            require(body and body[0] + 1 == len(body), "invalid PAP result length")
    return result


def normalize(medium, frame):
    if medium in (12, 101):
        if frame and frame[0] >> 4 == 6:
            return ipv6(frame)
        return {"protocol": "IPv4", **ipv4(frame)} if frame and frame[0] >> 4 == 4 else None
    if medium == 9:
        return ppp(frame) or None
    if medium in (113, 276):
        i = 14 if medium == 113 else 0
        offset = 16 if medium == 113 else 20
        ethertype = frame[i : i + 2]
        if ethertype == b"\x08\x00":
            return {"protocol": "IPv4", **ipv4(frame[offset:])}
        if ethertype == b"\x86\xdd":
            return ipv6(frame[offset:])
        if ethertype == b"\x88\x0b":
            return ppp(frame[offset:]) or None
        return None
    vlans, ethertype, length = describe(frame)
    if ethertype == 0x0800:
        return {"protocol": "IPv4", **ipv4(frame[14 + len(vlans) * 4 :])}
    if ethertype == 0x86DD:
        return ipv6(frame[14 + len(vlans) * 4 :])
    if ethertype not in (DISCOVERY, SESSION):
        return None
    offset = 14 + len(vlans) * 4
    require(length >= 6, "truncated PPPoE header")
    version, code, sid, size = struct.unpack_from("!BBHH", frame, offset)
    require(version == 0x11 and size <= length - 6, "invalid PPPoE header")
    info = {"src": frame[6:12].hex(":"), "dst": frame[:6].hex(":"), "vlans": vlans, "sid": sid}
    data = frame[offset + 6 : offset + 6 + size]
    if ethertype == DISCOVERY and code in DISCOVERY_CODES:
        fields = tags(data, offer=code == 0x07)
        services = fields.get(0x0101, [] if code == 0x07 else b"")
        if isinstance(services, bytes):
            services = [services]
        services = [value.decode("ascii", errors="replace") for value in services]
        return {
            **info,
            "protocol": "discovery",
            "event": DISCOVERY_CODES[code],
            "services": services,
            "ac": fields.get(0x0102, b"").decode("ascii", errors="replace"),
            "host_uniq": fields.get(0x0103, b"").hex(),
            "cookie": sha256(fields[0x0104]).hexdigest() if 0x0104 in fields else None,
        }
    if ethertype == SESSION:
        require(0 < sid < 0xFFFF and code == 0, "invalid PPPoE session header")
        decoded = ppp(data)
        return {**info, **decoded} if decoded else None
    return None


def verify_discovery(events, mac, ac, nonce=None, server=None):
    phase = None
    offers = {}
    established = None
    requested = None
    for row in events:
        event = row.get("event")
        if event not in {"PADI", "PADO", "PADR", "PADS"}:
            continue
        outbound = event in {"PADI", "PADR"}
        client = row["src" if outbound else "dst"]
        if nonce and row["host_uniq"] == nonce:
            require(client == mac, "incorrect PPPoE discovery client direction")
        if client != mac:
            continue
        if event == "PADI" and nonce is None:
            nonce = row["host_uniq"]
        if not nonce or row["host_uniq"] != nonce:
            if event == "PADI":
                phase, requested = None, None
                offers.clear()
            continue
        endpoint = row["dst" if outbound else "src"]
        services = row.get("services", [row.get("service")])
        require(
            (SERVICE in services if event == "PADO" else services == [SERVICE])
            and (event not in {"PADO", "PADS"} or row["ac"] == ac),
            "unexpected Access Concentrator or Service-Name",
        )
        require(
            (0 < row["sid"] < 0xFFFF if event == "PADS" else row["sid"] == 0)
            and (
                endpoint == "ff:ff:ff:ff:ff:ff"
                if event == "PADI"
                else not int(endpoint[:2], 16) & 1 and (server is None or endpoint == server)
            ),
            "incorrect PPPoE discovery endpoint or session context",
        )
        if event == "PADI":
            if phase not in {"PADI", "PADO"}:
                offers.clear()
                requested = None
            phase = "PADI"
        elif event == "PADO":
            require(phase in {"PADI", "PADO", "PADR", "PADS"}, "missing ordered PADI")
            offers.setdefault(endpoint, set()).add(row.get("cookie"))
            if phase == "PADI":
                phase = "PADO"
        elif event == "PADR":
            exchange = endpoint, row.get("cookie")
            require(
                (phase in {"PADO", "PADR", "PADS"} and exchange[1] in offers.get(endpoint, ()))
                or (phase == "PADI" and exchange == requested),
                "missing ordered PADO with matching AC-Cookie",
            )
            require(requested in (None, exchange), "conflicting PADR within discovery attempt")
            requested = exchange
            if phase != "PADS":
                phase = "PADR"
        else:
            require(phase in {"PADR", "PADS"} and requested[0] == endpoint, "missing ordered PADR")
            candidate = nonce, endpoint, row["sid"]
            require(established in (None, candidate), "conflicting PADS session identities")
            established, phase = candidate, "PADS"
    require(established is not None and phase == "PADS", "missing ordered PADI/PADO/PADR/PADS")
    return established


def after_pads(events, context):
    nonce, server, sid = context
    for index, row in enumerate(events):
        if row.get("event") == "PADS" and (row["host_uniq"], row["src"], row["sid"]) == context:
            for stop in range(index + 1, len(events)):
                item = events[stop]
                if (
                    item.get("event") == "PADI"
                    and item["src"] == row["dst"]
                    or item.get("event") == "PADT"
                    and item["sid"] == sid
                    and {item["src"], item["dst"]} == {row["dst"], server}
                ):
                    return events[index + 1 : stop]
            return events[index + 1 :]
    raise LabError(f"missing PADS for Host-Uniq {nonce}")


def session_context(events, client, server, session):
    return [
        row
        for row in events
        if row.get("sid") == session
        and (row.get("src"), row.get("dst")) in {(client, server), (server, client)}
    ]


def configured(events, protocol, endpoints):
    pending, agreed, negatives = {}, {}, {}
    for row in events:
        code = row.get("code")
        if row.get("protocol") != protocol or code not in {1, 2, 3, 4}:
            continue
        source = row["src"] if code == 1 else row["dst"]
        require(
            source in endpoints and "identifier" in row and "options" in row,
            f"invalid {protocol} summary",
        )
        key = row["identifier"], row["options"]
        request = pending.get(source)
        if code == 1:
            if source in agreed and key != agreed[source][0]:
                del agreed[source]
            pending[source] = row
            negatives.pop(source, None)
        elif code == 2:
            require(
                request is not None and key == (request["identifier"], request["options"]),
                f"unmatched {protocol} Configure-Ack",
            )
            agreed[source] = key, row
        else:
            if request is None and negatives.get(source) == (code, key):
                continue
            require(
                request is not None and row["identifier"] == request["identifier"],
                f"unmatched {protocol} Configure-Nak/Reject",
            )
            if code == 4:
                originals = iter(request["option_hashes"])
                require(
                    row["option_hashes"]
                    and all(value in originals for value in row["option_hashes"]),
                    f"invalid {protocol} Configure-Reject options",
                )
            else:
                requested = request["option_types"]
                originals = iter(requested)
                echoed = set(request["option_hashes"]) & set(row["option_hashes"])
                require(
                    row["option_types"]
                    and not echoed
                    and all(kind in originals for kind in row["option_types"] if kind in requested),
                    f"invalid {protocol} Configure-Nak options",
                )
            pending.pop(source)
            negatives[source] = code, key
            agreed.pop(source, None)
    require(set(agreed) == set(endpoints), f"incomplete bidirectional {protocol}")
    return {source: row for source, (_, row) in agreed.items()}


def authentication(events, client, server, protocol="CHAP"):
    identifier, response, outcome = None, False, None
    for row in events:
        if row.get("protocol") != protocol:
            continue
        code, current = row["code"], row["identifier"]
        if protocol == "CHAP" and code == 1:
            require(
                row["src"] == server and row["dst"] == client, "incorrect CHAP challenge direction"
            )
            require(outcome is None, "multiple CHAP attempts in session evidence")
            if current != identifier:
                identifier, response = current, False
        elif (protocol, code) in {("CHAP", 2), ("PAP", 1)}:
            require(
                row["src"] == client and row["dst"] == server,
                f"incorrect {protocol} response direction",
            )
            if protocol == "PAP" and outcome is None:
                identifier = current
            require(identifier == current, f"unmatched {protocol} response identifier")
            response = True
        else:
            require(
                code in ({3, 4} if protocol == "CHAP" else {2, 3})
                and row["src"] == server
                and row["dst"] == client
                and response
                and identifier == current
                and outcome in (None, code),
                f"unmatched {protocol} result or incorrect direction",
            )
            outcome = code
    require(outcome is not None, f"incomplete {protocol} authentication")
    return outcome


def verify_negotiation(
    events, client, server, session, expected=None, *, pap=False, reject=False, auth_only=False
):
    context = session_context(events, client, server, session)
    method = "PAP" if pap else "CHAP"
    require(
        not any(row.get("protocol") == ("CHAP" if pap else "PAP") for row in context),
        "unexpected authentication protocol",
    )
    start = next(
        (i for i, row in enumerate(context) if row.get("protocol") == method), len(context)
    )
    lcp = configured(context[:start], "LCP", (client, server))
    require(
        all(row.get("mru") == PPP_IP_MTU for row in lcp.values()), "incorrect negotiated LCP MRU"
    )
    require(
        "auth" not in lcp[client] and lcp[server].get("auth") == ([0xC023] if pap else [0xC223, 5]),
        "unexpected LCP authentication option",
    )
    ipcp = next((i for i, row in enumerate(context) if row.get("protocol") == "IPCP"), len(context))
    require(
        start < ipcp
        and not any(
            row.get("protocol") == "LCP" and row.get("code") in {1, 2, 3, 4}
            for row in context[start:]
        ),
        "authentication before completed LCP or conflicting LCP renegotiation",
    )
    verdict = authentication(context[start:], client, server, method)
    require(
        authentication(context[start:ipcp], client, server, method) == verdict,
        f"{method} did not complete before IPCP",
    )
    require(
        verdict == ((3 if pap else 4) if reject else (2 if pap else 3)),
        f"unexpected {method} result",
    )
    if reject:
        require(ipcp == len(context), "IPCP after authentication denial")
        return None
    if auth_only:
        return None
    addresses = configured(context[ipcp:], "IPCP", (client, server))
    pair = tuple(addresses[endpoint].get("address") for endpoint in (client, server))
    require(
        all(address and address != "0.0.0.0" for address in pair) and pair[0] != pair[1],
        "invalid IPCP address pair",
    )
    require(expected is None or pair == expected, "IPCP wire addresses disagree with live session")
    return pair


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
    home = circuit["home"]
    terminal = access["bngs"][home][sub]["inner"]
    server = json.loads(fixture.exec(home, "ip", "-j", "link", "show", "dev", terminal).stdout)[0][
        "address"
    ]
    with collect(directory, fixture, points, raw=raw) as evidence:
        nonce = fixture.connect(sub, once=True)
        session = wait_session(fixture, sub)
    ac = fixture.book["bngs"][home]["ac"]
    context = verify_discovery(evidence[source], circuit["mac"], ac, nonce, server)
    for point, tagged in points.items():
        rows = [row for row in evidence[point] if row.get("host_uniq") == nonce]
        standby = point[0].startswith("bng-") and point[0] != home
        standby |= point[0] == access["aggregation"]["node"] and point[1] in {
            access["bngs"][node][sub]["agg_port"] for node in access["bngs"] if node != home
        }
        expected = [(DOT1AD, circuit["s_vlan"]), (DOT1Q, circuit["c_vlan"])] if tagged else []
        require(
            rows and all(row["vlans"] == expected for row in rows),
            f"{point}: missing or incorrect QinQ evidence",
        )
        if standby:
            require(
                any(
                    row["event"] == "PADI"
                    and row["src"] == circuit["mac"]
                    and row["dst"] == "ff:ff:ff:ff:ff:ff"
                    and row["sid"] == 0
                    for row in rows
                )
                and not any(
                    row.get("event") in {"PADO", "PADS"} and row["dst"] == circuit["mac"]
                    for row in evidence[point]
                ),
                f"{point}: missing forward PADI or unexpected standby reply",
            )
        else:
            require(
                verify_discovery(rows, circuit["mac"], ac, nonce, server) == context,
                f"{point}: discovery differs from CPE session context",
            )
            scoped = after_pads(evidence[point], context)
            session_rows = session_context(scoped, circuit["mac"], server, context[2])
            require(
                all(row["vlans"] == expected for row in session_rows),
                f"{point}: wrong QinQ tags for PPP session",
            )
            verify_negotiation(
                session_rows,
                circuit["mac"],
                server,
                context[2],
                (session["local"], session["peer"]),
                pap=pap,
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
            nonce = fixture.connect(
                sub,
                once=True,
                user="UNKNOWN-FIXTURE" if scenario == "unknown" else None,
                service="invalid-fixture-service" if scenario == "service" else SERVICE,
                expected=False,
                refresh=not password_changed,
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
        home = row["home"]
        if scenario == "service":
            require(
                any(
                    item.get("event") == "PADI"
                    and item["src"] == row["mac"]
                    and item["dst"] == "ff:ff:ff:ff:ff:ff"
                    and item["sid"] == 0
                    and item["host_uniq"] == nonce
                    and item["services"] == ["invalid-fixture-service"]
                    for item in data
                )
                and not any(
                    item.get("event") in {"PADO", "PADS"} and item["dst"] == row["mac"]
                    for item in data
                ),
                "missing invalid-service discovery rejection",
            )
        else:
            exchange = verify_discovery(data, row["mac"], fixture.book["bngs"][home]["ac"], nonce)
            verify_negotiation(
                after_pads(data, exchange),
                row["mac"],
                exchange[1],
                exchange[2],
                reject=scenario != "pool",
                auth_only=scenario == "pool",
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
        circuit = fixture.book["subscribers"][alternate]
        point = node, circuit["wan"]
        with collect(directory, fixture, [point], seconds=30) as events:
            nonce = fixture.connect(alternate, once=True, user=sub, expected=False, refresh=False)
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
        exchange = verify_discovery(
            events[point], circuit["mac"], fixture.book["bngs"][bng]["ac"], nonce
        )
        verify_negotiation(
            after_pads(events[point], exchange),
            circuit["mac"],
            exchange[1],
            exchange[2],
            reject=True,
        )
    finally:
        fixture.disconnect(alternate)
        fixture.exec(node, "mv", f"{RUN_DIR}/saved-secrets", SECRET_PATH)
        fixture.connect(alternate, once=True)
        wait_session(fixture, alternate)


def wrong_circuit(directory, fixture, sub):
    original = fixture.book["subscribers"][sub]
    home = original["home"]
    bng = fixture.book["bngs"][home]
    alternate, circuit = next(
        (key, row)
        for key, row in fixture.book["subscribers"].items()
        if key != sub and row["home"] == home and row["account_status"] == "active"
    )
    active = {session["subscriber"] for session in fixture.sessions()}
    node, point = circuit["cpe"], (circuit["cpe"], circuit["wan"])
    for key in (sub, alternate):
        fixture.disconnect(key)
    fixture.exec(node, "cp", "-p", SECRET_PATH, f"{RUN_DIR}/saved-secrets")
    try:
        secret = fixture.exec(original["cpe"], "cat", SECRET_PATH).stdout
        private_file(fixture.execute, fixture.rows[node], SECRET_PATH, secret)

        def service_result():
            rows = parse_sessions(fixture.cmd(home, "show", "sessions", ",".join(COLUMNS)))
            return next(
                (row for row in rows if row["username"] == sub and row["state"] == "active"), None
            )

        with collect(directory, fixture, [point], seconds=35) as events:
            nonce = fixture.connect(alternate, once=True, user=sub, expected=False, refresh=False)
            poll(
                lambda: service_result()
                or fixture.exec(node, "test", "-f", f"{RUN_DIR}/exit", check=False).returncode == 0,
                "wrong-circuit authentication outcome",
            )
            admitted = service_result()
            if admitted:
                require(
                    admitted["inbound-if"] == bng["interfaces"][alternate]
                    and admitted["calling-sid"].lower() == circuit["mac"],
                    "wrong-circuit result did not originate on the selected terminal",
                )
                pair = admitted["ip"], bng["peer"]
                poll(
                    lambda: fixture.address(node, PPP_DEVICE) == pair
                    and fixture.address(home, admitted["ifname"]) == pair[::-1],
                    "wrong-circuit live IPCP endpoints",
                )
        exchange = verify_discovery(events[point], circuit["mac"], bng["ac"], nonce)
        _, server, sid = exchange
        negotiation = after_pads(events[point], exchange)
        if admitted:
            verify_negotiation(negotiation, circuit["mac"], server, sid, pair)
            raise LabError("RADIUS admitted valid credentials on the wrong circuit")
        else:
            verify_negotiation(negotiation, circuit["mac"], server, sid, reject=True)
            outcome = "CHAP DENIED"
        (directory / "result.json").write_text(json.dumps({"outcome": outcome}) + "\n")
        return outcome
    finally:
        fixture.disconnect(alternate)
        fixture.exec(node, "mv", f"{RUN_DIR}/saved-secrets", SECRET_PATH)
        for key in (sub, alternate):
            if key in active:
                fixture.connect(key, once=True)
                wait_session(fixture, key)


def exercise_isolation(directory, fixture, sub, *, active=None, other_ppp=None):
    circuit = fixture.book["subscribers"][sub]
    node, host = circuit["cpe"], circuit["host"]
    peer = fixture.book["bngs"][circuit["home"]]["peer"]
    other = next(row for key, row in fixture.book["subscribers"].items() if key != sub)
    plan = make_plan(fixture.book["profile"], load_inventory(fixture.path / "inventory.json"))
    other_end = next(
        end
        for link in plan["links"]
        for end in link["endpoints"]
        if end["node"].lower() == other["host"]
    )
    internet = next(
        end for link in plan["links"] for end in link["endpoints"] if end["node"] == "INTERNET-01"
    )
    simulated = next(
        str(ip_interface(value).ip)
        for value in internet["addresses"]
        if ip_interface(value).version == 4
    )
    other_lan = "198.51.100.250"
    if other_ppp is None:
        other_ppp = next(
            (s["local"] for s in fixture.status()["sessions"] if s["subscriber"] != sub),
            fixture.book["bngs"][other["home"]]["end"],
        )
    destinations = ["192.0.2.123", other_ppp, other_lan]
    if not fixture.cgnat:
        destinations.insert(0, simulated)
    defaults = host_defaults(fixture.book, plan)
    lan = node, circuit["lan"]
    other_path = other["host"], other_end["interface"]
    forbidden = [(node, "wan0"), (node, "eth0"), (host, "eth0"), other_path]
    before_lan = drop_packets(fixture.rows[node], "ppp_lan_drop")
    before_local = drop_packets(fixture.rows[node], "ppp_output_drop")
    fixture.exec(other_path[0], "ip", "-4", "addr", "add", f"{other_lan}/32", "dev", other_path[1])
    try:
        with collect(directory, fixture, [lan, *forbidden], seconds=45) as events:
            for endpoint in (host, node):
                for target in ("2001:db8:ffff:fffe::123", "2001:db8:dead:1::123"):
                    route = fixture.exec(endpoint, "ip", "-6", "route", "get", target, check=False)
                    require(
                        route.returncode == 2 and "unreachable" in route.stderr.lower(),
                        f"{endpoint}: unexpected IPv6 route to {target}",
                    )
                for family, canary in ((4, gateway(plan)), (6, "fe80::123")):
                    counter = f"mgmt{family}_drop"
                    before = drop_packets(fixture.rows[endpoint], counter)
                    require(
                        ping(fixture.rows[endpoint], "eth0", canary).returncode != 0
                        and drop_packets(fixture.rows[endpoint], counter) > before,
                        f"{endpoint}: IPv{family} management drop was not observed",
                    )
                for target in [*destinations, peer]:
                    probe = fixture.exec(
                        endpoint, "ping", "-4", "-c", "1", "-W", "1", target, check=False
                    )
                    permit = bool(active) and target == peer
                    require(
                        (probe.returncode == 0) == permit,
                        f"{endpoint}: unexpected IPv4 result for {target}",
                    )
                    if endpoint == node and not active:
                        route = fixture.exec(node, "ip", "-4", "route", "get", target, check=False)
                        require(
                            route.returncode == 2 and "unreachable" in route.stderr.lower(),
                            f"{node}: unexpected route to {target} while disconnected",
                        )
                for family in ("-4", "-6"):
                    routes = json.loads(
                        fixture.exec(
                            endpoint, "ip", family, "-j", "route", "show", "table", "all", "default"
                        ).stdout
                    )
                    guard_defaults(
                        endpoint,
                        "cpe" if endpoint == node else "host",
                        family,
                        routes,
                        True,
                        defaults,
                    )
        denied = destinations if active else [*destinations, peer]
        require(
            set(denied)
            <= {
                item["dst_ip"]
                for item in events[lan]
                if item.get("src_ip") == circuit["host_ip"] and item.get("ip_protocol") == 1
            },
            "missing HOST ICMP probes on CPE LAN ingress",
        )
        for point in forbidden:
            require(
                not any(item.get("dst_ip") in denied for item in events[point]),
                f"{point}: forbidden packet observed outside subscriber LAN",
            )
        if active:
            require(
                drop_packets(fixture.rows[node], "ppp_lan_drop") - before_lan >= len(denied)
                and drop_packets(fixture.rows[node], "ppp_output_drop") - before_local
                >= len(denied),
                "missing forwarded and local peer-only firewall drops",
            )
        if not active:
            require(fixture.disconnected(sub), "offline isolation check found usable PPP state")
    finally:
        fixture.exec(
            other_path[0], "ip", "-4", "addr", "del", f"{other_lan}/32", "dev", other_path[1]
        )


def nat_records(fixture, sub, session):
    circuit = fixture.book["subscribers"][sub]
    data = fixture.exec(
        circuit["cpe"],
        "conntrack",
        "-L",
        "-f",
        "ipv4",
        "-s",
        circuit["host_ip"],
        "-d",
        session["peer"],
        "--reply-dst",
        session["local"],
        "-o",
        "extended",
    ).stdout
    return {
        protocol
        for protocol in ("tcp", "udp", "icmp")
        if any(protocol in line.split()[:2] for line in data.splitlines())
    }


def bng_failure(directory, fixture, sub):
    home = fixture.book["subscribers"][sub]["home"]
    up = {s["subscriber"] for s in fixture.sessions() if s["bng"] == home}
    remaining = {s["subscriber"] for s in fixture.sessions() if s["bng"] != home}
    fixture.stop(home, fault=True)
    try:
        status = fixture.status()
        require(
            status["bngs"][home] == "unavailable"
            and {s["subscriber"] for s in status["sessions"]} == remaining
            and not status["clients"][sub]["ready"],
            "BNG loss was hidden from health status",
        )
        poll(lambda: fixture.disconnected(sub), "CPE cleanup after BNG loss", 30)
        exercise_isolation(directory, fixture, sub)
    finally:
        for key in up:
            fixture.disconnect(key)
        fixture.start(home, "bng")
        poll(lambda: fixture.listeners_ready(home), "BNG listener restart", 15)
        for key in up:
            fixture.connect(key, once=True)
            wait_session(fixture, key)


def faults(directory, fixture, sub):
    circuit = fixture.book["subscribers"][sub]
    node, bng = circuit["cpe"], circuit["home"]
    original = wait_session(fixture, sub)
    data_path(directory / "old-nat", fixture, sub)
    host = circuit["host"]
    namespace_run(
        fixture.rows[host],
        sys.executable,
        "-c",
        "import socket,sys; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
        "s.sendto(b'lab-probe',(sys.argv[1],49154))",
        original["peer"],
    )
    fixture.exec(host, "ping", "-4", "-c", "1", "-W", "1", original["peer"])
    require(
        nat_records(fixture, sub, original) == {"tcp", "udp", "icmp"},
        "missing original session TCP, UDP or ICMP NAT records",
    )
    with collect(directory / "disconnect", fixture, [(node, "wan0")]) as data:
        fixture.disconnect(sub)
    graceful = {
        "controlled_cleanup": True,
        "padt": any(frame.get("event") == "PADT" for frame in data[node, "wan0"]),
    }
    (directory / "termination.json").write_text(json.dumps(graceful))
    require(not nat_records(fixture, sub, original), "old session NAT records survived disconnect")
    exercise_isolation(directory / "graceful-isolation", fixture, sub)
    fixture.connect(sub, once=True)
    reconnected = wait_session(fixture, sub)
    require(
        reconnected["session_identity"] != original["session_identity"],
        "reconnect did not establish a new session",
    )
    require(not nat_records(fixture, sub, original), "old NAT records carried over to reconnect")
    exercise_isolation(directory / "reconnect-isolation", fixture, sub, active=reconnected)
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
    require(not fixture.status()["clients"][sub]["ready"], "unexpected pppd exit reported ready")
    exercise_isolation(directory / "sigkill-isolation", fixture, sub)
    fixture.disconnect(sub)
    fixture.connect(sub, once=True)
    wait_session(fixture, sub)
    require(fixture.worker(node, "fault-supervisor").returncode == 0, "could not stop supervisor")
    poll(
        lambda: not fixture.started(node) and fixture.address(node, PPP_DEVICE) is None,
        "worker termination after supervisor loss",
    )
    require(not fixture.status()["clients"][sub]["ready"], "supervisor failure reported ready")
    fixture.disconnect(sub)
    exercise_isolation(directory / "supervisor-isolation", fixture, sub)
    fixture.connect(sub, once=True)
    wait_session(fixture, sub)


def data_path(directory, fixture, sub, raw=False, *, small=False):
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
    port = str(TEST_PORT + int(small))
    server = (
        "import socket,sys; s=socket.socket(); s.settimeout(8);"
        "s.bind((sys.argv[1],int(sys.argv[2])));s.listen(1);"
        "c,a=s.accept(); c.settimeout(4); assert c.recv(16)==b'lab-probe';"
        "c.sendall(b'lab-ok'); print(a[0]); c.close(); s.close()"
    )
    client = (
        "import socket,sys; s=socket.socket(); s.settimeout(4)\n"
        "if int(sys.argv[3]): s.setsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG,1200)\n"
        "s.connect((sys.argv[1],int(sys.argv[2])));"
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
                port,
                timeout=12,
            )
            poll(
                lambda: fixture.exec(
                    bng, "ss", "-H", "-ltn", "sport", "=", f":{port}"
                ).stdout.strip(),
                "isolated PPP test listener",
                5,
            )
            namespace_run(
                fixture.rows[host], sys.executable, "-c", client, peer, port, str(int(small))
            )
            require(
                listening.result().stdout.strip() == session["local"],
                "BNG did not observe CPE's dynamically assigned NAT source",
            )
    tcp = [
        row
        for row in events[node, "wan0"]
        if int(port) in row.get("ports", ()) and row["tcp_flags"] & 2
    ]
    require(
        {row["tcp_flags"] & 0x12 for row in tcp} >= {2, 0x12}
        and all(0 < row.get("mss", 0) <= TCP_MSS for row in tcp),
        "missing bounded TCP SYN/SYN-ACK MSS evidence",
    )
    require(
        any(
            row.get("src_ip") == session["local"] and int(port) in row.get("ports", ())
            for row in events[point]
        ),
        "PPP-interface capture lacks the translated TCP source",
    )
    if small:
        require(
            all(row.get("mss") == 1200 for row in tcp if row["tcp_flags"] & 0x12 == 2),
            "forward clamp altered the lower advertised MSS",
        )


def acceptance(directory, fixture, access):
    result = dict.fromkeys(("P01", "P02", "P03", "P04", "P05"), "NOT RUN")
    meta = fixture.state()
    result["fixture"] = (
        "pap"
        if meta["pap"]
        else "pool"
        if meta["pool_test"]
        else "capacity"
        if meta["capacity"]
        else "normal"
    )
    subscribers = list(fixture.book["subscribers"])
    eligible = [s for s in subscribers if fixture.aaa.db.subscriber_state(s) == "active"]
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
            exercise_isolation(directory / f"{suspended}-isolation", fixture, suspended)
        exercise_isolation(directory / "auth-failure-isolation", fixture, eligible[0])
        result["wrong_circuit"] = wrong_circuit(directory / "wrong-circuit", fixture, eligible[1])
        if not meta["capacity"]:
            result["P03"] = "PASS"
        case = "P04"
        duplicate(directory / "duplicate", fixture, eligible[1])
        fault_dir = directory / "faults"
        fault_dir.mkdir(mode=0o700)
        faults(fault_dir, fixture, eligible[1])
        bng_failure(directory / "bng-failure", fixture, eligible[1])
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
        live = {s["subscriber"]: s for s in fixture.sessions()}
        for sub in eligible:
            other = next(entry["local"] for key, entry in live.items() if key != sub)
            exercise_isolation(
                directory / f"{sub}-active-isolation",
                fixture,
                sub,
                active=live[sub],
                other_ppp=other,
            )
            data_path(directory / f"{sub}-data", fixture, sub)
        data_path(directory / "small-mss", fixture, eligible[0], small=True)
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
        if fixture.cgnat:
            print(json.dumps(fixture.cgnat.sync(fixture), indent=2))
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
