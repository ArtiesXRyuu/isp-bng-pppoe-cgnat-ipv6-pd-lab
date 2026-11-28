"""Decode only the IPv6 fields needed for the stage's bounded packet evidence."""

import struct
from ipaddress import IPv6Address, IPv6Network


def options(data):
    while data:
        if len(data) < 4:
            raise ValueError("truncated DHCPv6 option header")
        code, length = struct.unpack_from("!HH", data)
        if len(data) < length + 4:
            raise ValueError("truncated DHCPv6 option")
        yield code, data[4 : 4 + length]
        data = data[4 + length :]


def status(value):
    if len(value) < 2:
        raise ValueError("truncated DHCPv6 status")
    return struct.unpack_from("!H", value)[0]


def dhcpv6(data):
    if len(data) < 4 or data[0] not in {1, 2, 3, 5, 6, 7, 8}:
        return {}
    result = {"dhcpv6_type": data[0], "xid": data[1:4].hex(), "statuses": []}
    seen = set()
    for kind, value in options(data[4:]):
        if kind in {1, 2, 13, 25} and kind in seen:
            raise ValueError("duplicate DHCPv6 identity, status or IA_PD")
        seen.add(kind)
        if kind in {1, 2}:
            if not 3 <= len(value) <= 128:
                raise ValueError("invalid DUID length")
            result["client_duid" if kind == 1 else "server_duid"] = value.hex()
        if kind == 13:
            result["statuses"].append(status(value))
        if kind != 25:
            continue
        if len(value) < 12:
            raise ValueError("truncated IA_PD")
        result["iaid"], result["t1"], result["t2"] = struct.unpack_from("!III", value)
        result["prefixes"] = []
        nested = list(options(value[12:]))
        statuses = [status(entry) for option, entry in nested if option == 13]
        if len(statuses) > 1:
            raise ValueError("duplicate IA_PD status")
        result["statuses"].extend(statuses)
        for option, entry in nested:
            if option != 26:
                continue
            if len(entry) < 25:
                raise ValueError("truncated IAPREFIX")
            preferred, valid, length = struct.unpack_from("!IIB", entry)
            if preferred > valid:
                raise ValueError("invalid IAPREFIX lifetime ordering")
            prefix = IPv6Network((IPv6Address(entry[9:25]), length), strict=True)
            if any(item[0] == str(prefix) for item in result["prefixes"]):
                raise ValueError("duplicate IAPREFIX")
            inner = [status(data) for code, data in options(entry[25:]) if code == 13]
            if len(inner) > 1:
                raise ValueError("duplicate IAPREFIX status")
            result["statuses"].extend(inner)
            result["prefixes"].append((str(prefix), preferred, valid))
    return result


def advertisement(payload):
    if len(payload) < 16 or payload[:2] != b"\x86\x00":
        raise ValueError("invalid router advertisement")
    records = {
        "pio": [],
        "rdnss": [],
        "rdnss_lifetimes": [],
        "router_lifetime": struct.unpack_from("!H", payload, 6)[0],
    }
    data = payload[16:]
    while data:
        if len(data) < 2 or data[1] == 0 or len(data) < data[1] * 8:
            raise ValueError("truncated router advertisement option")
        kind, length = data[:2]
        item, data = data[: length * 8], data[length * 8 :]
        if kind == 3:
            if length != 4:
                raise ValueError("invalid PIO size")
            valid, preferred = struct.unpack_from("!II", item, 4)
            if preferred > valid:
                raise ValueError("invalid PIO lifetimes")
            network = IPv6Network((IPv6Address(item[16:32]), item[2]))
            records["pio"].append((str(network), preferred, valid, item[3]))
        if kind == 25:
            if length < 3 or length % 2 == 0:
                raise ValueError("invalid RDNSS size")
            lifetime = struct.unpack_from("!I", item, 4)[0]
            addresses = [str(IPv6Address(item[i : i + 16])) for i in range(8, len(item), 16)]
            records["rdnss"].extend(addresses)
            records["rdnss_lifetimes"].extend((address, lifetime) for address in addresses)
    return records


def withdrawal_verified(row, router, network, dns):
    return (
        row.get("icmp_type") == 134
        and IPv6Address(router).is_link_local
        and row.get("src_ip") == router
        and row.get("dst_ip") == "ff02::1"
        and row.get("hop_limit") == 255
        and row.get("router_lifetime") == 0
        and row.get("pio") == [(network, 0, 0, 0xC0)]
        and row.get("rdnss_lifetimes") == [(dns, 0)]
    )


def ipv6(packet):
    if len(packet) < 40 or packet[0] >> 4 != 6:
        return {}
    protocol = packet[6]
    length = struct.unpack_from("!H", packet, 4)[0]
    if len(packet) < 40 + length:
        raise ValueError("truncated IPv6 payload")
    data = packet[40 : 40 + length]
    result = {
        "protocol": "IPv6",
        "src_ip": str(IPv6Address(packet[8:24])),
        "dst_ip": str(IPv6Address(packet[24:40])),
        "ip_protocol": protocol,
        "hop_limit": packet[7],
    }
    if (protocol == 17 and len(data) >= 8) or (protocol == 6 and len(data) >= 20):
        sport, dport = struct.unpack_from("!HH", data)
        result["ports"] = [sport, dport]
        if protocol == 17 and {sport, dport} == {546, 547}:
            size = struct.unpack_from("!H", data, 4)[0]
            if size != len(data):
                raise ValueError("invalid DHCPv6 UDP size")
            result.update(dhcpv6(data[8:size]))
        elif protocol == 6 and data[13] & 2:
            offset = 20
            end = (data[12] >> 4) * 4
            while offset < min(end, len(data)):
                code = data[offset]
                if code == 0:
                    break
                if code == 1:
                    offset += 1
                    continue
                if offset + 2 > end or not 2 <= data[offset + 1] <= end - offset:
                    break
                if code == 2 and data[offset + 1] == 4:
                    result["mss"] = struct.unpack_from("!H", data, offset + 2)[0]
                offset += data[offset + 1]
    if protocol == 58 and len(data) >= 8:
        result["icmp_type"] = data[0]
        if data[0] == 2:
            result["pmtu"] = struct.unpack_from("!I", data, 4)[0]
        if data[0] == 134 and len(data) >= 16:
            result.update(advertisement(data))
    return result


def ipv6cp_verified(events, sid):
    if type(sid) is not int or not 0 < sid < 65535:
        return False
    requests, accepted = {}, {}
    for row in events:
        if row.get("protocol") != "IPv6CP" or row.get("sid") != sid:
            continue
        source, target = row["src"], row["dst"]
        if source == target:
            continue
        if row["code"] == 1:
            requests[source, target] = row
            accepted.pop((source, target), None)
        elif row["code"] in {2, 3, 4}:
            req = requests.get((target, source))
            if not req or req["identifier"] != row["identifier"]:
                continue
            requests.pop((target, source))
            if (
                row["code"] == 2
                and req.get("interface_id")
                and req.get("options")
                and row.get("options") == req["options"]
            ):
                accepted[target, source] = req["interface_id"]
        elif row["code"] in {5, 6}:
            for direction in ((source, target), (target, source)):
                requests.pop(direction, None)
                accepted.pop(direction, None)
        if any(accepted.get((b, a), iid) != iid for (a, b), iid in accepted.items()):
            return True
    return False


def context(row, *, server):
    source, target = ("dst", "src") if server else ("src", "dst")
    endpoint = row.get("dst_ip" if server else "src_ip", "")
    sid = row.get("sid")
    if (
        row.get("ports") != ([547, 546] if server else [546, 547])
        or type(sid) is not int
        or not 0 < sid < 65535
        or not row.get(source)
        or not row.get(target)
        or row[source] == row[target]
        or not endpoint
        or not IPv6Address(endpoint).is_link_local
        or endpoint == "fe80::1"
    ):
        return None
    bng = row.get("src_ip" if server else "dst_ip")
    if bng not in ({"fe80::1"} if server else {"fe80::1", "ff02::1:2"}):
        return None
    return sid, row[source], row[target], endpoint


def matches_prefix(row, delegated):
    prefixes = row.get("prefixes", [])
    if len(prefixes) != 1:
        return False
    prefix, preferred, valid = prefixes[0]
    return (
        prefix == delegated
        and 0 < preferred <= valid <= 240
        and 0 < row["t1"] < row["t2"] <= preferred
    )


def exchange(rows, client_duid, server_duid, delegated, *, sid, request=1):
    """Verify a complete allocation or one actual Renew/Rebind transaction."""
    if request not in {1, 5, 6}:
        raise ValueError("unsupported DHCPv6 evidence exchange")
    phase = {}
    for row in rows:
        if (
            row.get("sid") == sid
            and row.get("protocol") == "discovery"
            and row.get("event") in {"PADS", "PADT"}
        ):
            phase.clear()
        kind = row.get("dhcpv6_type")
        if (
            kind not in {1, 2, 3, 5, 6, 7, 8}
            or row.get("sid") != sid
            or row.get("client_duid") != client_duid
            or row.get("iaid") != 1
            or any(row.get("statuses", ()))
            or not row.get("xid")
        ):
            continue
        path = context(row, server=kind in {2, 7})
        if path is None:
            continue
        xid, identity = row["xid"], row.get("server_duid")
        prefix_hint = [prefix for prefix, _, _ in row.get("prefixes", [])]
        previous = phase.get(path, (None, None))
        if kind == 8:
            phase.pop(path, None)
        elif kind == request:
            has_server = identity == server_duid if request == 5 else identity is None
            hint = request == 1 or prefix_hint == [delegated]
            multicast = request == 5 or row["dst_ip"] == "ff02::1:2"
            if has_server and hint and multicast:
                if previous != ("advertised", xid):
                    phase[path] = ("initial" if request == 1 else "confirm", xid)
        elif request == 1 and kind == 2:
            if (
                previous == ("initial", xid)
                and identity == server_duid
                and matches_prefix(row, delegated)
            ):
                phase[path] = ("advertised", xid)
        elif request == 1 and kind == 3:
            if (
                identity == server_duid
                and prefix_hint == [delegated]
                and (
                    previous[0] == "advertised"
                    and previous[1] != xid
                    or previous == ("confirm", xid)
                )
            ):
                phase[path] = ("confirm", xid)
            else:
                phase.pop(path, None)
        elif kind == 7 and previous == ("confirm", xid):
            if identity == server_duid and matches_prefix(row, delegated):
                return True
            phase.pop(path, None)
    return False
