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


def dhcpv6(data):
    if len(data) < 4 or data[0] not in {1, 2, 3, 5, 6, 7, 8}:
        return {}
    result = {"dhcpv6_type": data[0], "xid": data[1:4].hex()}
    for kind, value in options(data[4:]):
        if kind in {1, 2}:
            result["client_duid" if kind == 1 else "server_duid"] = value.hex()
        if kind != 25:
            continue
        if len(value) < 12 or "iaid" in result:
            raise ValueError("invalid or duplicate IA_PD")
        result["iaid"], result["t1"], result["t2"] = struct.unpack_from("!III", value)
        result["prefixes"] = []
        for option, entry in options(value[12:]):
            if option != 26:
                continue
            if len(entry) < 25:
                raise ValueError("truncated IAPREFIX")
            preferred, valid, length = struct.unpack_from("!IIB", entry)
            prefix = IPv6Network((IPv6Address(entry[9:25]), length), strict=True)
            result["prefixes"].append((str(prefix), preferred, valid))
    return result


def advertisement(payload):
    records = {"pio": [], "rdnss": [], "router_lifetime": struct.unpack_from("!H", payload, 6)[0]}
    data = payload[16:]
    while data:
        if len(data) < 2 or data[1] == 0 or len(data) < data[1] * 8:
            raise ValueError("truncated router advertisement option")
        kind, length = data[:2]
        item, data = data[: length * 8], data[length * 8 :]
        if kind == 3 and length == 4:
            valid, preferred = struct.unpack_from("!II", item, 4)
            network = IPv6Network((IPv6Address(item[16:32]), item[2]))
            records["pio"].append((str(network), preferred, valid, item[3]))
        if kind == 25 and length >= 3 and length % 2:
            records["rdnss"].extend(
                str(IPv6Address(item[i : i + 16])) for i in range(8, len(item), 16)
            )
    return records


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
            if not 8 <= size <= len(data):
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
    rows = [row for row in events if row.get("protocol") == "IPv6CP" and row.get("sid") == sid]
    by_direction = {}
    for index, req in enumerate(rows):
        if req["code"] != 1 or not req.get("interface_id"):
            continue
        if any(
            ack["code"] == 2
            and ack["identifier"] == req["identifier"]
            and ack["src"] == req["dst"]
            and ack["dst"] == req["src"]
            and ack.get("options") == req["options"]
            for ack in rows[index + 1 :]
        ):
            by_direction[req["src"]] = req["interface_id"]
    return len(by_direction) == 2 and len(set(by_direction.values())) == 2


def exchange(rows, client_duid, server_duid, delegated):
    rows = [r for r in rows if r.get("client_duid") == client_duid and r.get("iaid") == 1]
    for request, response in ((1, 2), (3, 7)):
        if not any(
            ask["dhcpv6_type"] == request
            and answer["dhcpv6_type"] == response
            and ask["xid"] == answer["xid"]
            and ask["src_ip"].startswith("fe80:")
            and answer["src_ip"] == "fe80::1"
            and answer["server_duid"] == server_duid
            and any(
                prefix == delegated and 0 < preferred < valid <= 240
                for prefix, preferred, valid in answer.get("prefixes", [])
            )
            and 0 < answer["t1"] < answer["t2"]
            for index, ask in enumerate(rows)
            for answer in rows[index + 1 :]
        ):
            return False
    return True
