"""Synthetic PPPoE Ethernet fixtures and a namespace-only sender."""

import argparse
import errno
import os
import socket
import struct
import sys

from automation.render_access import C_MTU, interface_name

DOT1Q = 0x8100
DOT1AD = 0x88A8
DISCOVERY = 0x8863
SESSION = 0x8864
BROADCAST = "ff:ff:ff:ff:ff:ff"
VLAN_TPIDS = {DOT1Q, DOT1AD}


def ethernet(marker, source, destination=BROADCAST, *, tags=(), size=None):
    """Build a PADI or a controlled session-format frame without an FCS."""
    header = bytes.fromhex(destination.replace(":", "") + source.replace(":", ""))
    header += b"".join(struct.pack("!HH", tpid, vlan) for tpid, vlan in tags)
    if size is None:
        # PADI, null session ID, Service-Name and Host-Uniq tags.
        payload = struct.pack("!HHHH", 0x0101, 0, 0x0103, len(marker)) + marker
        return header + struct.pack("!HBBHH", DISCOVERY, 0x11, 0x09, 0, len(payload)) + payload
    if size < 8 + len(marker):
        raise ValueError("session-format payload too short for marker")
    payload = b"\x00\x21" + marker + bytes(size - 8 - len(marker))
    return header + struct.pack("!HBBHH", SESSION, 0x11, 0, 1, len(payload)) + payload


def pado(marker, source, destination, *, service=b""):
    """Build a synthetic PADO with the initiating PADI's Host-Uniq."""
    ac_name = b"isp-stage03-fixture"
    tags = b"".join(
        struct.pack("!HH", tag, len(value)) + value
        for tag, value in ((0x0102, ac_name), (0x0101, service), (0x0103, marker))
    )
    header = bytes.fromhex(destination.replace(":", "") + source.replace(":", ""))
    return header + struct.pack("!HBBHH", DISCOVERY, 0x11, 0x07, 0, len(tags)) + tags


def identity(frame):
    """Return the PPPoE code, Host-Uniq or session marker data, and declared length."""
    vlans, ethertype, available = describe(frame)
    if ethertype not in {DISCOVERY, SESSION} or available < 6:
        raise ValueError("not a complete PPPoE frame")
    offset = 14 + 4 * len(vlans)
    version, code, session, size = struct.unpack_from("!BBHH", frame, offset)
    if version != 0x11 or size > available - 6:
        raise ValueError("invalid PPPoE version or payload length")
    data = frame[offset + 6 : offset + 6 + size]
    if ethertype == SESSION:
        if code != 0 or not session or not data.startswith(b"\x00\x21"):
            raise ValueError("invalid synthetic PPPoE session format")
        return code, data[2:], size
    if session or code not in {0x09, 0x07}:
        raise ValueError("invalid synthetic discovery header")
    fields = {}
    while data:
        if len(data) < 4:
            raise ValueError("truncated discovery tag")
        tag, length = struct.unpack_from("!HH", data)
        if len(data) < 4 + length or tag in fields:
            raise ValueError("invalid discovery tag length or duplicate tag")
        fields[tag] = data[4 : 4 + length]
        data = data[4 + length :]
    required = {0x0101, 0x0103} | ({0x0102} if code == 0x07 else set())
    if not required <= fields.keys() or not fields[0x0103] or (code == 0x07 and not fields[0x0102]):
        raise ValueError("missing required discovery tags")
    return code, fields[0x0103], size


def describe(frame):
    if len(frame) < 14:
        raise ValueError("truncated Ethernet header")
    offset = 12
    tags = []
    ethertype = struct.unpack_from("!H", frame, offset)[0]
    while ethertype in VLAN_TPIDS:
        if len(frame) < offset + 6:
            raise ValueError("truncated VLAN header")
        tci, inner = struct.unpack_from("!HH", frame, offset + 2)
        tags.append((ethertype, tci & 0xFFF))
        ethertype = inner
        offset += 4
    return tags, ethertype, len(frame) - offset - 2


def negative_fixtures(circuit, alternate_mac, marker):
    src = circuit["mac"]
    svid, cvid = circuit["s_vlan"], circuit["c_vlan"]
    return {
        "customer": {
            "tagged": ethernet(marker, src, tags=[(DOT1Q, cvid)]),
            "service-tagged": ethernet(marker, src, tags=[(DOT1AD, svid)]),
            "priority-tagged": ethernet(marker, src, tags=[(DOT1Q, 0)]),
            "double-tagged": ethernet(marker, src, tags=[(DOT1AD, svid), (DOT1Q, cvid)]),
            "impersonation": ethernet(marker, alternate_mac),
        },
        "trunk": {
            "native": ethernet(marker, src),
            "wrong-c": ethernet(marker, src, tags=[(DOT1AD, svid), (DOT1Q, 4094)]),
            "wrong-s": ethernet(marker, src, tags=[(DOT1AD, 4094), (DOT1Q, cvid)]),
            "service-only": ethernet(marker, src, tags=[(DOT1AD, svid)]),
            "reverse-order": ethernet(marker, src, tags=[(DOT1Q, cvid), (DOT1AD, svid)]),
            "double-dot1q": ethernet(marker, src, tags=[(DOT1Q, svid), (DOT1Q, cvid)]),
            "triple": ethernet(marker, src, tags=[(DOT1AD, svid), (DOT1Q, cvid), (DOT1Q, 12)]),
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface")
    parser.add_argument("frame_hex")
    args = parser.parse_args()
    interface_name(args.interface)
    if os.path.samestat(os.stat("/proc/self/ns/net"), os.stat("/proc/1/ns/net")):
        parser.error("the lab sender requires a non-host network namespace")
    frame = bytes.fromhex(args.frame_hex)
    tags, ethertype, payload = describe(frame)
    if ethertype not in {DISCOVERY, SESSION} or len(tags) > 3 or payload > C_MTU + 1:
        parser.error("unsupported synthetic PPPoE fixture")
    protocol = tags[0][0] if tags else ethertype
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(protocol)) as packet:
        packet.bind((args.interface, protocol))
        try:
            if packet.send(frame) != len(frame):
                parser.error("short raw Ethernet send")
        except OSError as exc:
            if exc.errno == errno.EMSGSIZE:
                print("EMSGSIZE", file=sys.stderr)
                return 3
            raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
