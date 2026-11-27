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


def describe(frame):
    offset = 12
    tags = []
    ethertype = struct.unpack_from("!H", frame, offset)[0]
    while ethertype in VLAN_TPIDS:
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
