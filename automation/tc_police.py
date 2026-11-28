"""Read the exact parameters of one owned ingress police action over rtnetlink."""

import json
import socket
import struct
import sys

HEADER = struct.Struct("=IHHII")
TCMSG = struct.Struct("=BBHiIII")
FILTER, GET_FILTER, DONE, ERROR = 44, 46, 3, 2
INGRESS = 0xFFFF0000


def records(document, header):
    while document:
        if len(document) < header.size:
            raise ValueError("truncated netlink record")
        length, *fields = header.unpack_from(document)
        if not header.size <= length <= len(document):
            raise ValueError("invalid netlink record length")
        yield fields, document[header.size : length]
        document = document[(length + 3) & ~3 :]


def attributes(document):
    result = {}
    for (kind,), body in records(document, struct.Struct("=HH")):
        key = kind & 0x3FFF
        if key in result and (result[key] or body):
            raise ValueError("duplicate netlink attribute")
        result[key] = body
    return result


def police_action(msg, device):
    _, _, _, index, _, parent, _ = TCMSG.unpack_from(msg)
    if (index, parent) != (device, INGRESS):
        return
    top = attributes(msg[TCMSG.size :])
    if top.get(1) != b"u32\0":
        return
    opts = attributes(top[2])
    for action in attributes(opts.get(7, b"")).values():
        fields = attributes(action)
        if fields.get(1) != b"police\0":
            continue
        police = attributes(fields[2])
        index, exceed, _, burst, _ = struct.unpack_from("=IiIII", police[1])
        rate = struct.unpack_from("=I", police[1], 28)[0]
        if 8 in police:
            (rate,) = struct.unpack("=Q", police[8])
        if any(field in police for field in (3, 4, 9, 10, 11)):
            raise ValueError("unexpected secondary policing limits")
        (conform,) = struct.unpack("=i", police.get(5, b"\0" * 4))
        yield {
            "index": index,
            "exceed": exceed,
            "conform": conform,
            "rate": rate,
            "burst_ticks": burst,
        }


def read_police(device):
    message = TCMSG.pack(socket.AF_UNSPEC, 0, 0, device, 0, INGRESS, 0)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as endpoint:
        endpoint.bind((0, 0))
        endpoint.settimeout(1.5)
        endpoint.sendto(
            HEADER.pack(HEADER.size + len(message), GET_FILTER, 0x301, 1, 0) + message, (0, 0)
        )
        actions = []
        for _ in range(32):
            packet, peer = endpoint.recvfrom(65536)
            if peer != (0, 0):
                raise ValueError("unexpected netlink sender")
            for (kind, flags, seq, _), body in records(packet, HEADER):
                if seq != 1 or flags & 0x10:
                    raise ValueError("netlink dump interrupted")
                if kind == DONE:
                    if body and struct.unpack_from("=i", body)[0]:
                        raise ValueError("netlink dump failed")
                    (action,) = actions
                    return action
                if kind == ERROR:
                    raise ValueError("netlink filter read failed")
                if kind == FILTER:
                    actions.extend(police_action(body, device))
        raise ValueError("police dump too large")


if __name__ == "__main__":
    print(json.dumps(read_police(int(sys.argv[1]))))
