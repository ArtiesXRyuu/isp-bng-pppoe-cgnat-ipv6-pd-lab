"""Standalone authoritative DNS for the isolated simulator's single name."""

import argparse
import socket
import struct
import threading
from ipaddress import ip_address
from secrets import token_bytes
from time import monotonic

NAME = b"\x08internet\x03lab\x04test\x00"
RECORDS = {1: "203.0.113.10", 28: "2001:db8:dead:1::10"}


def answer(data):
    if not 17 <= len(data) <= 512:
        return None
    identity, flags, questions, answers, authority, extra = struct.unpack_from("!6H", data)
    if flags & 0xF800 or (questions, answers, authority) != (1, 0, 0) or extra > 1:
        return None
    pos = 12
    while pos < len(data) and data[pos]:
        if data[pos] > 63:
            return None
        pos += data[pos] + 1
    if pos + 5 > len(data):
        return None
    end = pos + 5
    qtype, qclass = struct.unpack_from("!HH", data, pos + 1)
    if extra:
        if len(data) < end + 11 or data[end] != 0:
            return None
        opt, _size, _flags, nbytes = struct.unpack_from("!HHIH", data, end + 1)
        if opt != 41 or end + 11 + nbytes != len(data):
            return None
    elif len(data) != end:
        return None
    exists = data[12 : pos + 1].lower() == NAME
    resource = b""
    if exists and qclass == 1 and qtype in RECORDS:
        address = ip_address(RECORDS[qtype]).packed
        resource = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(address)) + address
    header = struct.pack(
        "!6H",
        identity,
        0x8400 | (flags & 0x0100) | (0 if exists else 3),
        1,
        bool(resource),
        0,
        0,
    )
    return header + data[12:end] + resource


def bind(address, port, kind):
    sock = socket.socket(socket.AF_INET6, kind)
    try:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind((address, port))
    except OSError:
        sock.close()
        raise
    return sock


def udp_loop(sock, stop):
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            data, peer = sock.recvfrom(513)
            reply = answer(data)
            if reply is not None and len(reply) <= 2 * len(data):
                sock.sendto(reply, peer)
        except OSError:
            continue


def receive(sock, count, until):
    data = bytearray()
    while len(data) < count:
        sock.settimeout(max(0.001, until - monotonic()))
        if monotonic() >= until:
            raise TimeoutError()
        block = sock.recv(count - len(data))
        if not block:
            raise EOFError()
        data.extend(block)
    return data


def query(address, port, qtype, expected, *, tcp=False):
    """Probe the exact lab DNS question using a connected IPv6 socket."""
    question = NAME + struct.pack("!HH", qtype, 1)
    packet = token_bytes(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        sock.connect((address, port))
        if tcp:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            deadline = monotonic() + 1
            (size,) = struct.unpack("!H", receive(sock, 2, deadline))
            if not 12 <= size <= 512:
                return False
            response = receive(sock, size, deadline)
        else:
            sock.sendall(packet)
            response = sock.recv(513)
    if not 12 <= len(response) <= 512 or response[:2] != packet[:2]:
        return False
    flags, count, answers, authority, extra = struct.unpack_from("!5H", response, 2)
    end = 12 + len(question)
    if (flags & 0xFA0F) != 0x8000 or (count, answers, authority, extra) != (1, 1, 0, 0):
        return False
    if response[12:end] != question:
        return False
    owner = response[end:]
    if owner.startswith(b"\xc0\x0c"):
        resource = owner[2:]
    elif owner.startswith(NAME):
        resource = owner[len(NAME) :]
    else:
        return False
    if len(resource) < 10:
        return False
    record_type, record_class, _ttl, width = struct.unpack_from("!HHIH", resource)
    packed = ip_address(expected).packed
    return (record_type, record_class, width) == (qtype, 1, len(packed)) and resource[10:] == packed


def tcp_exchange(peer):
    with peer:
        until = monotonic() + 2
        try:
            (length,) = struct.unpack("!H", receive(peer, 2, until))
            if not 17 <= length <= 512:
                return
            response = answer(receive(peer, length, until))
            if response:
                peer.sendall(struct.pack("!H", len(response)) + response)
        except (EOFError, OSError):
            return


def serve(udp, tcp, stop):
    tcp.listen(4)
    tcp.settimeout(0.5)
    thread = threading.Thread(target=udp_loop, args=(udp, stop), daemon=True)
    thread.start()
    try:
        while not stop.is_set():
            try:
                peer, _ = tcp.accept()
            except TimeoutError:
                continue
            tcp_exchange(peer)
    finally:
        stop.set()
        thread.join(1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", choices=(RECORDS[28],))
    args = parser.parse_args()
    with (
        bind(args.address, 53, socket.SOCK_DGRAM) as udp,
        bind(args.address, 53, socket.SOCK_STREAM) as tcp,
    ):
        serve(udp, tcp, threading.Event())


if __name__ == "__main__":
    main()
