"""Bounded HTTP and UDP observation services for the isolated simulator."""

import argparse
import json
import re
import socket
import socketserver
import subprocess
import threading
from datetime import UTC, datetime
from http.server import HTTPServer
from time import monotonic

MAX_REQUEST = 512
CORRELATION = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def response(address, peer, protocol, correlation):
    family = "ipv6" if ":" in address else "ipv4"
    return json.dumps(
        {
            f"remote_{family}": peer[0],
            "remote_port": peer[1],
            f"server_{family}": address,
            "protocol": protocol,
            "utc": datetime.now(UTC).isoformat(),
            "id": correlation,
        },
        separators=(",", ":"),
    ).encode()


class IPv6HTTPServer(HTTPServer):
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        start = monotonic()
        buffer = bytearray()
        try:
            while b"\r\n\r\n" not in buffer and len(buffer) < MAX_REQUEST:
                remaining = start + 2 - monotonic()
                if remaining <= 0:
                    return
                self.request.settimeout(remaining)
                packet = self.request.recv(MAX_REQUEST - len(buffer))
                if not packet:
                    return
                buffer.extend(packet)
            request = re.fullmatch(
                rb"GET /echo/([A-Za-z0-9_-]{1,64}) HTTP/1\.[01]",
                bytes(buffer).partition(b"\r\n")[0],
            )
            if request is None or b"\r\n\r\n" not in buffer:
                self.request.sendall(b"HTTP/1.0 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            data = response(
                self.server.server_address[0], self.client_address, "tcp", request[1].decode()
            )
            header = (
                "HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n"
                f"Content-Length: {len(data)}\r\nConnection: close\r\n\r\n"
            )
            self.request.sendall(header.encode() + data)
        except OSError:
            pass


def udp_response(data, address, peer):
    if not data or len(data) > MAX_REQUEST:
        return None
    try:
        correlation = data.decode("ascii").rstrip(" ")
    except UnicodeDecodeError:
        return None
    if not CORRELATION.fullmatch(correlation):
        return None
    reply = response(address, peer, "udp", correlation)
    return reply if len(reply) <= len(data) else None


def serve_udp(sock, stop):
    sock.settimeout(0.5)
    while not stop.is_set():
        try:
            data, peer = sock.recvfrom(MAX_REQUEST + 1)
        except TimeoutError:
            continue
        reply = udp_response(data, sock.getsockname()[0], peer)
        if reply:
            try:
                sock.sendto(reply, peer)
            except OSError:
                continue


def serve_iperf(address, port, stop, performance=False):
    command = (
        "iperf3",
        "-s",
        "-1",
        "-J",
        "-6" if ":" in address else "-4",
        "-B",
        address,
        "-p",
        str(port),
        "--server-bitrate-limit",
        "325M" if performance else "10M",
    )
    while not stop.is_set():
        try:
            subprocess.run(command, timeout=39 if performance else 30, check=False)
        except subprocess.TimeoutExpired:
            pass
        if stop.wait(0.1):
            return


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("address", choices=("203.0.113.10", "2001:db8:dead:1::10"))
    parser.add_argument("http", type=int)
    parser.add_argument("udp", type=int)
    parser.add_argument("iperf", type=int)
    parser.add_argument("--performance", action="store_true")
    args = parser.parse_args()
    stop = threading.Event()
    family, http_server = (
        (socket.AF_INET6, IPv6HTTPServer) if ":" in args.address else (socket.AF_INET, HTTPServer)
    )
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        if family == socket.AF_INET6:
            udp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        udp.bind((args.address, args.udp))
        with http_server((args.address, args.http), EchoHandler) as http:
            worker = threading.Thread(target=serve_udp, args=(udp, stop), daemon=True)
            iperf = threading.Thread(
                target=serve_iperf,
                args=(args.address, args.iperf, stop, args.performance),
                daemon=True,
            )
            worker.start()
            iperf.start()
            try:
                http.serve_forever()
            finally:
                stop.set()
                worker.join(1)


if __name__ == "__main__":
    main()
