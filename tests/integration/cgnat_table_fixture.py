"""Probe only pre-existing low conntrack limits in a disposable network namespace."""

import errno
import os
import socket
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path
from time import sleep

CAP = 128


def run(*argv, input_text=None):
    return subprocess.run(
        argv, input=input_text, text=True, capture_output=True, timeout=4, check=True
    ).stdout


def drops():
    return sum(
        int(item.split("=")[1])
        for line in run("conntrack", "-S").splitlines()
        for item in line.split()
        if item.startswith(("drop=", "insert_failed=", "early_drop="))
    )


def main(host_inode):
    own = os.stat("/proc/self/ns/net").st_ino
    init = os.stat("/proc/1/ns/net").st_ino
    if own in {host_inode, init}:
        raise RuntimeError("conntrack probe requires its disposable network namespace")
    run("ip", "link", "set", "dev", "lo", "up")
    with ExitStack() as stack:
        server = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        server.bind(("127.0.0.1", 0))
        server.settimeout(0.5)
        port = server.getsockname()[1]
        run(
            "nft",
            "-f",
            "-",
            input_text=f"""
            add table inet cgnat_fixture
            add chain inet cgnat_fixture output {{
                type filter hook output priority 0; policy accept;
            }}
            add rule inet cgnat_fixture output udp dport {port} ct state new,established counter
        """,
        )
        limit = int(Path("/proc/sys/net/netfilter/nf_conntrack_max").read_text())
        if not 2 <= limit <= CAP:
            return 77

        def sender():
            client = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            client.settimeout(0.5)
            client.bind(("127.0.0.1", 0))
            return client

        def exchange(client):
            client.sendto(b"CGN-count", server.getsockname())
            data, peer = server.recvfrom(32)
            assert data == b"CGN-count" and peer == client.getsockname()
            server.sendto(data, peer)
            assert client.recv(32) == data

        clients = [sender() for _ in range(limit)]
        for client in clients:
            exchange(client)
        sleep(2.25)
        for client in clients:
            exchange(client)
        rows = run("conntrack", "-L", "-f", "ipv4", "-p", "udp")
        assert rows.count("[ASSURED]") == limit
        extra = sender()
        baseline = drops()
        try:
            extra.sendto(b"CGN-full", server.getsockname())
            server.recvfrom(32)
        except TimeoutError:
            pass
        except OSError as exc:
            assert exc.errno in {errno.ENOBUFS, errno.ENOMEM}
        else:
            raise AssertionError("extra flow reached the listener past the table limit")
        assert drops() > baseline, "missing kernel allocation/drop evidence"
        victim = clients[0].getsockname()[1]
        run(
            "conntrack",
            "-D",
            "-f",
            "ipv4",
            "-p",
            "udp",
            "--orig-src",
            "127.0.0.1",
            "--orig-dst",
            "127.0.0.1",
            "--sport",
            str(victim),
            "--dport",
            str(port),
        )
        exchange(extra)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(int(sys.argv[1])))
