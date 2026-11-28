"""Record a generation-scoped odhcp6c event inside the owned CPE."""

import argparse
import fcntl
import json
import os
import socket
import struct
import subprocess
import sys
from dataclasses import asdict
from ipaddress import IPv6Address, IPv6Network
from pathlib import Path
from time import monotonic

from automation.nat_events import atomic_json
from automation.pd_parser import END_EVENTS, LIVE_EVENTS, SAFETY_SECONDS, parse_prefixes

RUNTIME = Path("/run/isp-ipv6")
DEVICE = "ppp-lab"


def link():
    result = subprocess.run(
        ("ip", "-j", "-details", "link", "show", "dev", DEVICE),
        capture_output=True,
        text=True,
        check=True,
        timeout=2,
    )
    return json.loads(result.stdout)[0]


def eligible(intent, interface, token, device):
    return (
        interface == DEVICE
        and intent["token"] == token
        and device["ifname"] == DEVICE
        and intent["ifindex"] == device["ifindex"]
        and intent["group"] == int(device["group"])
        and "UP" in device["flags"]
    )


def record(intent, event, environment, instant):
    data = {"token": intent["token"], "event": event, "observed": instant}
    if event in LIVE_EVENTS:
        try:
            if IPv6Address(environment.get("SERVER", "")) != IPv6Address("fe80::1"):
                raise ValueError("unexpected DHCPv6 source")
            server = environment.get("SERVER_DUID", "").lower()
            if server != intent["server_duid"]:
                raise ValueError("unexpected DHCPv6 server DUID")
            delegation = parse_prefixes(environment.get("PREFIXES", ""), intent["pool"])
            data.update(
                **asdict(delegation),
                server=server,
                preferred_until=instant + max(0, delegation.preferred - SAFETY_SECONDS),
                valid_until=instant + delegation.valid - SAFETY_SECONDS,
            )
        except ValueError:
            data["event"] = "invalid"
    return data


def receive(interface, event):
    if event not in LIVE_EVENTS | END_EVENTS:
        return
    with (RUNTIME / "event.lock").open("a") as locked:
        fcntl.flock(locked, fcntl.LOCK_EX)
        try:
            intent = json.loads((RUNTIME / "intent.json").read_text())
            if not eligible(intent, interface, os.environ.get("ISP_PD_TOKEN"), link()):
                return
            data = record(intent, event, os.environ, monotonic())
            try:
                previous = json.loads((RUNTIME / "lease.json").read_text())
            except (OSError, ValueError):
                previous = {}
            atomic_json(RUNTIME / "lease.json", data)
            if not data.get("prefix") or data.get("prefix") != previous.get("prefix"):
                subprocess.run(
                    ("nft", "-f", "-"),
                    input="flush set inet isp_bng_baseline pd_dev_lan\n"
                    "flush set inet isp_bng_baseline pd_net_lan\n",
                    text=True,
                    check=True,
                    timeout=3,
                )
        except (KeyError, OSError, ValueError, subprocess.SubprocessError):
            return


def apply(token, observed, seconds):
    """Apply a CPE gate under the same lock as event-driven revocation."""
    with (RUNTIME / "event.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        intent = json.loads((RUNTIME / "intent.json").read_text())
        lease = json.loads((RUNTIME / "lease.json").read_text())
        if (
            not eligible(intent, DEVICE, token, link())
            or lease["token"] != token
            or lease["observed"] != observed
            or not 0 < seconds <= 30
            or lease["valid_until"] < monotonic() + seconds + 3
        ):
            raise ValueError("CPE lease changed before applying its gate")
        source = sys.stdin.read(4097)
        if len(source) > 4096:
            raise ValueError("oversized nftables transaction")
        subprocess.run(("nft", "-f", "-"), input=source, text=True, check=True, timeout=3)


def withdraw(interface, network, gateway):
    if IPv6Address(gateway) not in IPv6Network(network):
        raise ValueError("withdrawal DNS address must belong to its prefix")
    prefix = IPv6Network(network, strict=True)
    index = socket.if_nametoindex(interface)
    advertisement = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)
    pio = struct.pack("!BBBBIII16s", 3, 4, 64, 0xC0, 0, 0, 0, prefix.network_address.packed)
    rdnss = struct.pack("!BBHI16s", 25, 3, 0, 0, IPv6Address(gateway).packed)
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.sendto(advertisement + pio + rdnss, ("ff02::1", 0, 0, index))


def worker(role, argv):
    # The controller verifies PID starttime and the foreground executable before signalling it.
    with (RUNTIME / f"{role}.lock").open("a") as locked:
        fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deadline = float(argv[0])
        with subprocess.Popen(argv[1:]) as child:
            stat = Path(f"/proc/{child.pid}/stat").read_text().rsplit(") ", 1)[1].split()
            atomic_json(RUNTIME / f"{role}.json", {"pid": child.pid, "start": stat[19]})
            try:
                child.wait(timeout=max(0, deadline - monotonic()) if deadline else None)
            except subprocess.TimeoutExpired:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
            finally:
                (RUNTIME / f"{role}.json").unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    event = subparsers.add_parser("event")
    event.add_argument("interface")
    event.add_argument("event")
    grant = subparsers.add_parser("apply")
    grant.add_argument("token")
    grant.add_argument("observed", type=float)
    grant.add_argument("seconds", type=int)
    withdrawal = subparsers.add_parser("withdraw")
    withdrawal.add_argument("interface")
    withdrawal.add_argument("prefix")
    withdrawal.add_argument("dns")
    run = subparsers.add_parser("run")
    run.add_argument("role", choices=("odhcp6c", "radvd", "dnsmasq"))
    run.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.command == "event":
        receive(args.interface, args.event)
    elif args.command == "apply":
        apply(args.token, args.observed, args.seconds)
    elif args.command == "withdraw":
        withdraw(args.interface, args.prefix, args.dns)
    else:
        worker(args.role, args.argv)


if __name__ == "__main__":
    main()
