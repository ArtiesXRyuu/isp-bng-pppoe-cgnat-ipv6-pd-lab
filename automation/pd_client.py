"""Record a generation-scoped odhcp6c event inside the owned CPE."""

import argparse
import ctypes
import fcntl
import json
import os
import re
import signal
import socket
import struct
import subprocess
import sys
from dataclasses import asdict
from ipaddress import IPv6Address, IPv6Network
from math import isfinite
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
            if not re.fullmatch(r"[0-9a-f]{24}", server) or server != intent["server_duid"]:
                raise ValueError("unexpected DHCPv6 server DUID")
            duid, iaid = environment.get("CLIENT_DUID", ""), environment.get("PD_IAID", "")
            if (
                not re.fullmatch(r"0004[0-9a-f]{32}", duid)
                or duid != intent["client_duid"]
                or not iaid
            ):
                raise ValueError("missing or incorrect client identity")
            delegation = parse_prefixes(
                environment.get("PREFIXES", ""), intent["pool"], pd_iaid=iaid
            )
            data.update(
                **asdict(delegation),
                server=server,
                duid=duid,
                preferred_until=instant + max(0, delegation.preferred - SAFETY_SECONDS),
                valid_until=instant + delegation.valid - SAFETY_SECONDS,
            )
        except ValueError:
            data["event"] = "invalid"
    return data


def revoke():
    subprocess.run(
        ("nft", "-f", "-"),
        input="flush set inet isp_bng_baseline pd_dev_lan\n"
        "flush set inet isp_bng_baseline pd_net_lan\n",
        text=True,
        check=True,
        timeout=3,
    )


def install_intent():
    """Replace the active token and invalidate older events under the local lock."""
    intent = json.loads(sys.stdin.read(4097))
    with (RUNTIME / "event.lock").open("a") as locked:
        fcntl.flock(locked, fcntl.LOCK_EX)
        (RUNTIME / "lease.json").unlink(missing_ok=True)
        atomic_json(RUNTIME / "epoch.json", {"token": intent.get("token")})
        atomic_json(RUNTIME / "intent.json", intent)


def receive(interface, event):
    token = os.environ.get("ISP_PD_TOKEN")
    if interface != DEVICE or not token or event in {"ra-updated", "informed"}:
        return True
    try:
        with (RUNTIME / "event.lock").open("a") as locked:
            fcntl.flock(locked, fcntl.LOCK_EX)
            epoch = json.loads((RUNTIME / "epoch.json").read_text())
            if epoch.get("token") != token:
                return True
            lease = RUNTIME / "lease.json"
            try:
                # Read the old record only after removing its canonical name.
                # A killed handler or failed publish then cannot refresh that grant.
                try:
                    with lease.open() as previous:
                        lease.unlink()
                        before = json.load(previous)
                        if before.get("token") != token or before.get("event") not in (
                            LIVE_EVENTS | END_EVENTS | {"fault"}
                        ):
                            raise ValueError("invalid previous DHCPv6 event")
                except FileNotFoundError:
                    before = {}
                intent = json.loads((RUNTIME / "intent.json").read_text())
                if not eligible(intent, interface, token, link()):
                    raise ValueError("active event lost its PPP generation")
                if event not in LIVE_EVENTS | END_EVENTS:
                    raise ValueError("unknown active DHCPv6 event")
                data = record(intent, event, os.environ, monotonic())
                if data["event"] == "invalid":
                    raise ValueError("invalid active DHCPv6 event")
                if not data.get("prefix") or data.get("prefix") != before.get("prefix"):
                    revoke()
                atomic_json(lease, data)
            except (
                AttributeError,
                KeyError,
                OSError,
                TypeError,
                ValueError,
                subprocess.SubprocessError,
            ):
                try:
                    lease.unlink(missing_ok=True)
                    atomic_json(lease, {"token": token, "event": "fault"})
                except OSError:
                    pass
                try:
                    revoke()
                except (OSError, subprocess.SubprocessError):
                    print(
                        "DHCPv6 CPE revocation failed. Existing kernel grants expire.",
                        file=sys.stderr,
                    )
                print(
                    "Active DHCPv6 event failed. Authorization refresh is blocked.", file=sys.stderr
                )
                return False
    except (AttributeError, OSError, TypeError, ValueError):
        print("DHCPv6 event generation is unavailable. Kernel grants expire.", file=sys.stderr)
        return False
    return True


def apply(token, observed, seconds):
    """Apply a CPE gate under the same lock as event-driven revocation."""
    with (RUNTIME / "event.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        intent = json.loads((RUNTIME / "intent.json").read_text())
        lease = json.loads((RUNTIME / "lease.json").read_text())
        epoch = json.loads((RUNTIME / "epoch.json").read_text())
        if (
            epoch.get("token") != token
            or lease.get("event") not in LIVE_EVENTS
            or not eligible(intent, DEVICE, token, link())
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


def withdrawal(network, gateway):
    prefix = IPv6Network(network, strict=True)
    if prefix.prefixlen != 64 or IPv6Address(gateway) not in prefix:
        raise ValueError("withdrawal DNS address must belong to its LAN /64")
    advertisement = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 0, 0, 0)
    pio = struct.pack("!BBBBIII16s", 3, 4, 64, 0xC0, 0, 0, 0, prefix.network_address.packed)
    rdnss = struct.pack("!BBHI16s", 25, 3, 0, 0, IPv6Address(gateway).packed)
    return advertisement + pio + rdnss


def withdraw(interface, network, gateway):
    packet = withdrawal(network, gateway)
    index = socket.if_nametoindex(interface)
    addresses = subprocess.run(
        ("ip", "-6", "-j", "addr", "show", "dev", interface, "scope", "link"),
        capture_output=True,
        text=True,
        check=True,
        timeout=2,
    )
    (source,) = [
        addr["local"]
        for entry in json.loads(addresses.stdout)
        for addr in entry["addr_info"]
        if IPv6Address(addr["local"]).is_link_local
        and not (addr.get("tentative") or addr.get("dadfailed"))
    ]
    with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as sock:
        sock.bind((source, 0, 0, index))
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
        sock.sendto(packet, ("ff02::1", 0, 0, index))


def worker(role, argv):
    # The controller compares PID, starttime and executable before signalling it.
    status = RUNTIME / f"{role}.json"
    extension = RUNTIME / f"{role}-deadline.json"
    with (RUNTIME / f"{role}.lock").open("a") as locked:
        fcntl.flock(locked, fcntl.LOCK_EX | fcntl.LOCK_NB)
        deadline = float(argv[0])
        extension.unlink(missing_ok=True)
        if deadline and deadline <= monotonic():
            return
        parent = os.getpid()
        libc = ctypes.CDLL(None, use_errno=True)

        def attach():
            # Linux PR_SET_PDEATHSIG. Also cover parent exit before prctl.
            if libc.prctl(1, signal.SIGKILL, 0, 0, 0) or os.getppid() != parent:
                os._exit(125)

        with subprocess.Popen(argv[1:], preexec_fn=attach) as child:
            try:
                stat = Path(f"/proc/{child.pid}/stat").read_text().rsplit(") ", 1)[1].split()
                identity = {"pid": child.pid, "start": stat[19], "parent": parent}
                atomic_json(status, identity)
                while child.poll() is None:
                    if deadline:
                        try:
                            update = json.loads(extension.read_text())
                        except FileNotFoundError:
                            update = None
                        if update and all(update[key] == value for key, value in identity.items()):
                            deadline = float(update["deadline"])
                            if not isfinite(deadline):
                                raise ValueError("invalid worker deadline")
                        delay = min(0.5, deadline - monotonic())
                        if delay <= 0:
                            break
                    else:
                        delay = None
                    try:
                        child.wait(timeout=delay)
                    except subprocess.TimeoutExpired:
                        continue
            finally:
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                status.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("intent")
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
    if args.command == "intent":
        install_intent()
    elif args.command == "event":
        if not receive(args.interface, args.event):
            raise SystemExit(1)
    elif args.command == "apply":
        apply(args.token, args.observed, args.seconds)
    elif args.command == "withdraw":
        withdraw(args.interface, args.prefix, args.dns)
    else:
        worker(args.role, args.argv)


if __name__ == "__main__":
    main()
