"""Collect scoped CGN conntrack evidence with bounded, private retention."""

import argparse
import hashlib
import json
import os
import re
import selectors
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from time import monotonic, sleep, time
from uuid import uuid4

SHARED = IPv4Network("100.64.0.0/10")
EXTERNAL = IPv4Network("198.51.100.0/24")
PAIR = re.compile(r"\b(src|dst|sport|dport|id|type|code)=([\w.:-]+)")
EVENT = re.compile(r"\[(NEW|UPDATE|DESTROY)\]")
TRANSPORT = re.compile(r"\b(tcp|udp|icmp)\s+\d+\b")
COMMAND = ("env", "LC_ALL=C", "TZ=UTC", "conntrack", "-f", "ipv4", "-o", "extended,id,ktimestamp")
KERNEL_TIMESTAMP = re.compile(r"\[(start|stop)=([^\]]+)\]")
SEGMENT = re.compile(r"events-[0-9]{12}\.jsonl")


def now():
    return datetime.now(UTC).isoformat()


def parse(line, *, snapshot=False):
    """Decode the two ordered tuples. The reply destination is the SNAT tuple."""
    pairs = list(PAIR.finditer(line))
    if not pairs:
        if re.search(r"\b(?:tcp|udp|icmp)\b", line):
            raise ValueError("missing conntrack tuples")
        return None
    if not line[pairs[0].start() :].startswith("src="):
        raise ValueError("invalid tuple order")
    first, second = (match for match in pairs if match[1] == "src")
    inside = IPv4Address(first[2])
    if inside not in SHARED:
        return None
    original = dict(PAIR.findall(line[first.start() : second.start()]))
    metadata = re.search(r"\bmark=(\d+)\b", line)
    # xt_conntrack prints its own id after the tuple data and mark.
    tail = line[metadata.end() :] if metadata else ""
    identity = re.search(r"\bid=(\d+)\b", tail)
    reply = dict(PAIR.findall(line[second.start() : metadata.start() if metadata else None]))
    external = IPv4Address(reply["dst"])
    if external not in EXTERNAL:
        return None
    transport = TRANSPORT.search(line)
    event = EVENT.search(line)
    if not (metadata and identity and transport and (snapshot or event)):
        raise ValueError("missing event, mark or conntrack identity")
    protocol = transport[1]
    source_field = "id" if protocol == "icmp" else "sport"
    reply_field = "id" if protocol == "icmp" else "dport"
    inside_port, external_port = int(original[source_field]), int(reply[reply_field])
    if not all(0 <= value <= 65535 for value in (inside_port, external_port)):
        raise ValueError("invalid conntrack port")
    if protocol == "icmp" and (original["type"], reply["type"]) != ("8", "0"):
        raise ValueError("unsupported translated ICMP type")
    mark = int(metadata[1])
    if not 0 < mark <= 0xFFFFFFFF:
        raise ValueError("missing CGN session mark")
    flow = hashlib.sha256(
        json.dumps([protocol, original, reply, identity[1], mark], sort_keys=True).encode()
    ).hexdigest()
    timestamps = {
        name: datetime.strptime(value, "%a %b %d %H:%M:%S %Y").replace(tzinfo=UTC).isoformat()
        for name, value in KERNEL_TIMESTAMP.findall(line)
    }
    kind = "SNAPSHOT" if snapshot else event[1]
    return {
        "type": kind,
        "kernel_timestamp": timestamps.get({"NEW": "start", "DESTROY": "stop"}.get(kind)),
        "kernel_start": timestamps.get("start"),
        "kernel_stop": timestamps.get("stop"),
        "protocol": protocol,
        "inside_ipv4": str(inside),
        "inside_port": inside_port,
        "external_ipv4": str(external),
        "external_port": external_port,
        "conntrack_id": identity[1],
        "flow": flow,
        "mark": mark,
        "record_hash": hashlib.sha256(line.encode()).hexdigest(),
    }


def segments(directory):
    return sorted(path for path in directory.iterdir() if SEGMENT.fullmatch(path.name))


def atomic_json(path, value):
    staged = path.with_suffix(".tmp")
    with staged.open("w") as file:
        os.fchmod(file.fileno(), 0o600)
        json.dump(value, file)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    staged.replace(path)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Evidence:
    def __init__(self, directory, metadata, limit, retention):
        self.directory = directory
        self.metadata = metadata
        self.limit = limit
        self.retention = retention
        names = segments(directory)
        self.serial = int(names[-1].stem.split("-")[1]) if names else 0
        self.size = limit
        self.path = None

    def write(self, record):
        data = (
            json.dumps(
                {
                    **self.metadata,
                    "event_id": uuid4().hex,
                    "observed_utc": now(),
                    "kernel_timestamp": None,
                    "evidence_source": "netlink-event",
                    "integrity": "observed",
                    **record,
                },
                separators=(",", ":"),
            ).encode()
            + b"\n"
        )
        if len(data) > self.limit:
            raise ValueError("event record exceeds segment bound")
        if self.size + len(data) > self.limit:
            self.serial += 1
            self.size = 0
            self.path = self.directory / f"events-{self.serial:012d}.jsonl"
            with self.path.open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
            for path in segments(self.directory)[: -self.retention]:
                path.unlink()
        with self.path.open("ab") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        self.size += len(data)

    def gap(self, reason, since):
        self.write(
            {
                "type": "GAP",
                "reason": reason,
                "since": since,
                "known_drops": None,
                "integrity": "incomplete",
                "evidence_source": "collector",
            }
        )


def snapshot():
    result = subprocess.run((*COMMAND, "-L"), capture_output=True, text=True, check=True, timeout=8)
    if "No buffer space" in result.stderr or "ENOBUFS" in result.stderr:
        raise ValueError("snapshot netlink loss")
    records = (parse(line, snapshot=True) for line in result.stdout.splitlines())
    return {row["flow"] for row in records if row}


class Reconcile:
    def __init__(self, log):
        self.log = log
        self.known = set()
        self.dirty = set()
        self.seen = {}
        self.updates = {}
        self.clean_since = None
        self.checkpoint = now()
        self.eligible_since = self.checkpoint

    def gap(self, reason):
        self.log.gap(reason, self.checkpoint)
        self.clean_since = None
        self.eligible_since = now()

    def record(self, row):
        key, kind = row["flow"], row["type"]
        self.dirty.add(key)
        if kind == "NEW":
            if key in self.known or key in self.seen:
                self.gap("duplicate-new")
            self.known.add(key)
        elif key not in self.known:
            self.gap("missing-new-or-duplicate-destroy")
        elif kind == "UPDATE":
            if self.updates.get(key) == row["record_hash"]:
                self.gap("duplicate-update")
            self.updates[key] = row["record_hash"]
        elif kind == "DESTROY":
            self.known.remove(key)
            self.updates.pop(key, None)
            self.seen[key] = None
            if len(self.seen) > 8192:
                self.seen.pop(next(iter(self.seen)))
        self.log.write(row)

    def reconcile(self, actual):
        if (self.known ^ actual) - self.dirty:
            self.gap("snapshot-event-disagreement")
            self.known = (actual - self.dirty) | (self.known & self.dirty)
            self.updates = {key: value for key, value in self.updates.items() if key in self.known}
        elif self.clean_since is None:
            self.clean_since = self.eligible_since
        self.checkpoint = now()
        self.log.write(
            {
                "type": "CHECKPOINT",
                "clean_since": self.clean_since,
                "evidence_source": "netlink-snapshot",
                "integrity": "reconciled" if self.clean_since else "incomplete",
            }
        )


def collect(directory, metadata, limit, retention, interval, tolerance):
    os.umask(0o077)
    log = Evidence(directory, metadata, limit, retention)
    audit = Reconcile(log)
    status = directory / "collector.json"
    status.unlink(missing_ok=True)
    log.gap("collector-start-or-restart", None)
    with subprocess.Popen(
        (*COMMAND, "-E"), stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as child:
        try:
            with selectors.DefaultSelector() as watcher, ThreadPoolExecutor(max_workers=1) as pool:
                for stream in (child.stdout, child.stderr):
                    watcher.register(stream, selectors.EVENT_READ, bytearray())
                due = monotonic() + interval
                clock = time() - monotonic()
                pending = None
                while child.poll() is None:
                    for key, _ in watcher.select(timeout=0.5):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            watcher.unregister(key.fileobj)
                            continue
                        key.data.extend(chunk)
                        while (end := key.data.find(b"\n")) >= 0:
                            line = bytes(key.data[:end])
                            del key.data[: end + 1]
                            if key.fileobj is child.stderr:
                                audit.gap(
                                    "netlink-enobufs"
                                    if b"ENOBUFS" in line or b"No buffer space" in line
                                    else "netlink-diagnostic"
                                )
                                continue
                            try:
                                row = parse(line.decode())
                            except (ValueError, KeyError):
                                audit.gap("event-parser-failure")
                            else:
                                if row:
                                    stamp = row["kernel_timestamp"]
                                    if (
                                        stamp
                                        and abs(time() - datetime.fromisoformat(stamp).timestamp())
                                        > tolerance + 1
                                    ):
                                        audit.gap("kernel-observation-clock-gap")
                                    audit.record(row)
                        if len(key.data) > 65536:
                            key.data.clear()
                            audit.gap("oversized-netlink-record")
                    offset = time() - monotonic()
                    if abs(offset - clock) > tolerance:
                        audit.gap("clock-discontinuity")
                        clock = offset
                    if pending is None and monotonic() >= due:
                        audit.dirty.clear()
                        pending = pool.submit(snapshot)
                    if pending is not None and pending.done():
                        try:
                            actual = pending.result()
                        except (ValueError, KeyError, subprocess.SubprocessError):
                            audit.gap("snapshot-failure")
                        else:
                            audit.reconcile(actual)
                            atomic_json(
                                status,
                                {
                                    **metadata,
                                    "pid": os.getpid(),
                                    "utc": now(),
                                    "clean_since": audit.clean_since,
                                },
                            )
                        due = monotonic() + interval
                        pending = None
                audit.gap("event-stream-exited")
                raise RuntimeError("conntrack event stream exited")
        finally:
            status.unlink(missing_ok=True)
            if child.poll() is None:
                child.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("instance")
    parser.add_argument("version", type=int)
    parser.add_argument("digest")
    parser.add_argument("limit", type=int)
    parser.add_argument("retention", type=int)
    parser.add_argument("interval", type=int)
    parser.add_argument("tolerance", type=int)
    args = parser.parse_args()
    metadata = {
        "deployment": args.instance,
        "cgn": "CGN-01",
        "mapping_version": args.version,
        "mapping_sha256": args.digest,
    }
    for delay in (1, 2, 4, 8, None):
        try:
            collect(
                args.directory,
                {**metadata, "generation": uuid4().hex},
                args.limit,
                args.retention,
                args.interval,
                args.tolerance,
            )
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            if delay is None:
                raise
            sleep(delay)


if __name__ == "__main__":
    main()
