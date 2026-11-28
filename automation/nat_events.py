"""Collect scoped CGN conntrack evidence with bounded, private retention."""

import argparse
import hashlib
import json
import os
import re
import selectors
import subprocess
import tempfile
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


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_json(path, value):
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    staged = Path(name)
    try:
        with os.fdopen(fd, "w") as file:
            json.dump(value, file, allow_nan=False)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        staged.replace(path)
        sync_directory(path.parent)
    finally:
        staged.unlink(missing_ok=True)


MANIFEST = "segments.json"


def segment_name(serial):
    return f"events-{serial:012d}.jsonl"


def manifest_entries(document):
    entries = document["segments"]
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("invalid NAT segment retention")
    previous = None
    for row in entries:
        seq = row["serial"]
        if (
            type(seq) is not int
            or seq < 1
            or previous is not None
            and seq != previous + 1
            or type(row["bytes"]) is not int
            or not 0 < row["bytes"] <= 1048576
            or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
        ):
            raise ValueError("invalid or discontinuous NAT segment manifest")
        previous = seq
    if document["version"] != 1 or document["last_serial"] != (previous or 0):
        raise ValueError("invalid NAT segment manifest")
    return entries


def sealed_records(directory):
    """Return only the sealed, contiguous committed snapshot, or reject the read."""
    raw = (directory / MANIFEST).read_bytes()
    entries = manifest_entries(json.loads(raw))
    records = []
    for row in entries:
        with (directory / segment_name(row["serial"])).open("rb") as source:
            body = source.read(row["bytes"] + 1)
        if (
            len(body) != row["bytes"]
            or not body.endswith(b"\n")
            or hashlib.sha256(body).hexdigest() != row["sha256"]
        ):
            raise ValueError("missing, truncated or corrupt NAT segment")
        for offset, line in enumerate(body.splitlines(), 1):
            event = json.loads(line)
            if (event["segment"], event["offset"]) != (row["serial"], offset):
                raise ValueError("NAT event offset differs from its segment")
            records.append(event)
    if (directory / MANIFEST).read_bytes() != raw:
        raise ValueError("NAT retention changed during read")
    return records


class Evidence:
    def __init__(self, directory, metadata, limit, retention):
        self.directory = directory
        self.metadata = metadata
        self.limit = limit
        self.retention = retention
        try:
            self.sealed = manifest_entries(json.loads((directory / MANIFEST).read_bytes()))
            previous_records = sealed_records(directory)
        except FileNotFoundError:
            if (directory / MANIFEST).exists() or segments(directory):
                raise
            self.sealed = []
            previous_records = []
            atomic_json(directory / MANIFEST, {"version": 1, "last_serial": 0, "segments": []})
        self.last_observed = previous_records[-1]["observed_utc"] if previous_records else None
        self.serial = self.sealed[-1]["serial"] if self.sealed else 0
        self.path = directory / ".events.partial"
        self.path.unlink(missing_ok=True)
        # A crash after rename and before manifest commit leaves one uncommitted segment.
        stray = directory / segment_name(self.serial + 1)
        stray.unlink(missing_ok=True)
        if any(int(path.stem.split("-")[1]) > self.serial for path in segments(directory)):
            raise ValueError("unexpected uncommitted NAT segment sequence")
        self.size = self.offset = 0

    def seal(self):
        if not self.size:
            return
        serial = self.serial + 1
        final = self.directory / segment_name(serial)
        if final.exists():
            raise ValueError("NAT segment already exists")
        with self.path.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
        self.path.replace(final)
        entry = {"serial": serial, "bytes": self.size, "sha256": digest}
        sealed = [*self.sealed, entry][-self.retention :]
        atomic_json(
            self.directory / MANIFEST,
            {
                "version": 1,
                "last_serial": serial,
                "segments": sealed,
            },
        )
        first = sealed[0]["serial"]
        for part in segments(self.directory):
            if int(part.stem.split("-")[1]) < first:
                part.unlink()
        self.sealed, self.serial = sealed, serial
        self.size = self.offset = 0

    def write(self, record):
        data = {
            **self.metadata,
            "event_id": uuid4().hex,
            "observed_utc": now(),
            "kernel_timestamp": None,
            "evidence_source": "netlink-event",
            "integrity": "observed",
            **record,
        }
        while True:
            encoded = (
                json.dumps(
                    {
                        **data,
                        "segment": self.serial + 1,
                        "offset": self.offset + 1,
                    },
                    separators=(",", ":"),
                ).encode()
                + b"\n"
            )
            if len(encoded) > self.limit:
                raise ValueError("event record exceeds segment bound")
            if self.size + len(encoded) <= self.limit:
                break
            self.seal()
        with self.path.open("ab") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(encoded)
            file.flush()
            os.fsync(file.fileno())
        self.size += len(encoded)
        self.offset += 1

    def gap(self, reason, since, drops=None):
        self.write(
            {
                "type": "GAP",
                "reason": reason,
                "since": since,
                "known_drops": drops,
                "integrity": "incomplete",
                "evidence_source": "collector",
            }
        )


def snapshot():
    result = subprocess.run((*COMMAND, "-L"), capture_output=True, text=True, check=True, timeout=8)
    if "No buffer space" in result.stderr or "ENOBUFS" in result.stderr:
        raise ValueError("snapshot netlink loss")
    flows, identities = set(), set()
    for line in result.stdout.splitlines():
        row = parse(line, snapshot=True)
        if row:
            if row["conntrack_id"] in identities or len(flows) >= 65536:
                raise ValueError("duplicate or over-limit conntrack snapshot")
            identities.add(row["conntrack_id"])
            flows.add(row["flow"])
    return flows


class Reconcile:
    def __init__(self, log):
        self.log = log
        self.known = set()
        self.dirty = set()
        self.seen = {}
        self.updates = {}
        self.identities = {}
        self.clean_since = None
        self.checkpoint = now()
        self.eligible_since = self.checkpoint

    def gap(self, reason, drops=None, since=None):
        self.log.gap(reason, min(self.checkpoint, since) if since else self.checkpoint, drops)
        self.clean_since = None
        self.eligible_since = now()

    def record(self, row):
        key, kind, identity = row["flow"], row["type"], row["conntrack_id"]
        if kind not in {"NEW", "UPDATE", "DESTROY"}:
            self.gap("unknown-event-type")
            return
        if kind != "UPDATE":
            self.dirty.add(key)
            stamp = row.get("kernel_timestamp")
            if stamp and (
                datetime.fromisoformat(stamp).timestamp() + 1
                <= datetime.fromisoformat(self.checkpoint).timestamp()
            ):
                self.gap("event-delivered-after-covered-checkpoint", since=stamp)
        if kind == "NEW":
            if key in self.known or key in self.seen:
                self.gap("duplicate-new", 0)
            if identity in self.identities and self.identities[identity] != key:
                self.gap("conntrack-id-reused-without-destroy")
            if len(self.known) >= 65536:
                raise ValueError("conntrack event tracking bound reached")
            self.identities[identity] = key
            self.known.add(key)
        elif key not in self.known:
            self.gap("missing-new-or-duplicate-destroy")
        elif kind == "UPDATE":
            if self.updates.get(key) == row["record_hash"]:
                self.gap("duplicate-update", 0)
            self.updates[key] = row["record_hash"]
        elif kind == "DESTROY":
            self.known.remove(key)
            if self.identities.get(identity) == key:
                self.identities.pop(identity)
            self.updates.pop(key, None)
            self.seen[key] = None
            if len(self.seen) > 8192:
                self.seen.pop(next(iter(self.seen)))
        self.log.write(row)

    def reconcile(self, actual, began=None):
        began = began or now()
        # A dump is not an atomic snapshot. Transitions during the dump/drain invalidate
        # this window even if their XOR happens to cancel.
        if self.dirty:
            self.gap("snapshot-overlapped-transitions")
        elif self.known != actual:
            self.gap("snapshot-event-disagreement")
            self.known = actual
            self.identities = {i: key for i, key in self.identities.items() if key in actual}
            self.updates = {key: value for key, value in self.updates.items() if key in actual}
        elif self.clean_since is None and self.eligible_since <= began:
            self.clean_since = self.eligible_since
        if self.clean_since:
            self.checkpoint = began
        self.log.write(
            {
                "type": "CHECKPOINT",
                "clean_since": self.clean_since,
                "covered_until": began if self.clean_since else None,
                "evidence_source": "netlink-snapshot",
                "integrity": "reconciled" if self.clean_since else "incomplete",
            }
        )
        self.log.seal()


def collect(directory, metadata, limit, retention, interval, tolerance):
    os.umask(0o077)
    log = Evidence(directory, metadata, limit, retention)
    audit = Reconcile(log)
    status = directory / "collector.json"
    status.unlink(missing_ok=True)
    log.gap("collector-start-or-restart", log.last_observed or now())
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
                heartbeat = 0
                last_verified = None
                while child.poll() is None:
                    for key, _ in watcher.select(timeout=0.5):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            if key.data:
                                audit.gap("partial-netlink-record")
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
                        began = now()
                        pending = pool.submit(snapshot)
                        drain_until = None
                    if pending is not None and pending.done():
                        if drain_until is None:
                            drain_until = monotonic() + 0.75
                        elif monotonic() >= drain_until:
                            try:
                                actual = pending.result()
                            except (ValueError, KeyError, OSError, subprocess.SubprocessError):
                                audit.gap("snapshot-failure")
                                log.seal()
                            else:
                                audit.reconcile(actual, began)
                                if audit.clean_since:
                                    last_verified = began
                            due = monotonic() + interval
                            pending = None
                    if monotonic() >= heartbeat:
                        atomic_json(
                            status,
                            {
                                **metadata,
                                "pid": os.getpid(),
                                "utc": now(),
                                "clean_since": audit.clean_since,
                                "last_verified": last_verified,
                            },
                        )
                        heartbeat = monotonic() + 2
                audit.gap("event-stream-exited")
                log.seal()
                raise RuntimeError("conntrack event stream exited")
        finally:
            status.unlink(missing_ok=True)
            if child.poll() is None:
                child.terminate()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("instance")
    parser.add_argument("deployment_generation")
    parser.add_argument("version", type=int)
    parser.add_argument("digest")
    parser.add_argument("limit", type=int)
    parser.add_argument("retention", type=int)
    parser.add_argument("interval", type=int)
    parser.add_argument("tolerance", type=int)
    args = parser.parse_args()
    metadata = {
        "deployment": args.instance,
        "deployment_generation": args.deployment_generation,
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
