"""Bounded iperf3 evidence from an accounted, owned subscriber namespace."""

import argparse
import fcntl
import json
import math
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network
from time import monotonic
from uuid import uuid4

from automation.nat_events import atomic_json
from automation.pppoe import poll, require
from automation.runtime import LabError

PORT = 5201
CAPACITY_PORT = 55201
DURATION = 25
OMIT = 3
TIMEOUT = 39
SESSION_KEYS = (
    "subscriber",
    "profile",
    "sid",
    "class",
    "interface",
    "ifindex",
    "group",
    "ipv4",
    "delegated_prefix",
    "pd_generation",
    "policy_revision",
)


@dataclass(frozen=True)
class Trial:
    family: int
    direction: str
    streams: int
    protocol: str = "tcp"
    offered_bps: int | None = None

    def __post_init__(self):
        if (
            self.family not in (4, 6)
            or self.direction not in ("upload", "download")
            or self.streams not in (1, 4)
            or self.protocol not in ("tcp", "udp")
            or self.protocol == "udp"
            and (self.streams != 1 or self.offered_bps is None)
            or self.offered_bps is not None
            and not 1 <= self.offered_bps <= 325_000_000
        ):
            raise ValueError("unsupported iperf3 scenario")


@contextmanager
def reserve(path, *, recovery=False, resilience=False):
    with os.fdopen(
        os.open(path / "stage08.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+"
    ) as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LabError("the owned deployment has an active Stage 08 measurement") from exc
        if not recovery and (path / "stage08-plan.json").exists():
            require(plan_record(path)["state"] == "complete", "benchmark plan recovery is pending")
        if not resilience:
            from automation.resilience import load_record

            ownership = load_record(path)
            require(
                not ownership or ownership["stage"] == "RECOVERED", "resilience recovery is pending"
            )
        yield


def plan_record(path):
    record = json.loads((path / "stage08-plan.json").read_text())
    require(
        isinstance(record, dict) and record.get("state") in {"pending", "complete"},
        "invalid benchmark recovery journal",
    )
    return record


def mutation_available(path):
    if (path / "stage08.lock").exists():
        with reserve(path, resilience=True):
            return


def metric(value, key):
    result = value[key]
    if type(result) not in (int, float) or not math.isfinite(result) or result < 0:
        raise ValueError(f"invalid iperf3 {key}")
    return result


def parse_measurement(raw, trial, *, duration=DURATION, omit=OMIT):
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("error"):
        raise ValueError("iperf3 did not complete the measurement")
    start, end = data["start"], data["end"]
    test = start["test_start"]
    if (
        test["protocol"].lower(),
        test["reverse"],
        test["num_streams"],
        test["duration"],
        test["omit"],
    ) != (trial.protocol, int(trial.direction == "download"), trial.streams, duration, omit):
        raise ValueError("iperf3 output belongs to a different scenario")
    destination = start["connected"][0]["remote_host"]
    if ip_address(destination).version != trial.family:
        raise ValueError("iperf3 address family differs")
    connection = start["connecting_to"]
    if connection["host"] != destination:
        raise ValueError("iperf3 connection target differs")
    sender, receiver = end["sum_sent"], end["sum_received"]
    if (
        not data["intervals"]
        or min(metric(row, "seconds") for row in (sender, receiver)) < duration - 1
    ):
        raise ValueError("iperf3 result has insufficient measured duration")
    result = {
        "target": destination,
        "port": connection["port"],
        "sender_bps": metric(sender, "bits_per_second"),
        "receiver_bps": metric(receiver, "bits_per_second"),
        "sender_bytes": metric(sender, "bytes"),
        "receiver_bytes": metric(receiver, "bytes"),
        "seconds": metric(receiver, "seconds"),
        "cpu_percent": {
            key: metric(end["cpu_utilization_percent"], key)
            for key in ("host_total", "remote_total")
        },
        "iperf_version": start["version"],
    }
    if trial.protocol == "tcp":
        result["retransmissions"] = metric(sender, "retransmits")
    else:
        if metric(receiver, "packets") <= 0 or metric(receiver, "lost_percent") > 100:
            raise ValueError("invalid iperf3 UDP receiver result")
        result.update(
            {
                key: metric(receiver, key)
                for key in ("lost_percent", "jitter_ms", "packets", "lost_packets")
            }
        )
    if min(result["sender_bytes"], result["receiver_bytes"]) <= 0:
        raise ValueError("iperf3 did not transport application data")
    return result


def intervals(document, *, sender, omitted):
    measured, warmup = [], 0
    warmed = 0.0
    for item in document["intervals"]:
        row = item["sum"]
        start, stop = (metric(row, key) for key in ("start", "end"))
        require(
            stop > start and row["sender"] is sender and type(row["omitted"]) is bool,
            "iperf3 interval direction or duration is invalid",
        )
        size = metric(row, "bytes")
        require(type(size) is int, "iperf3 interval byte counter is invalid")
        if row["omitted"]:
            require(not measured and abs(start - warmed) < 0.06, "incorrect omitted intervals")
            warmed = stop
            warmup += size
        else:
            previous = measured[-1][1] if measured else 0
            require(abs(start - previous) < 0.06, "missing or duplicate measured interval")
            measured.append([start, stop, size])
    require(measured and abs(warmed - omitted) < 0.25, "insufficient interval or warm-up data")
    return measured, warmup, warmed


def timed_measurement(raw, trial, launched, finished, *, duration=DURATION, omit=OMIT):
    result = parse_measurement(raw, trial, duration=duration, omit=omit)
    data = json.loads(raw)
    remote = data["server_output_json"]
    require(not remote.get("error"), "iperf3 server did not complete the measurement")
    reverse = trial.direction == "download"
    sent, swarm, _ = intervals(remote if reverse else data, sender=True, omitted=omit)
    received, rwarm, warmed = intervals(data if reverse else remote, sender=False, omitted=omit)
    require(
        min(sent[-1][1], received[-1][1]) >= duration - 0.75
        and max(sent[-1][1], received[-1][1]) <= duration + 1.5,
        "measured bins differ from the intended duration",
    )
    connections = data["start"]["connected"]
    sources = {row["local_host"] for row in connections}
    require(
        len(connections) == trial.streams
        and len(sources) == 1
        and all(
            row["remote_host"] == result["target"] and row["remote_port"] == result["port"]
            for row in connections
        ),
        "iperf3 streams do not share the expected source and destination",
    )
    server = remote["start"]["connected"]
    require(
        len(server) == trial.streams
        and all(
            row["local_host"] == result["target"] and row["local_port"] == result["port"]
            for row in server
        ),
        "iperf3 server stream identity differs",
    )
    # Work with a timing envelope around the receiver phase. It includes
    # connect, remote startup, flush and process-exit uncertainty.
    earliest = launched + warmed - 0.05
    latest = finished - received[-1][1] + 0.05
    require(earliest <= latest and finished > launched, "iperf3 clock or duration is inconsistent")
    result.update(
        source=sources.pop(),
        server_peers=sorted({row["remote_host"] for row in server}),
        launched=launched,
        finished=finished,
        omitted=omit,
        earliest_measurement_start=earliest,
        latest_measurement_start=latest,
        measured_interval_start=[earliest + received[0][0], latest + received[0][0]],
        measured_interval_end=[earliest + received[-1][1], latest + received[-1][1]],
        receiver_intervals=received,
        sender_intervals=sent,
        sender_warmup_bytes=swarm,
        receiver_warmup_bytes=rwarm,
    )
    return result


def shared_goodput(rows):
    left = max(row["measured_interval_start"][1] for row in rows)
    right = min(row["measured_interval_end"][0] for row in rows)
    elapsed = right - left
    threshold = 0.8 * min(row["seconds"] for row in rows)
    if elapsed < threshold:
        return None
    lower = upper = 0
    for row in rows:
        first, last = row["earliest_measurement_start"], row["latest_measurement_start"]
        for start, end, size in row["receiver_intervals"]:
            if first + start >= left and last + end <= right:
                lower += size
            if last + end > left and first + start < right:
                upper += size
    return {
        "start": left,
        "end": right,
        "seconds": elapsed,
        "lower_bps": 8 * lower / elapsed,
        "upper_bps": 8 * upper / elapsed,
    }


def classify(values, target, capacity, *, enforced, measured, blocked=False, contended=False):
    if blocked:
        return {"status": "BLOCKED"}
    if len(values) != 3 or not measured:
        return {
            "status": "INCONCLUSIVE",
            "reason": "three actual receiver measurements are required",
        }
    median = sorted(values)[1]
    result = {
        "repetitions_bps": values,
        "median_bps": median,
        "target_bps": target,
        "capacity_bps": capacity,
    }
    if not enforced or any(value > target * 1.15 for value in values):
        return {**result, "status": "FAIL", "reason": "rate state or upper bound violation"}
    if capacity is None or capacity < target * 1.20 or contended:
        return {**result, "status": "INCONCLUSIVE", "reason": "capacity evidence or resources"}
    if all(target * 0.85 <= value <= target * 1.15 for value in values):
        return {**result, "status": "PASS"}
    return {**result, "status": "FAIL", "reason": "receiver goodput outside tolerance"}


def summarize(repetitions, baseline):
    """Classify only repeated evidence for the same deployment and subscriber generation."""
    require(
        len(repetitions) == 3 and 1 <= len(repetitions[0]) <= 2,
        "three complete subscriber measurement repetitions are required",
    )
    first = repetitions[0][0]
    trials = [row["trial"] for row in repetitions[0]]
    target = first["target_bps"]
    records = []
    for group in repetitions:
        require([row["trial"] for row in group] == trials, "measurement scenarios changed")
        for row in group:
            require(
                all(row[key] == first[key] for key in ("instance", "generation", "session"))
                and row["target_bps"] == target
                and row["exit"] == 0,
                "subscriber, session, service rate or outcome changed between repetitions",
            )
            records.append(row)
    baseline_rate = None
    if baseline is not None:
        require(baseline["instance"] == first["instance"], "capacity belongs to a different lab")
        if baseline.get("scope") == "transit":
            require(
                baseline.get("generation") == first["generation"], "obsolete transit diagnostic"
            )
        require(
            baseline["trial"]["direction"] == trials[0]["direction"]
            and baseline["trial"]["streams"] == trials[0]["streams"]
            and baseline["trial"]["family"] in {trial["family"] for trial in trials},
            "capacity was measured for a different direction or service path",
        )
        baseline_rate = baseline["receiver_bps"]
    diagnostic = baseline_rate
    if baseline and baseline.get("scope") == "subscriber":
        require(
            baseline.get("generation") == first["generation"]
            and baseline.get("session") == first["session"]
            and baseline["trial"]["protocol"] == trials[0]["protocol"]
            and baseline["trial"]["family"] == trials[0]["family"]
            and len(trials) == 1,
            "capacity belongs to another generation, protocol or path",
        )
    else:
        baseline_rate = None
    shared = [shared_goodput(group) for group in repetitions] if len(trials) == 2 else None
    if shared is not None and any(window is None for window in shared):
        return {
            "status": "INCONCLUSIVE",
            "reason": "insufficient measured dual-stack overlap",
            "shared_intervals": shared,
        }
    contended = any(
        cpu["throttled_usec"] > 250_000
        or cpu.get("memory_pressure_events", 0) > 0
        or (cpu["quota"] is not None and cpu["cores"] >= 0.95 * cpu["quota"] / cpu["period"])
        for row in records
        for cpu in row["cpu"].values()
    )
    values = (
        [window["lower_bps"] for window in shared]
        if shared is not None
        else [group[0]["receiver_bps"] for group in repetitions]
    )
    result = classify(
        values,
        target,
        baseline_rate,
        enforced=True,
        measured=True,
        contended=contended,
    )
    if (
        shared
        and result["status"] == "PASS"
        and any(window["upper_bps"] > target * 1.15 for window in shared)
    ):
        result.update(
            status="INCONCLUSIVE", reason="receiver interval uncertainty crosses tolerance"
        )
    return {
        **result,
        "session": first["session"],
        "raw": [[row["raw"] for row in group] for group in repetitions],
        "offered_bps": [trial["offered_bps"] for trial in trials],
        "capacity_raw": baseline.get("raw") if baseline else None,
        "capacity_method": baseline.get("method") if baseline else None,
        "diagnostic_capacity_bps": diagnostic if baseline_rate is None else None,
        "shared_intervals": shared,
    }


def iperf_arguments(address, port, trial, duration=DURATION, omit=OMIT):
    return (
        "iperf3",
        "-J",
        "--get-server-output",
        f"-{trial.family}",
        "-c",
        address,
        "-p",
        str(port),
        "-t",
        str(duration),
        "-O",
        str(omit),
        "-P",
        str(trial.streams),
        *(("-R",) if trial.direction == "download" else ()),
        *(("-u", "-l", "1200") if trial.protocol == "udp" else ()),
        *(("-b", str(trial.offered_bps)) if trial.offered_bps else ()),
    )


def expect_same_session(before, after):
    require(
        all(before[key] == after[key] for key in SESSION_KEYS),
        "subscriber session or profile changed during measurement",
    )
    require(
        all(before[key] == after[key] for key in ("download_kbps", "upload_kbps")),
        "subscriber service rate changed during measurement",
    )


def tc_delta(before, after):
    require(
        before["tc"].get("identity") == after["tc"].get("identity"),
        "tc action or qdisc identity changed during measurement",
    )
    delta = {}
    for direction in ("downstream", "upstream"):
        prior, current = before["tc"][direction], after["tc"][direction]
        delta[direction] = {}
        for key in ("bytes", "packets", "drops", "overlimits"):
            require(current[key] >= prior[key], "tc counters reset during measurement")
            delta[direction][key] = current[key] - prior[key]
        require(delta[direction]["bytes"] > 0, "tc counters did not observe the trial")
    return delta


def correlate_counters(rows, trials, delta):
    direction = trials[0].direction
    require(all(trial.direction == direction for trial in trials), "measurement direction changed")
    active = delta["upstream" if direction == "upload" else "downstream"]
    # tc includes transport headers, the omit interval and retry traffic.
    # Bound uncaptured lab background to 256 KiB and up to 128 bytes per packet.
    measured = sum(
        row["sender_bytes" if direction == "upload" else "receiver_bytes"] for row in rows
    )
    wire = sum(
        sum(
            interval[2]
            for interval in row[
                "sender_intervals" if direction == "upload" else "receiver_intervals"
            ]
        )
        + row["sender_warmup_bytes" if direction == "upload" else "receiver_warmup_bytes"]
        + row.get("retransmissions", 0) * 1492
        for row in rows
    )
    require(
        active["packets"] > 0
        and measured * 0.95
        <= active["bytes"]
        <= max(wire, measured) + active["packets"] * 128 + 262144,
        "tc byte and packet counters do not agree with the measured HOST path",
    )
    if all(trial.protocol == "udp" for trial in trials):
        missing = sum(row["lost_packets"] for row in rows)
        require(
            direction != "upload" or missing == 0 or active["drops"] > 0,
            "UDP loss lacks upstream policing counter evidence",
        )


class Bench:
    def __init__(self, path, profile, info, rows, execute, docker, output):
        from automation.aaa import AAA
        from automation.bgp import BGP
        from automation.pppoe import Fixture

        self.path, self.profile, self.info, self.output = path, profile, info, output
        self.rows, self.execute, self.docker = rows, execute, docker
        self.aaa = AAA(path, profile, info["instance"], rows, execute, docker)
        self.fixture = Fixture(path, profile, rows, execute, docker, aaa=self.aaa)
        self.bgp = BGP(path, profile, info["instance"], rows, execute, docker)
        from automation.ipv6_pd import IPv6PD

        self.ipv6 = IPv6PD(path, {"profile": profile}, info, rows, execute, docker, self.aaa)
        # Reuse the inventory route builders for the simulator service addresses.
        from automation.ipam.validate import load_inventory
        from automation.ipv4_routes import build_routes
        from automation.ipv6_routes import build_routes as native_routes
        from automation.nat_allocator.allocator import allocate

        inventory = load_inventory(path / "inventory.json")
        self.targets = {
            4: build_routes(inventory, profile, allocate(inventory, profile))["simulation"],
            6: native_routes(profile, inventory)["simulation"],
        }

    def verify(self):
        from automation.lifecycle import load_state, owned_containers, verify_container

        plan, info = load_state(self.path, self.profile)
        require(info == self.info, "deployment identity changed during measurement")
        rows = owned_containers(plan, info["instance"])
        require(set(rows) == set(self.rows), "owned deployment nodes changed")
        for node, row in rows.items():
            require(
                (row["Id"], row["State"]["Pid"])
                == (self.rows[node]["Id"], self.rows[node]["State"]["Pid"]),
                "deployment namespace changed during measurement",
            )
            verify_container(row, plan["nodes"][node], info["image_ids"], plan)
        require(self.bgp.state()["phase"] == "configured", "BGP configuration is pending")

    def run_raw(self, host, address, port, trial, *, window=False):
        started = datetime.now(UTC).isoformat()
        name = uuid4().hex
        path = self.output / f"{name}.raw.json"
        args = iperf_arguments(address, port, trial)
        if window:
            wrapper = (
                "import json, subprocess, sys, time\n"
                "start = time.monotonic()\n"
                "r = subprocess.run(sys.argv[1:], capture_output=True, text=True, timeout=35)\n"
                "print(json.dumps([start, time.monotonic(), r.stdout]))\n"
                "raise SystemExit(r.returncode)\n"
            )
            args = ("python3", "-c", wrapper, *args)
        try:
            result = self.execute(self.rows[host], *args, check=False, timeout=TIMEOUT)
        except subprocess.TimeoutExpired as exc:
            atomic_json(
                self.output / f"{name}.failure.json",
                {"started": started, "trial": asdict(trial), "status": "timeout"},
            )
            raise LabError("iperf3 client timed out") from exc
        atomic_json(
            path, {"stdout": result.stdout, "exit": result.returncode, "timestamp": started}
        )
        atomic_json(
            self.output / f"{name}.process.json",
            {"started": started, "exit": result.returncode, "trial": asdict(trial)},
        )
        require(result.returncode == 0, "iperf3 client exited unsuccessfully")
        if window:
            launched, finished, raw = json.loads(result.stdout)
            observed = timed_measurement(raw, trial, launched, finished)
        else:
            observed = parse_measurement(result.stdout, trial)
        require(
            observed["target"] == address and observed["port"] == port,
            "iperf3 used an unexpected peer or port",
        )
        return {**observed, "raw": path.name, "timestamp": started, "exit": result.returncode}

    def host_resources(self, nodes):
        values = {}
        for node in nodes:
            raw = self.execute(
                self.rows[node],
                "cat",
                "/sys/fs/cgroup/cpu.stat",
                timeout=3,
            ).stdout.splitlines()
            limits = self.execute(
                self.rows[node],
                "cat",
                "/sys/fs/cgroup/cpu.max",
                "/sys/fs/cgroup/memory.current",
                "/sys/fs/cgroup/memory.max",
                "/sys/fs/cgroup/memory.events",
                timeout=3,
            ).stdout.splitlines()
            quota, period = limits[0].split()
            pairs = dict(line.split() for line in raw)
            events = dict(line.split() for line in limits[3:])
            values[node] = {
                "usage_usec": int(pairs["usage_usec"]),
                "throttled_usec": int(pairs["throttled_usec"]),
                "quota": None if quota == "max" else int(quota),
                "period": int(period),
                "memory_current": int(limits[1]),
                "memory_limit": None if limits[2] == "max" else int(limits[2]),
                "memory_events": sum(int(events[name]) for name in ("high", "max", "oom")),
            }
        return values

    def subscriber_evidence(self, subscriber):
        from automation.qos import inspect

        row = inspect(self.fixture, subscriber, self.info["instance"])
        state = self.ipv6.cfg()
        journal = json.loads(self.ipv6.journal(state).read_text())
        prefix = journal["rows"].get(subscriber, {})
        require(
            not journal["pending"]
            and prefix.get("class") == row["class"]
            and prefix.get("sid") == row["sid"]
            and prefix.get("ifindex") == row["ifindex"]
            and prefix.get("grant_until", 0) > monotonic(),
            "no verified native IPv6 prefix",
        )
        revision = policy_revision(self.aaa.db, subscriber)
        require(
            revision["profile"] == row["profile"], "subscriber policy changed during inspection"
        )
        return {
            **row,
            "policy_revision": revision["revision"],
            "delegated_prefix": prefix["prefix"],
            "pd_generation": prefix["lease_id"],
            "lan": prefix["lan"],
        }

    def reconnect(self, subscriber):
        import sys

        from automation.stage02 import ROOT

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "automation.lifecycle",
                "pppoe-reconnect",
                "--apply",
                "--profile",
                self.profile,
                "--subscriber",
                subscriber,
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=75,
            check=False,
        )
        require(result.returncode == 0, "controlled subscriber reconnect failed")

    def restore_plan(self, subscriber, profile):
        from automation.lifecycle import lab_lock
        from automation.qos import ERRORS

        def ready():
            from automation.lifecycle import lab_lock

            try:
                with lab_lock(wait=8):
                    return self.subscriber_evidence(subscriber)["profile"] == profile
            except ERRORS:
                return False

        try:
            poll(ready, "restored plan on existing session", 12)
        except LabError:
            with lab_lock(wait=8):
                self.verify()
            self.reconnect(subscriber)
            poll(ready, "restored plan on new session", 45)

    def measure(self, subscriber, trials):
        from automation.lifecycle import lab_lock

        require(
            1 <= len(trials) <= 2 and len({trial.family for trial in trials}) == len(trials),
            "at most one trial per simulator address family",
        )
        host = self.fixture.book["subscribers"][subscriber]["host"]
        with lab_lock(wait=8):
            self.verify()
            before = self.subscriber_evidence(subscriber)
            circuit = self.fixture.book["subscribers"][subscriber]
            nodes = [
                host,
                circuit["cpe"],
                before["nas"],
                "cgn-01",
                "edge-01",
                "upstream-01",
                "internet-01",
            ]
            resources = self.host_resources(nodes)
        started = monotonic()
        with ThreadPoolExecutor(max_workers=len(trials)) as pool:
            measurements = list(
                pool.map(
                    lambda trial: self.run_raw(
                        host, self.targets[trial.family], PORT, trial, window=True
                    ),
                    trials,
                )
            )
        with lab_lock(wait=8):
            self.verify()
            after = self.subscriber_evidence(subscriber)
            expect_same_session(before, after)
            delta = tc_delta(before, after)
            for row, trial in zip(measurements, trials, strict=True):
                source = ip_address(row["source"])
                if trial.family == 4:
                    require(source == ip_address(circuit["host_ip"]), "unexpected IPv4 HOST source")
                    require(
                        set(row["server_peers"]) <= {"198.51.100.10", "198.51.100.11"},
                        "unexpected NAT444 source at simulator",
                    )
                else:
                    require(
                        source in ip_network(before["lan"])
                        and row["server_peers"] == [str(source)],
                        "unexpected IPv6 HOST or simulator source",
                    )
            correlate_counters(measurements, trials, delta)
            later = self.host_resources(nodes)
        elapsed = monotonic() - started
        require(
            all(
                later[node]["quota"] == before_data["quota"]
                and later[node]["period"] == before_data["period"]
                and later[node]["usage_usec"] >= before_data["usage_usec"]
                and later[node]["throttled_usec"] >= before_data["throttled_usec"]
                and later[node]["memory_limit"] == before_data["memory_limit"]
                and later[node]["memory_events"] >= before_data["memory_events"]
                for node, before_data in resources.items()
            ),
            "CPU quota changed or resource counters reset",
        )
        for row, trial in zip(measurements, trials, strict=True):
            row.update(
                {
                    "instance": self.info["instance"],
                    "generation": self.bgp.state()["identity"],
                    "session": {key: before[key] for key in SESSION_KEYS},
                    "trial": asdict(trial),
                    "target_bps": before[f"{trial.direction}_kbps"] * 1000,
                    "tc": before["tc"],
                    "tc_delta": delta,
                    "cpu": {
                        node: {
                            "cores": (later[node]["usage_usec"] - value["usage_usec"])
                            / (elapsed * 1e6),
                            "throttled_usec": later[node]["throttled_usec"]
                            - value["throttled_usec"],
                            "quota": value["quota"],
                            "period": value["period"],
                            "memory_peak_observed": max(
                                value["memory_current"], later[node]["memory_current"]
                            ),
                            "memory_limit": value["memory_limit"],
                            "memory_pressure_events": later[node]["memory_events"]
                            - value["memory_events"],
                        }
                        for node, value in resources.items()
                    },
                }
            )
            atomic_json(self.output / row["raw"].replace(".raw.", ".normalized."), row)
        return measurements

    def capacity(self, family, direction, streams):
        from automation.lifecycle import lab_lock

        upstream = self.bgp.routers["upstream-01"]
        local = next(peer.local for peer in upstream.peers if peer.family == family)
        with lab_lock(wait=8):
            self.verify()
            before = self.host_resources(("edge-01", "upstream-01"))
            listener = ("ss", f"-{family}", "-Hntl", "sport", "=", f":{CAPACITY_PORT}")
            require(
                not self.execute(self.rows["upstream-01"], *listener, timeout=3).stdout.strip(),
                "owned capacity listener port is already in use",
            )
            self.docker(
                "exec",
                "-d",
                "--user",
                "65534:65534",
                self.rows["upstream-01"]["Id"],
                "timeout",
                str(TIMEOUT),
                "iperf3",
                "-s",
                "-1",
                "-J",
                f"-{family}",
                "-B",
                local,
                "-p",
                str(CAPACITY_PORT),
                "--server-bitrate-limit",
                "335M",
                timeout=4,
            )
            poll(
                lambda: (
                    f"[{local}]:{CAPACITY_PORT}" if family == 6 else f"{local}:{CAPACITY_PORT}"
                )
                in self.execute(
                    self.rows["upstream-01"],
                    *listener,
                    timeout=3,
                ).stdout,
                "isolated capacity listener",
                6,
            )
        trial = Trial(family, direction, streams, offered_bps=320_000_000 // streams)
        result = self.run_raw("edge-01", local, CAPACITY_PORT, trial)
        with lab_lock(wait=8):
            self.verify()
            after = self.host_resources(("edge-01", "upstream-01"))
        return {
            **result,
            "trial": asdict(trial),
            "instance": self.info["instance"],
            "method": "diagnostic unshaped owned EDGE–UPSTREAM transit",
            "scope": "transit",
            "resources_before": before,
            "resources_after": after,
            "generation": self.bgp.state()["identity"],
        }


def change_plan(profile, subscriber, plan, *, operation=None, restoring=False):
    import sys

    from automation.stage02 import ROOT

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "automation.subscriber_manager.cli",
            "--profile",
            profile,
            "--apply",
            ("benchmark-restore" if restoring else "benchmark-apply") if operation else "plan",
            subscriber,
            *(("--operation", operation) if operation else ("--plan", plan)),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    require(result.returncode == 0, "audited subscriberctl rate mutation failed")
    return json.loads(result.stdout)


def policy_revision(db, subscriber):
    from automation.subscriber_manager.database import copy_parameters

    statement = copy_parameters("subject", "username text", [[subscriber]])
    return json.loads(
        db.psql(statement + "SELECT benchmark_policy(username) FROM subject;", "isp_provision")
    )


def recover_plan(bench):
    record = plan_record(bench.path)
    require(record["state"] == "pending", "no pending benchmark restoration")
    require(
        record["instance"] == bench.info["instance"],
        "benchmark belongs to another deployment instance",
    )
    subscriber = record["subscriber"]
    result = change_plan(
        bench.profile, subscriber, record["original"], operation=record["operation"], restoring=True
    )
    bench.restore_plan(subscriber, record["original"])
    require(
        policy_revision(bench.aaa.db, subscriber) == result["sql"],
        "subscriber policy changed during restoration verification",
    )
    atomic_json(
        bench.path / "stage08-plan.json", {**record, "state": "complete", "recovery": result}
    )
    return result


@contextmanager
def temporary_plan(bench, subscriber, plan):
    current = policy_revision(bench.aaa.db, subscriber)
    old = current["profile"]
    if old == plan:
        yield {"sql": "unchanged"}
        return
    marker = bench.path / "stage08-plan.json"
    if marker.exists():
        require(
            plan_record(bench.path)["state"] == "complete", "benchmark plan recovery is pending"
        )
    operation = str(uuid4())
    atomic_json(
        marker,
        {
            "instance": bench.info["instance"],
            "generation": bench.bgp.state()["identity"],
            "benchmark_run": bench.output.name,
            "subscriber": subscriber,
            "original": old,
            "temporary": plan,
            "revision": current["revision"],
            "operation": operation,
            "state": "pending",
            "recovery": "required",
        },
    )
    applied = None
    try:
        applied = change_plan(bench.profile, subscriber, plan, operation=operation)
        yield applied
    finally:
        restoration = recover_plan(bench)
        if applied is not None:
            applied["restoration"] = restoration


def owned_bench(profile, output):
    from automation.lifecycle import STATE_ROOT, docker, execute, load_state, owned_containers

    path = STATE_ROOT / profile
    plan, info = load_state(path, profile)
    require(
        plan.get("bgp") and (path / "pppoe.json").is_file(), "an owned Stage 08 lab is required"
    )
    rows = owned_containers(plan, info["instance"])
    require(rows.keys() == plan["nodes"].keys(), "owned lab is incomplete")
    return Bench(path, profile, info, rows, execute, docker, output)


def main():
    from automation.lifecycle import docker_endpoint, lab_lock, require_root
    from automation.stage02 import ROOT

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("smoke", "full"), required=True)
    parser.add_argument("--apply", action="store_true", required=True)
    parser.add_argument("--subscriber")
    parser.add_argument("--recover-plan", action="store_true")
    parser.add_argument("--capacity", action="store_true")
    args = parser.parse_args()
    if args.recover_plan == bool(args.subscriber) or args.recover_plan and args.capacity:
        parser.error("select a subscriber benchmark or --recover-plan")
    require_root("Stage 08 throughput")
    docker_endpoint()
    output = ROOT / "generated" / "throughput" / args.profile / uuid4().hex
    output.mkdir(mode=0o700, parents=True)
    with ExitStack() as stack:
        with lab_lock(wait=8):
            bench = owned_bench(args.profile, output)
            stack.enter_context(reserve(bench.path, recovery=args.recover_plan))
        if args.recover_plan:
            print(json.dumps(recover_plan(bench)))
            return 0
        reports = []
        for family in (4, 6):
            for direction in ("upload", "download"):
                for streams in (1, 4):
                    trial = Trial(family, direction, streams)
                    capacity = bench.capacity(family, direction, streams) if args.capacity else None
                    measurements = [bench.measure(args.subscriber, (trial,)) for _ in range(3)]
                    reports.append(
                        {
                            "trial": asdict(trial),
                            "capacity": capacity,
                            **summarize(measurements, capacity),
                        }
                    )
                    atomic_json(output / "results.json", reports)
        print(output / "results.json")
        return 1 if any(row["status"] == "FAIL" for row in reports) else 0


if __name__ == "__main__":
    raise SystemExit(main())
