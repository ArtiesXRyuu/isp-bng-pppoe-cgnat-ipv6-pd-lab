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
def reserve(path):
    with os.fdopen(
        os.open(path / "stage08.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+"
    ) as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LabError("the owned deployment has an active Stage 08 measurement") from exc
        yield


def mutation_available(path):
    if (path / "stage08.lock").exists():
        with reserve(path):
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
    from ipaddress import ip_address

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
        require(
            baseline["trial"]["direction"] == trials[0]["direction"]
            and baseline["trial"]["streams"] == trials[0]["streams"]
            and baseline["trial"]["family"] in {trial["family"] for trial in trials},
            "capacity was measured for a different direction or service path",
        )
        baseline_rate = baseline["receiver_bps"]
    contended = any(
        cpu["throttled_usec"] > 250_000
        or (cpu["quota"] is not None and cpu["cores"] >= 0.95 * cpu["quota"] / cpu["period"])
        for row in records
        for cpu in row["cpu"].values()
    )
    result = classify(
        [sum(row["receiver_bps"] for row in group) for group in repetitions],
        target,
        baseline_rate,
        enforced=True,
        measured=True,
        contended=contended,
    )
    return {
        **result,
        "session": first["session"],
        "raw": [[row["raw"] for row in group] for group in repetitions],
        "offered_bps": [trial["offered_bps"] for trial in trials],
        "capacity_raw": baseline.get("raw") if baseline else None,
        "capacity_method": baseline.get("method") if baseline else None,
    }


def iperf_arguments(address, port, trial, duration=DURATION, omit=OMIT):
    return (
        "iperf3",
        "-J",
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
    delta = {}
    for direction in ("downstream", "upstream"):
        prior, current = before["tc"][direction], after["tc"][direction]
        delta[direction] = {}
        for key in ("bytes", "packets", "drops", "overlimits"):
            require(current[key] >= prior[key], "tc counters reset during measurement")
            delta[direction][key] = current[key] - prior[key]
        require(delta[direction]["bytes"] > 0, "tc counters did not observe the trial")
    return delta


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

    def run_raw(self, host, address, port, trial):
        started = datetime.now(UTC).isoformat()
        name = uuid4().hex
        path = self.output / f"{name}.raw.json"
        try:
            result = self.execute(
                self.rows[host],
                *iperf_arguments(address, port, trial),
                check=False,
                timeout=TIMEOUT,
            )
        except subprocess.TimeoutExpired as exc:
            atomic_json(
                self.output / f"{name}.failure.json",
                {"started": started, "trial": asdict(trial), "status": "timeout"},
            )
            raise LabError("iperf3 client timed out") from exc
        path.write_text(result.stdout)
        atomic_json(
            self.output / f"{name}.process.json",
            {"started": started, "exit": result.returncode, "trial": asdict(trial)},
        )
        require(result.returncode == 0, "iperf3 client exited unsuccessfully")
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
                "/sys/fs/cgroup/cpu.max",
                timeout=3,
            ).stdout.splitlines()
            quota, period = raw[-1].split()
            pairs = dict(line.split() for line in raw[:-1])
            values[node] = {
                "usage_usec": int(pairs["usage_usec"]),
                "throttled_usec": int(pairs["throttled_usec"]),
                "quota": None if quota == "max" else int(quota),
                "period": int(period),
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
        return {**row, "delegated_prefix": prefix["prefix"], "pd_generation": prefix["lease_id"]}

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
            nodes = [host, before["nas"], "cgn-01", "edge-01", "upstream-01", "internet-01"]
            resources = self.host_resources(nodes)
        started = monotonic()
        with ThreadPoolExecutor(max_workers=len(trials)) as pool:
            measurements = list(
                pool.map(
                    lambda trial: self.run_raw(host, self.targets[trial.family], PORT, trial),
                    trials,
                )
            )
        with lab_lock(wait=8):
            self.verify()
            after = self.subscriber_evidence(subscriber)
            expect_same_session(before, after)
            delta = tc_delta(before, after)
            later = self.host_resources(nodes)
        elapsed = monotonic() - started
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
                lambda: ":55201"
                in self.execute(
                    self.rows["upstream-01"], "ss", f"-{family}", "-Hntl", timeout=3
                ).stdout,
                "isolated capacity listener",
                6,
            )
        trial = Trial(family, direction, streams, offered_bps=320_000_000 // streams)
        result = self.run_raw("edge-01", local, CAPACITY_PORT, trial)
        with lab_lock(wait=8):
            self.verify()
        return {
            **result,
            "trial": asdict(trial),
            "instance": self.info["instance"],
            "method": "unshaped owned EDGE–UPSTREAM transit",
        }


def change_plan(profile, subscriber, plan):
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
            "plan",
            subscriber,
            "--plan",
            plan,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    require(result.returncode == 0, "audited subscriberctl rate mutation failed")
    return json.loads(result.stdout)


@contextmanager
def temporary_plan(bench, subscriber, plan, *, restore=None):
    old = bench.aaa.db.subscriber(subscriber)["profile"]
    if old == plan:
        yield {"sql": "unchanged"}
        return
    applied = None
    try:
        applied = change_plan(bench.profile, subscriber, plan)
        yield applied
    finally:
        restoration = change_plan(bench.profile, subscriber, old)
        if applied is not None:
            applied["restoration"] = restoration
        if restore is not None:
            restore(subscriber, old)
        require(
            bench.aaa.db.subscriber(subscriber)["profile"] == old,
            "subscriber plan restoration could not be verified",
        )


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
    parser.add_argument("--subscriber", required=True)
    parser.add_argument("--capacity", action="store_true")
    args = parser.parse_args()
    require_root("Stage 08 throughput")
    docker_endpoint()
    output = ROOT / "generated" / "throughput" / args.profile / uuid4().hex
    output.mkdir(mode=0o700, parents=True)
    with ExitStack() as stack:
        with lab_lock(wait=8):
            bench = owned_bench(args.profile, output)
            stack.enter_context(reserve(bench.path))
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
