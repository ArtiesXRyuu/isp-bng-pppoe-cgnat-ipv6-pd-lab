"""Verify local monitoring services without conflating them with subscriber health."""

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from monitoring.exporters.protocol import Contract, clock, read_json
from monitoring.exporters.supervisor import commands, proc_stamp

DASHBOARDS = (
    "subscriber-overview",
    "dual-stack-nat",
    "bgp-transit",
    "qos-traffic",
    "system-health",
)
PORTS = {"exporter": 9910, "prometheus": 9090, "grafana": 3000}
CONFIG_FILES = (
    "contract.json",
    "prometheus.yml",
    "alerts.yml",
    "recording-rules.yml",
    "expected-sources.yml",
    "grafana.ini",
    "provisioning/datasources/prometheus.yml",
    "provisioning/dashboards/lab.yml",
    *(f"dashboards/{name}.json" for name in DASHBOARDS),
)


def credential(root, name):
    directory = root / "credentials"
    details = directory.lstat()
    if (
        not stat.S_ISDIR(details.st_mode)
        or details.st_uid != 0
        or stat.S_IMODE(details.st_mode) != 0o755
    ):
        raise ValueError("unsafe credentials directory")
    fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        details = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_uid != 65534
            or details.st_gid != 65534
            or details.st_nlink != 1
            or stat.S_IMODE(details.st_mode) != 0o400
        ):
            raise ValueError("unsafe monitoring credential")
        content = stream.read(65)
    if not re.fullmatch(rb"[A-Za-z0-9_-]{48}", content):
        raise ValueError("invalid monitoring credential format")
    return content


def listening(ports):
    result = {}
    for proc in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
        if not proc.exists():
            continue
        for line in proc.read_text().splitlines()[1:]:
            row = line.split()
            address, port = row[1].split(":")
            port = int(port, 16)
            if port in ports and row[3] == "0A":
                result.setdefault(port, []).append((address, row[9]))
    return result


def inspect_proc(pid, stamp, argv, parent=None):
    if type(pid) is not int or pid <= 1 or not isinstance(stamp, str):
        return False
    path = Path(f"/proc/{pid}")
    if (
        proc_stamp(pid) != stamp
        or path.joinpath("cmdline").read_bytes().split(b"\0")[:-1]
        != [os.fsencode(arg) for arg in argv]
        or not path.joinpath("exe").samefile(argv[0])
        or not path.joinpath("ns/net").samefile("/proc/self/ns/net")
    ):
        return False
    status = dict(line.split(":", 1) for line in path.joinpath("status").read_text().splitlines())
    return (
        (parent is None or int(status["PPid"]) == parent)
        and status["Uid"].split() == status["Gid"].split() == ["65534"] * 4
        and not status["Groups"].split()
        and status["NoNewPrivs"].strip() == "1"
        and all(
            int(status["Cap" + field], 16) == 0 for field in ("Inh", "Prm", "Eff", "Bnd", "Amb")
        )
        and proc_stamp(pid) == stamp
    )


def process_identity(root, ports):
    try:
        data = read_json(root / "data/processes.json", 4096)
        parent, stamp = data["supervisor"]
        if not inspect_proc(
            parent, stamp, (sys.executable, "-m", "monitoring.exporters.supervisor")
        ):
            return False
        if set(data["children"]) != set(ports):
            return False
        listeners = listening(ports.values())
        for name, argv in commands(root).items():
            pid, stamp = data["children"][name]
            if not inspect_proc(pid, stamp, argv, parent):
                return False
            ((address, socket),) = listeners[ports[name]]
            if address != "0100007F":
                return False
            if f"socket:[{socket}]" not in {
                os.readlink(p) for p in Path(f"/proc/{pid}/fd").iterdir()
            }:
                return False
        return True
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        return False


def target_agreement(targets, expected, port):
    pairs = Counter()
    healthy = 0
    for row in targets:
        labels = row.get("labels", {})
        job = labels.get("job")
        if (
            job not in expected
            or row.get("scrapePool") != job
            or labels.get("nms") != "nms-01"
            or labels.get("instance") != f"127.0.0.1:{port}"
            or row.get("scrapeUrl") != f"http://127.0.0.1:{port}/metrics/{job}"
        ):
            return False, healthy
        pairs[job] += 1
        healthy += row.get("health") == "up"
    exact = pairs == Counter(expected)
    return exact and healthy == len(expected), healthy


def dashboard_signature(doc):
    return (
        doc["uid"],
        doc["title"],
        doc["schemaVersion"],
        sorted(
            (
                p["id"],
                p["title"],
                p["type"],
                p["datasource"]["uid"],
                p["fieldConfig"]["defaults"]["unit"],
                p["fieldConfig"]["defaults"]["noValue"],
                p["fieldConfig"]["defaults"]["custom"]["spanNulls"],
                sorted((t["refId"], t["datasource"]["uid"], t["expr"]) for t in p["targets"]),
            )
            for p in doc["panels"]
        ),
    )


def check(root, port=3000, prom=9090, exporter=9910):
    client = build_opener(ProxyHandler({}))

    def get(port, path, *, auth=None, parse=True):
        headers = {"Authorization": auth} if auth else {}
        query = Request(f"http://127.0.0.1:{port}{path}", headers=headers)
        try:
            with client.open(query, timeout=0.8) as response:
                payload = response.read(512 * 1024 + 1)
                if len(payload) <= 512 * 1024:
                    return json.loads(payload) if parse else response.status == 200
        except (OSError, ValueError):
            pass
        return None

    def samples(metric):
        result = get(prom, "/api/v1/query?" + urlencode({"query": metric})) or {}
        return result.get("data", {}).get("result", [])

    def dashboard_ok(uid, actual):
        try:
            authored = read_json(root / f"dashboards/{uid}.json")
            return actual["meta"]["provisioned"] is True and dashboard_signature(
                actual["dashboard"]
            ) == dashboard_signature(authored)
        except (OSError, ValueError, KeyError, TypeError):
            return False

    auth = "Basic " + base64.b64encode(b"isp-operator:" + credential(root, "admin")).decode()
    health = get(port, "/api/health") or {}
    provisioned = []
    datasource = metadata = {}
    if health.get("database") == "ok":
        metadata = get(port, "/api/datasources/uid/isp-prometheus", auth=auth) or {}
        datasource = get(port, "/api/datasources/uid/isp-prometheus/health", auth=auth) or {}
        for name in DASHBOARDS:
            row = get(port, "/api/dashboards/uid/lab-" + name, auth=auth) or {}
            if dashboard_ok(name, row):
                provisioned.append(name)
    datasource_exact = (
        metadata.get("uid") == "isp-prometheus"
        and metadata.get("type") == "prometheus"
        and metadata.get("access") == "proxy"
        and metadata.get("url") == f"http://127.0.0.1:{prom}"
        and metadata.get("isDefault") is True
        and metadata.get("readOnly") is True
        and metadata.get("jsonData", {}).get("httpMethod") == "POST"
        and metadata.get("jsonData", {}).get("timeInterval") == "15s"
    )
    contract = Contract(read_json(root / "contract.json"))
    scope = read_json(root / "scope.json", 4096)
    snapshot_valid = False
    current_sources = Counter()
    try:
        config = hashlib.sha256()
        for name in sorted(CONFIG_FILES):
            config.update(name.encode() + b"\0" + (root / name).read_bytes() + b"\0")
        snapshot = read_json(root / "snapshot.json")
        values = contract.validate(snapshot, clock(), scope)
        current_sources = Counter(
            (dict(labels)["source"], dict(labels)["node"])
            for metrics in values.values()
            for labels, success in metrics.get("isp_lab_source_up", ())
            if success == 1
        )
        snapshot_valid = scope["config"] == config.hexdigest()
    except (OSError, KeyError, ValueError, TypeError):
        pass
    result = get(prom, "/api/v1/targets") or {}
    targets = result.get("data", {}).get("activeTargets", [])
    ok, healthy = target_agreement(
        targets, {name for name, nodes in contract.sources.items() if nodes}, exporter
    )
    fresh = samples("isp_lab:source_fresh")
    pairs = Counter((row["metric"].get("source"), row["metric"].get("node")) for row in fresh)
    expected = Counter(
        (source, node) for source, nodes in contract.sources.items() for node in nodes
    )
    log_samples = samples('isp_lab_operational_log_ready{node="nms-01"}')
    mirrors = samples('isp_lab_operational_nat_mirror_complete{node="nms-01"}')
    return {
        "exporter": bool(get(exporter, "/metrics/bng", parse=False)),
        "prometheus": bool(get(prom, "/-/ready", parse=False)),
        "grafana": datasource_exact
        and datasource.get("status") == "OK"
        and len(provisioned) == len(DASHBOARDS),
        "dashboard_uids": provisioned,
        "active_targets": healthy,
        "target_identity": ok,
        "fresh_sources": len(fresh),
        "expected_sources": len(expected),
        "source_collection_ready": pairs == expected == current_sources,
        "snapshot_valid": snapshot_valid,
        "scope": scope,
        "process_identity": process_identity(root, PORTS),
        "log_storage_ready": len(log_samples) == 1 and log_samples[0]["value"][1] == "1",
        "nat_mirror_complete": len(mirrors) == 1 and mirrors[0]["value"][1] == "1",
        "isp_service_readiness": "requires separate live service proofs",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credential", choices=("admin", "signing"))
    parser.add_argument("--stopped", action="store_true")
    args = parser.parse_args()
    root = Path("/run/isp-monitoring")
    if args.credential:
        try:
            credential(root, args.credential)
        except FileNotFoundError:
            return 3
        except (ValueError, OSError):
            return 2
    elif args.stopped:
        return int(bool(listening(PORTS.values())))
    else:
        print(json.dumps(check(root)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
