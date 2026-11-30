"""Shared contract validation for sanitized, bounded source snapshots."""

import json
import math
import re
import time
from collections import Counter
from pathlib import Path

MAX_SNAPSHOT = 512 * 1024
SNAPSHOT_VERSION = 2
METRIC = re.compile(r"isp_lab_[a-z][a-z0-9_]*")
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,31}")
CLOCK_SKEW = 3
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def require(condition, message="invalid monitoring input"):
    if not condition:
        raise ValueError(message)


def clock():
    return {"boot": BOOT_ID.read_text().strip(), "wall": time.time(), "mono": time.monotonic()}


def elapsed_between(first, last):
    require(first["boot"] == last["boot"], "observation belongs to a different boot")
    elapsed = number(last["mono"]) - number(first["mono"])
    wall_elapsed = number(last["wall"]) - number(first["wall"])
    require(
        elapsed >= 0 and wall_elapsed >= 0 and abs(wall_elapsed - elapsed) <= CLOCK_SKEW,
        "observation clock discontinuity or future timestamp",
    )
    return elapsed


def number(value):
    require(type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 2**64)
    return value


def read_json(path, limit=MAX_SNAPSHOT):
    with path.open("rb") as stream:
        payload = stream.read(limit + 1)
    require(len(payload) <= limit, "monitoring input exceeds byte limit")
    return json.loads(payload)


class Contract:
    def __init__(self, document):
        self.metrics = document["metrics"]
        self.domains = document["domains"]
        self.interfaces = document["interfaces"]
        self.roles = document["roles"]
        self.sources = document["sources"]
        self.series_limit = document["global_series_limit"]
        self.freshness = {
            source: min(
                row["freshness_seconds"] for row in self.metrics.values() if row["group"] == source
            )
            for source, nodes in self.sources.items()
            if nodes
        }
        require(document["version"] == 1 and 0 < self.series_limit <= 4096)
        require(sum(row["max_series"] for row in self.metrics.values()) <= self.series_limit)
        for name, row in self.metrics.items():
            require(METRIC.fullmatch(name) and row["type"] in {"counter", "gauge"})
            require(name.endswith("_total") == (row["type"] == "counter"))
            require(set(row["labels"]) <= self.domains.keys())
            require(5 <= row["interval_seconds"] < row["freshness_seconds"] <= 60)
            require(all(row[k] for k in ("help", "unit", "source", "method", "reset", "missing")))

    def sample(self, name, labels, value):
        row = self.metrics[name]
        require(sorted(labels) == sorted(row["labels"]))
        for label, label_value in labels.items():
            require(label_value in self.domains[label])
        node = labels["node"]
        if "interface" in labels:
            require(labels["interface"] in self.interfaces[node])
        if "role" in labels:
            require(labels["role"] == self.roles[node])
        if row["unit"] == "boolean":
            require(type(value) is int and value in (0, 1))
        return name, tuple(sorted(labels.items())), number(value)

    def validate(self, snapshot, now, scope=None):
        require(snapshot["version"] == SNAPSHOT_VERSION, "unsupported snapshot version")
        if scope is not None:
            require(snapshot["scope"] == scope, "snapshot belongs to a different configuration")
        started, published = snapshot["cycle_started"], snapshot["published"]
        require(elapsed_between(started, published) <= 30, "collection publication budget exceeded")
        require(elapsed_between(published, now) <= 60, "snapshot expired")
        counts, keys, output = Counter(), set(), {}
        seen_sources = set()

        def add(group, name, labels, value):
            name, pairs, value = self.sample(name, labels, value)
            key = name, pairs
            require(key not in keys, "duplicate sample")
            keys.add(key)
            counts[name] += 1
            require(counts[name] <= self.metrics[name]["max_series"])
            require(len(keys) <= self.series_limit)
            output.setdefault(group, {}).setdefault(name, []).append((pairs, value))

        for entry in snapshot["entries"]:
            group, node = entry["source"], entry["node"]
            require(node in self.sources[group] and (group, node) not in seen_sources)
            seen_sources.add((group, node))
            status = {"node": node, "source": group}
            began, observed, finished = (entry[key] for key in ("started", "observed", "finished"))
            elapsed_between(started, began)
            elapsed_between(began, observed)
            elapsed_between(observed, finished)
            elapsed_between(finished, published)
            elapsed = elapsed_between(observed, now)
            duration = elapsed_between(began, finished)
            require(abs(number(entry["duration"]) - duration) <= 1e-6, "invalid source duration")
            up = entry["up"]
            require(type(up) is int and up in (0, 1))
            require(up or not entry["samples"])
            deadline = self.freshness[group]
            usable = up == 1 and elapsed < deadline
            add(group, "isp_lab_source_up", status, int(usable))
            add(group, "isp_lab_source_collection_duration_seconds", status, duration)
            add(group, "isp_lab_source_errors_total", status, entry["errors"])
            last_success = entry["last_success"]
            if last_success is not None:
                elapsed_between(last_success, published)
                require(last_success == observed if up else last_success["mono"] <= began["mono"])
                add(
                    group,
                    "isp_lab_source_last_success_timestamp_seconds",
                    status,
                    last_success["wall"],
                )
            else:
                require(not up)
            if usable:
                add(
                    group,
                    "isp_lab_snapshot_deadline_timestamp_seconds",
                    status,
                    now["wall"] + deadline - elapsed,
                )
            for name, labels, value, native_deadline in entry["samples"]:
                require(self.metrics[name]["group"] == group and labels["node"] == node)
                self.sample(name, labels, value)
                age_limit = self.metrics[name]["freshness_seconds"]
                native = number(native_deadline) if native_deadline is not None else None
                require(native is None or native >= observed["mono"])
                if up and elapsed < age_limit and (native is None or native > now["mono"]):
                    add(group, name, labels, value)
        require(
            seen_sources
            == {(group, node) for group, nodes in self.sources.items() for node in nodes}
        )
        return output

    def exposition(self, group, values):
        require(group in self.sources)
        lines = []
        for name, rows in sorted(values.get(group, {}).items()):
            row = self.metrics[name]
            lines.extend((f"# HELP {name} {row['help']}", f"# TYPE {name} {row['type']}"))
            for labels, value in sorted(rows):
                tags = ",".join(f'{key}="{tag}"' for key, tag in labels)
                lines.append(f"{name}{{{tags}}} {value}")
        return ("\n".join(lines) + "\n").encode()
