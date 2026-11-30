"""Shared contract validation for sanitized, bounded source snapshots."""

import json
import math
import re
import time
from collections import Counter
from pathlib import Path

MAX_SNAPSHOT = 512 * 1024
METRIC = re.compile(r"isp_lab_[a-z][a-z0-9_]*")
LABEL = re.compile(r"[a-z][a-z0-9_-]{0,31}")
CLOCK_SKEW = 3
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")


def require(condition, message="invalid monitoring input"):
    if not condition:
        raise ValueError(message)


def clock():
    return {"boot": BOOT_ID.read_text().strip(), "wall": time.time(), "mono": time.monotonic()}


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

    def validate(self, snapshot, now):
        require(snapshot["version"] == 1)
        require(snapshot["boot"] == now["boot"], "observations belong to a different boot")
        age = now["mono"] - number(snapshot["mono"])
        wall_age = now["wall"] - number(snapshot["wall"])
        require(0 <= age <= 60 and abs(wall_age - age) <= CLOCK_SKEW, "snapshot clock or freshness")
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
            deadline = 60 if group in {"resources", "interfaces"} else 45
            elapsed = now["mono"] - number(entry["observed_mono"])
            require(elapsed + 1e-6 >= age)
            up = entry["up"]
            require(type(up) is int and up in (0, 1))
            require(up or not entry["samples"])
            native_deadline = entry.get("valid_until")
            native_remaining = (
                number(native_deadline) - now["mono"] if native_deadline is not None else deadline
            )
            remaining = min(deadline - elapsed, native_remaining)
            usable = up == 1 and remaining > 0
            add(group, "isp_lab_source_up", status, int(usable))
            add(group, "isp_lab_source_collection_duration_seconds", status, entry["duration"])
            add(group, "isp_lab_source_errors_total", status, entry["errors"])
            if entry["last_success"] is not None:
                last_success = number(entry["last_success"])
                require(last_success <= snapshot["wall"] + CLOCK_SKEW)
                add(group, "isp_lab_source_last_success_timestamp_seconds", status, last_success)
            if usable:
                add(
                    group,
                    "isp_lab_snapshot_deadline_timestamp_seconds",
                    status,
                    now["wall"] + remaining,
                )
                for name, labels, value in entry["samples"]:
                    require(self.metrics[name]["group"] == group and labels["node"] == node)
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
