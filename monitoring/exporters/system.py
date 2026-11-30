"""Inventory-backed physical interfaces, cgroup counters, and recovery state."""

import json
from pathlib import Path

from automation.resilience import load_record
from monitoring.exporters.protocol import number, require


def interface_stats(output, expected):
    interfaces = {}
    for row in json.loads(output):
        name = row["ifname"]
        if name not in expected:
            continue
        require(name not in interfaces)
        row = row["stats64"]
        interfaces[name] = {
            direction: {
                key: number(values[key])
                for key in ("bytes", "packets", "errors", "dropped")
                if type(values[key]) is int
            }
            for direction, values in row.items()
            if direction in {"rx", "tx"}
        }
        require(set(interfaces[name]) == {"rx", "tx"})
        require(all(len(counts) == 4 for counts in interfaces[name].values()))
    require(interfaces.keys() == expected)
    return interfaces


def interfaces(context, node, emit):
    output = context.command(node, "ip", "-j", "-s", "link", "show").stdout
    expected = set(context.contract.interfaces[node])
    for interface, pairs in interface_stats(output, expected).items():
        for direction, values in pairs.items():
            for key, value in values.items():
                name = "dropped_packets" if key == "dropped" else key
                emit(f"interface_{name}_total", value, interface=interface, direction=direction)


def cgroup_path(pid):
    scope = Path(f"/proc/{pid}/cgroup").read_text().strip()
    require(scope.startswith("0::/") and "\n" not in scope, "cgroup v2 required")
    relative = Path(scope[4:])
    require(relative.parts and ".." not in relative.parts and not relative.is_absolute())
    return Path("/sys/fs/cgroup") / relative


def resources(context, node, emit):
    scope = cgroup_path(context.rows[node]["State"]["Pid"])
    labels = {"role": context.contract.roles[node]}
    usage = dict(line.split() for line in (scope / "cpu.stat").read_text().splitlines())
    for field, metric in (("usage_usec", "usage"), ("throttled_usec", "throttled")):
        if field in usage:
            emit(f"container_cpu_{metric}_seconds_total", int(usage[field]) / 1_000_000, **labels)
    quota, period = (scope / "cpu.max").read_text().split()
    if quota != "max":
        require(int(period) > 0)
        emit("container_cpu_quota_cores", int(quota) / int(period), **labels)
    emit("container_memory_usage_bytes", int((scope / "memory.current").read_text()), **labels)
    limit = (scope / "memory.max").read_text().strip()
    if limit != "max":
        emit("container_memory_limit_bytes", int(limit), **labels)


def recovery(context, node, emit):
    record = load_record(context.path)
    if record and node not in {record["old"], record["new"]}:
        return
    pending = bool(record and record["stage"] != "RECOVERED")
    emit("recovery_pending", int(pending))
    if record and not pending and node == record["new"]:
        if record.get("mode") == "worker-failure":
            emit(
                "recovery_duration_seconds",
                record["observed_recovery_seconds"],
                timing="worker-loss-observed",
            )
        elif record.get("failure_start") is not None and record.get("verified_at") is not None:
            emit(
                "recovery_duration_seconds",
                record["verified_at"] - record["failure_start"],
                timing="planned",
            )


def reconciliation(context, node, emit):
    from automation.cgnat_reconcile import unit

    families = ("cgnat", "ipv6") if node == "cgn-01" else ("bgp",)
    for family in families:
        state = context.host_command(
            "systemctl",
            "show",
            "--property=ActiveState",
            "--value",
            unit(context.instance, family) + ".timer",
        ).stdout.strip()
        require(state in {"active", "inactive", "failed"}, "timer state unavailable")
        emit("reconciler_timer_active", int(state == "active"), reconciler=family)
