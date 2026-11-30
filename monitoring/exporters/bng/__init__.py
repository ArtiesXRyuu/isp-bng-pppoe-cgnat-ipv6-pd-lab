"""Read-only Accel-PPP, delegated-prefix, and tc aggregation."""

from collections import Counter
from ipaddress import ip_address, ip_network
from time import monotonic

from automation.pppoe import COLUMNS, parse_sessions
from automation.qos import inspect
from automation.subscriber_manager.dynamic import live_target
from monitoring.exporters.protocol import read_json, require


def peers(fixture, node):
    rows = parse_sessions(fixture.cmd(node, "show", "sessions", ",".join(COLUMNS)))
    require(len(rows) <= 64)
    active = []
    for row in rows:
        if row["state"] == "active":
            require(row["username"] in fixture.book["subscribers"])
            require(ip_address(row["ip"]).version == 4)
            row.pop("uptime-raw")
            active.append(row)
    require(len({row["username"] for row in active}) == len(active))
    return sorted(active, key=lambda row: row["username"])


def collect(context, node, emit):
    fixture = context.fixture
    fixture.state()
    worker = fixture.worker(node, "status")
    require(worker.returncode in {0, 1}, "worker probe failed")
    if worker.returncode:
        emit("accel_ready", 0)
        return
    pid = worker.stdout.strip()
    require(pid.isdecimal() and 0 < int(pid) < 2**31, "invalid Accel worker PID")
    start = context.command(node, "cat", f"/proc/{pid}/stat").stdout.rsplit(")", 1)[1].split()[19]
    rows = peers(fixture, node)
    pool = fixture.book["bngs"][node]
    first, last = ip_address(pool["start"]), ip_address(pool["end"])
    require(all(first <= ip_address(row["ip"]) <= last for row in rows))
    require(fixture.worker(node, "status").stdout == worker.stdout and peers(fixture, node) == rows)
    end = context.command(node, "cat", f"/proc/{pid}/stat").stdout.rsplit(")", 1)[1].split()[19]
    require(start == end, "Accel worker generation changed")
    emit("accel_ready", 1)
    emit("pppoe_active_sessions", len(rows))
    emit(
        "ipv4_pool_utilization_ratio",
        len({row["ip"] for row in rows}) / (int(last) - int(first) + 1),
    )


def pd_state(context, node):
    pd = context.pd
    state = pd.cfg()
    path = pd.journal(state)
    journal = read_json(path)
    require(type(journal["pending"]) is bool and len(journal["rows"]) <= 6)
    network = ip_network(pd.plan["pools"][node])
    leases = []
    for row in journal["rows"].values():
        if row.get("node") != node or not row.get("prefix"):
            continue
        prefix, valid = ip_network(row["prefix"]), row["valid_until"]
        require(prefix.prefixlen == 56 and prefix.subnet_of(network))
        if type(valid) in (int, float) and valid > monotonic():
            leases.append(row)
    require(len({row["prefix"] for row in leases}) == len(leases))
    return pd, path, journal, network, leases


def pd_allocations(context, node, emit):
    _, path, journal, network, leases = pd_state(context, node)
    require(journal == read_json(path))
    emit("ipv6_prefix_capacity", 2 ** (56 - network.prefixlen))
    if not journal["pending"]:
        emit(
            "ipv6_prefix_allocations",
            len(leases),
            valid_until=min((row["valid_until"] for row in leases), default=None),
        )


def pd_grants(context, node, emit):
    pd, path, journal, _, leases = pd_state(context, node)
    if journal["pending"]:
        emit("forwarding_grants_unhealthy", 1, address_family="ipv6")
        return
    for row in leases:
        pd.verify_lease(row)
    require(journal == read_json(path))
    valid = [row for row in leases if row.get("grant_until", 0) > monotonic()]
    emit(
        "forwarding_grants",
        len(valid),
        address_family="ipv6",
        valid_until=min(
            (min(row["valid_until"], row["grant_until"]) for row in valid), default=None
        ),
    )
    emit("forwarding_grants_unhealthy", int(len(valid) != len(leases)), address_family="ipv6")


def qos(context, node, emit):
    fixture = context.fixture
    fixture.state()
    rows = peers(fixture, node)
    totals = Counter()
    count = 0
    for row in rows:
        user = row["username"]
        target = live_target(fixture, user)
        require(target and target["node"] == node)
        detail = inspect(fixture, user, context.instance, target)
        count += 1
        for direction, name in (("download", "downstream"), ("upload", "upstream")):
            tc = detail["tc"][name]
            for metric, value in (
                ("rate_bits_per_second", tc["bytes_per_second"] * 8),
                ("active_bytes", tc["bytes"]),
                ("active_dropped_packets", tc["drops"]),
                ("active_overlimits", tc["overlimits"]),
            ):
                totals[detail["profile"], direction, metric] += value
    require(peers(fixture, node) == rows)
    emit("qos_validated_sessions", count)
    for (service_profile, direction, metric), value in totals.items():
        emit("qos_" + metric, value, service_profile=service_profile, direction=direction)
