"""Read-only Accel-PPP, delegated-prefix, and tc aggregation."""

from collections import Counter
from ipaddress import ip_address, ip_network
from time import monotonic

from automation.pppoe import COLUMNS, parse_sessions
from automation.qos import inspect
from automation.render_pppoe import PPP_DEVICE
from automation.subscriber_manager.dynamic import live_target
from monitoring.exporters.protocol import read_json, require


def peers(fixture, node):
    columns = (*COLUMNS, "radius-class")
    rows = parse_sessions(fixture.cmd(node, "show", "sessions", ",".join(columns)), columns)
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
        context.guard("bng", node, lambda: fixture.worker(node, "status").returncode == 1)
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
    context.guard(
        "bng",
        node,
        lambda: (
            fixture.worker(node, "status").stdout == worker.stdout and peers(fixture, node) == rows
        ),
    )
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
    from automation.observability import stable_pdp

    require(stable_pdp(journal) == stable_pdp(read_json(path)))
    emit("ipv6_prefix_capacity", 2 ** (56 - network.prefixlen))
    if not journal["pending"]:
        emit(
            "ipv6_prefix_allocations",
            len(leases),
            valid_until=min((row["valid_until"] for row in leases), default=None),
        )


def pd_grants(context, node, emit):
    from automation.observability import stable_pdp
    from monitoring.exporters.cgn import emit_grants

    pd, path, journal, _, leases = pd_state(context, node)
    if journal["pending"]:
        emit("forwarding_grants_unhealthy", 1, address_family="ipv6")
        emit("forwarding_grants_state", 1, address_family="ipv6", grant_state="pending")
        return
    live = peers(context.fixture, node)
    expected = {row["username"] for row in live}
    selected, deadlines = set(), []
    by_user = {row["username"]: row for row in live}
    for row in leases:
        limit = min(row["valid_until"], row.get("grant_until", 0))
        if limit <= monotonic():
            continue
        peer = by_user.get(row["subscriber"], {})
        circuit = pd.book["subscribers"][row["subscriber"]]
        require(
            (peer.get("radius-class"), peer.get("sid"), peer.get("ifname"))
            == (row["class"], row["sid"], row["interface"])
            and pd.links(node, row["interface"]) == (row["ifindex"], row["group"])
            and pd.links(circuit["cpe"], PPP_DEVICE) == (row["cpe_index"], row["group"])
            and pd.installed(row, row["prefix"]),
            "PD grant has no current peer or route",
        )
        deadlines.append(min(limit, pd.verify_lease(row)))
        selected.add(row["subscriber"])
    require(stable_pdp(journal) == stable_pdp(read_json(path)))
    require(live == peers(context.fixture, node), "PPP generation changed during PD collection")
    context.guard(
        "grants", node, lambda: stable_pdp(journal) == stable_pdp(read_json(path)), family="ipv6"
    )
    missing = expected - selected
    expired = any(
        key in missing
        and row.get("prefix")
        and row.get("grant_until", 0) <= monotonic()
        and by_user[key]["radius-class"] == row["class"]
        for key, row in journal["rows"].items()
    )
    live_classes = {by_user[key]["radius-class"] for key in missing}
    revoked = any(
        row.get("node") == node and row["class"] in live_classes
        for row in journal.get("retired", [])
    )
    reason = "expired" if expired else "revoked" if revoked else "missing"
    emit_grants(emit, "ipv6", expected, selected, min(deadlines, default=None), reason=reason)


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
