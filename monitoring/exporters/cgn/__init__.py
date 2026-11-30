"""Read namespace-local conntrack and verified deterministic mapping state."""

from datetime import datetime
from time import monotonic, time

from automation.cgnat import QUARANTINE_SECONDS, open_grant, same_generation, validate_kernel_grants
from monitoring.exporters.bng import peers
from monitoring.exporters.protocol import read_json, require


def collect(context, node, emit):
    output = context.command(
        node, "sysctl", "-n", "net.netfilter.nf_conntrack_count", "net.netfilter.nf_conntrack_max"
    ).stdout
    count, limit = map(int, output.split())
    require(count >= 0 and limit > 0)
    emit("conntrack_entries", count)
    emit("conntrack_limit", limit)
    emit("conntrack_utilization_ratio", count / limit)


def generation(journal):
    keys = (
        "enabled",
        "subscriber",
        "mark",
        "group",
        "class",
        "sid",
        "ifindex",
        "interface",
        "inside",
        "ingress",
        "node",
        "retired_monotonic",
    )
    return journal["pending"], {
        address: tuple(row.get(field) for field in keys)
        for address, row in journal["current"].items()
    }


def authorized(context):
    cgn = context.cgn.configured()
    read_json(cgn.grants, 8 * 1024 * 1024)
    journal = cgn.load_grants()
    if journal["pending"]:
        return cgn, journal, None, None
    active = [row for row in journal["current"].values() if row["enabled"]]
    deadlines = [row["lease_mono"] for row in active]
    if any(deadline <= monotonic() for deadline in deadlines):
        return cgn, journal, None, None
    fixture = context.fixture
    for row in active:
        observed = open_grant(fixture, row["subscriber"], context.aaa, cgn.mapping) or {}
        require(
            same_generation(row, observed)
            and observed["link_group"] == row.get("group", row["mark"])
        )
    for node in (*cgn.bngs, "cgn-01"):
        sampled = monotonic()
        doc = cgn.kernel_table(node)
        require(cgn.firewall_digest(node, doc) == cgn.policy[node])
        expires = validate_kernel_grants(doc, cgn.groups(node, active), active)
        if expires is not None:
            deadlines.append(sampled + expires - 1)
    require(
        generation(journal) == generation(read_json(cgn.grants, 8 * 1024 * 1024)),
        "IPv4 grant generation changed",
    )
    deadline = min(deadlines, default=None)
    require(deadline is None or deadline > monotonic(), "expired kernel observation")
    return cgn, journal, active, deadline


def grants(context, node, emit):
    cgn, journal, active, deadline = context.shared("cgn-grants", lambda: authorized(context))
    context.guard(
        "grants",
        node,
        lambda: generation(journal) == generation(read_json(cgn.grants, 8 * 1024 * 1024)),
        family="ipv4",
    )
    if active is None:
        expired = any(
            row["node"] == node and row["enabled"] and row["lease_mono"] <= monotonic()
            for row in journal["current"].values()
        )
        state = "pending" if journal["pending"] else "expired" if expired else "unknown"
        emit("forwarding_grants_state", 1, address_family="ipv4", grant_state=state)
        if state != "unknown":
            emit("forwarding_grants_unhealthy", 1, address_family="ipv4")
        return
    live = {row["username"]: row["radius-class"] for row in peers(context.fixture, node)}
    selected = {row["subscriber"] for row in active if row["node"] == node}
    revoked = any(
        row["node"] == node
        and not row["enabled"]
        and row["subscriber"] not in selected
        and row["retired_monotonic"] is not None
        and live.get(row["subscriber"]) == row["class"]
        for row in journal["current"].values()
    )
    emit_grants(
        emit, "ipv4", set(live), selected, deadline, reason="revoked" if revoked else "missing"
    )


def emit_grants(emit, family, expected, selected, deadline, *, reason="missing"):
    emit(
        "forwarding_grants_state",
        1,
        address_family=family,
        grant_state="matched" if expected == selected else reason,
        valid_until=deadline,
    )
    if deadline is not None:
        emit(
            "forwarding_grants_deadline_timestamp_seconds",
            time() + deadline - monotonic(),
            address_family=family,
        )
    emit("forwarding_grants", len(selected), address_family=family, valid_until=deadline)
    emit(
        "forwarding_grants_unhealthy",
        int(expected != selected),
        address_family=family,
        valid_until=deadline,
    )


def capacity(context, _node, emit):
    cgn, journal, active, deadline = context.shared("cgn-grants", lambda: authorized(context))
    context.guard(
        "grants",
        "cgn-01",
        lambda: generation(journal) == generation(read_json(cgn.grants, 8 * 1024 * 1024)),
    )
    slots = {row.inside_ipv4 for row in cgn.mapping.entries}
    emit("nat_mapping_capacity", len(slots))
    if active is None:
        return
    granted = {row["inside"] for row in active}
    now = monotonic()
    held = {
        address
        for address, row in journal["current"].items()
        if not row["enabled"]
        and row["retired_monotonic"] is not None
        and 0 <= now - row["retired_monotonic"] < QUARANTINE_SECONDS
    }
    require(granted.isdisjoint(held) and granted | held <= slots)
    emit("nat_authorized_mappings", len(granted), valid_until=deadline)
    quarantine_until = min(
        (journal["current"][key]["retired_monotonic"] + QUARANTINE_SECONDS for key in held),
        default=None,
    )
    limits = [value for value in (deadline, quarantine_until) if value is not None]
    emit("nat_quarantined_mappings", len(held), valid_until=quarantine_until)
    emit(
        "nat_available_mappings", len(slots - granted - held), valid_until=min(limits, default=None)
    )


def evidence(context, _node, emit):
    cgn = context.cgn.configured()
    heartbeat = cgn.collector()
    if heartbeat:
        utc = datetime.fromisoformat(heartbeat["utc"])
        require(utc.utcoffset() is not None)
        emit("nat_heartbeat_timestamp_seconds", utc.timestamp())
    emit("nat_evidence_gap", int(not heartbeat or not heartbeat.get("clean_since")))
