"""Read namespace-local conntrack and verified deterministic mapping state."""

from datetime import datetime
from time import monotonic

from automation.cgnat import QUARANTINE_SECONDS, open_grant, same_generation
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


def authorized(context):
    cgn = context.cgn.configured()
    read_json(cgn.grants, 8 * 1024 * 1024)
    journal = cgn.load_grants()
    if journal["pending"]:
        return cgn, journal, None
    active = [row for row in journal["current"].values() if row["enabled"]]
    require(all(row["lease_mono"] > monotonic() for row in active))
    cgn.verify_grants(active)
    fixture = context.fixture
    for row in active:
        observed = open_grant(fixture, row["subscriber"], context.aaa, cgn.mapping) or {}
        require(
            same_generation(row, observed)
            and observed["link_group"] == row.get("group", row["mark"])
        )
    require(journal == read_json(cgn.grants, 8 * 1024 * 1024))
    require(all(row["lease_mono"] > monotonic() for row in active))
    return cgn, journal, active


def grants(context, node, emit):
    _, _, active = authorized(context)
    if active is not None:
        selected = [row for row in active if row["node"] == node]
        emit(
            "forwarding_grants",
            len(selected),
            address_family="ipv4",
            valid_until=min((row["lease_mono"] for row in selected), default=None),
        )
    emit("forwarding_grants_unhealthy", int(active is None), address_family="ipv4")


def capacity(context, _node, emit):
    cgn, journal, active = authorized(context)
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
    emit(
        "nat_authorized_mappings",
        len(granted),
        valid_until=min((row["lease_mono"] for row in active), default=None),
    )
    emit("nat_quarantined_mappings", len(held))
    emit("nat_available_mappings", len(slots - granted - held))


def evidence(context, _node, emit):
    cgn = context.cgn.configured()
    heartbeat = cgn.collector()
    if heartbeat:
        utc = datetime.fromisoformat(heartbeat["utc"])
        require(utc.utcoffset() is not None)
        emit("nat_heartbeat_timestamp_seconds", utc.timestamp())
    emit("nat_evidence_gap", int(not heartbeat or not heartbeat.get("clean_since")))
