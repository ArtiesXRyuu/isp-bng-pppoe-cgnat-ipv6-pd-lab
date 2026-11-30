"""Strict FRR summary parsing and established RIB/FIB witness reuse."""

from automation.bgp import FAMILIES
from monitoring.exporters.protocol import number, require

STATES = {
    "Idle",
    "Connect",
    "Active",
    "OpenSent",
    "OpenConfirm",
    "Established",
    "Clearing",
    "Deleted",
}


def observation(data, router, peer):
    af = data[f"{FAMILIES[peer.family]}Unicast"]
    require(af["as"] == router.asn and af["routerId"] == router.router_id)
    require(set(af["peers"]) == {peer.remote})
    row = af["peers"][peer.remote]
    require(row["remoteAs"] == router.remote_asn and row["state"] in STATES)
    if row["state"] != "Established":
        return False, None, None
    accepted, advertised = row["pfxRcd"], row["pfxSnt"]
    require(all(type(value) is int and number(value) >= 0 for value in (accepted, advertised)))
    return True, accepted, advertised


def collect(context, node, emit):
    bgp = context.bgp
    router = bgp.routers[node]
    # The topology expectation is available even when bgpd is down.
    for peer in router.peers:
        emit("bgp_expected_neighbors", 1, address_family=f"ipv{peer.family}")
    state = bgp.state()
    try:
        summary = bgp.vty(node, "show bgp summary")
    except context.command_error:
        worker = context.command(node, "pidof", "bgpd", check=False)
        if worker.returncode != 1:
            raise
        context.guard(
            "bgp", node, lambda: context.command(node, "pidof", "bgpd", check=False).returncode == 1
        )
        for peer in router.peers:
            emit("bgp_established_neighbors", 0, address_family=f"ipv{peer.family}")
        return
    require(bgp.daemon_identity(node, "bgpd") == state["daemons"][node]["bgpd"])
    for peer in router.peers:
        labels = {"address_family": f"ipv{peer.family}"}
        established, accepted, advertised = observation(summary, router, peer)
        emit("bgp_established_neighbors", int(established), **labels)
        if established:
            emit("bgp_accepted_prefixes", accepted, **labels)
            emit("bgp_advertised_prefixes", advertised, **labels)
    require(state == bgp.state())
    context.guard(
        "bgp", node, lambda: bgp.daemon_identity(node, "bgpd") == state["daemons"][node]["bgpd"]
    )


def transit(context, node, emit):
    status = context.shared("transit", context.bgp.status)
    detail = status["nodes"][node]
    consistent = all(
        detail[family][name]
        for family in FAMILIES.values()
        for name in ("bgp_rib", "zebra_rib", "kernel_fib")
    )
    emit("bgp_rib_consistent", int(consistent))
    from time import monotonic

    ready = status["ready"] and detail["transit_enabled"]
    # Re-read the live timed set rather than extending a transit observation
    # to the ordinary snapshot freshness deadline.
    valid_until = None
    if ready:
        observed = monotonic()
        (members,) = [
            obj["set"].get("elem", [])
            for obj in context.bgp.guard_state(node)["nftables"]
            if "set" in obj
        ]
        (member,) = members
        valid_until = observed + number(member["elem"]["expires"]) - 1
        require(valid_until > monotonic(), "transit proof too close to expiry")
    emit("transit_ready", int(ready), valid_until=valid_until)
