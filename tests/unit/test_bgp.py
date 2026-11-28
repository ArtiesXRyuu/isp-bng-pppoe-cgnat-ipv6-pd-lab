from copy import deepcopy

import pytest

from automation.bgp import (
    BGP,
    verify_advertised,
    verify_kernel,
    verify_path_table,
    verify_summary,
    verify_zebra,
)
from automation.ipam.validate import load_inventory
from automation.render_bgp import plan
from automation.runtime import LabError


@pytest.fixture
def edge():
    return plan("full", load_inventory())["edge-01"]


def evidence(router, peer):
    routes = {
        dst: [
            {
                "path": str(router.remote_asn),
                "valid": True,
                "bestpath": True,
                "peerId": peer.remote,
                "nexthops": [{"ip": peer.remote}],
            }
        ]
        for dst in peer.imported
    }
    routes.update({dst: [{"path": "", "valid": True, "bestpath": True}] for dst in peer.exported})
    zebra = {
        dst: [
            {
                "protocol": "bgp",
                "selected": True,
                "installed": True,
                "nexthops": [
                    {"active": True, "fib": True, "ip": peer.remote, "interfaceName": peer.device}
                ],
            }
        ]
        for dst in peer.imported
    }
    kernel = [
        {"dst": dst, "protocol": "bgp", "dev": peer.device, "gateway": peer.remote}
        for dst in peer.imported
    ]
    return {"routes": routes}, zebra, kernel


@pytest.mark.parametrize("index", [0, 1])
def test_exact_route_path_and_kernel_state(edge, index):
    peer = edge.peers[index]
    paths, zebra, kernel = evidence(edge, peer)
    verify_path_table(paths, edge, peer)
    verify_zebra(zebra, peer)
    verify_kernel(kernel, peer)
    verify_advertised({"advertisedRoutes": dict.fromkeys(peer.exported, {})}, peer)
    with pytest.raises(LabError):
        verify_kernel([], peer)
    with pytest.raises(LabError):
        verify_kernel([{**kernel[0], "gateway": peer.local}], peer)
    with pytest.raises(LabError):
        verify_kernel([*kernel, {"dst": "default", "dev": peer.device}], peer)
    with pytest.raises(LabError):
        verify_advertised({"advertisedRoutes": {"default": {}}}, peer)
    for field, value in (("peerId", peer.local), ("path", "65010 65002"), ("bestpath", False)):
        bad = deepcopy(paths)
        bad["routes"][peer.imported[0]][0][field] = value
        with pytest.raises(LabError):
            verify_path_table(bad, edge, peer)


def test_summary_detects_bad_as_or_family(edge):
    peer = edge.peers[0]
    paths = {peer.remote: {"state": "Established", "remoteAs": 65002, "pfxRcd": 1, "pfxSnt": 2}}
    summary = {"ipv4Unicast": {"as": 65001, "routerId": "10.254.0.21", "peers": paths}}
    verify_summary(summary, edge, peer)
    paths[peer.remote]["remoteAs"] = 65009
    with pytest.raises(LabError):
        verify_summary(summary, edge, peer)
    with pytest.raises(KeyError):
        verify_summary(summary, edge, edge.peers[1])


def test_reconciliation_fences_any_invalid_evidence():
    service = BGP.__new__(BGP)
    calls = []
    service.state = lambda: {"phase": "configured"}
    service.status = lambda: {"control_plane_ready": False}
    service.fence = lambda *, renew=False, uncertain=(): calls.append(renew)
    with pytest.raises(LabError, match="verification failed"):
        service.reconcile()
    assert calls == [False]


def test_link_failure_restores_the_owned_transit():
    service = BGP.__new__(BGP)
    calls = []
    service.fence = lambda: calls.append("fence")
    service.transit = lambda up: calls.append(up)
    service.withdrawn = lambda: True
    with pytest.raises(LabError, match="isolation"):
        service.flap(lambda: False, lambda: False)
    assert calls == ["fence", False, True]


@pytest.mark.parametrize("failed_node", ["edge-01", "upstream-01"])
@pytest.mark.parametrize("interrupted", [False, True])
def test_partial_fence_rollback_flushes_both_nodes(edge, failed_node, interrupted):
    from dataclasses import replace

    service = BGP.__new__(BGP)
    service.routers = {"edge-01": edge, "upstream-01": replace(edge, node="upstream-01")}
    installed = set()
    calls = []

    def nft(node, command):
        calls.append(node)
        installed.discard(node)
        if "add element" in command:
            if node == failed_node:
                raise KeyboardInterrupt() if interrupted else LabError("nft error")
            installed.add(node)

    service.nft = nft
    with pytest.raises(KeyboardInterrupt if interrupted else LabError):
        service.fence(renew=True)
    assert not installed and calls[-2:] == list(service.routers)


def test_stale_frr_pid_start_and_changed_runtime_policy(edge):
    from automation.bgp import daemon_fingerprint, policy_config
    from automation.render_bgp import render_router

    args = [
        "/usr/lib/frr/bgpd",
        "-f",
        "/run/frr/stage08-bgpd.conf",
        "-i",
        "/run/frr/stage08-bgpd.pid",
        "-P",
        "0",
    ]
    line = "121 (bgpd) S " + "0 " * 18 + "4956"
    assert daemon_fingerprint(121, [line, *args], "bgpd") == [121, 4956]
    assert daemon_fingerprint(121, [line.replace("4956", "9000"), *args], "bgpd") != [121, 4956]
    with pytest.raises(LabError):
        daemon_fingerprint(121, [line, *args[:-1], "2605"], "bgpd")
    good = render_router(edge)
    assert policy_config(good) != policy_config(
        good.replace("maximum-prefix 1", "maximum-prefix 99")
    )
    assert policy_config(good) != policy_config(good.replace("match as-path", "! match as-path"))
