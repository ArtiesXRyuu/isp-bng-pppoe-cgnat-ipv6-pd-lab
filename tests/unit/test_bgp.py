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
    service.fence = lambda *, renew=False: calls.append(renew)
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
