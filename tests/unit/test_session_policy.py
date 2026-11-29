"""Check the additive service policy and preserved session enforcement."""

import pytest

from automation.ipam.validate import load_inventory
from automation.ipv4_routes import build_routes as v4_plan
from automation.nat_allocator.allocator import allocate
from automation.render_cgnat import provider_policy as ipv4_policy
from automation.render_ipv6 import render as ipv6_render
from automation.runtime import LabError
from automation.session_policy import (
    namespace_status,
    privilege_evidence,
    render,
    services,
    signature,
)
from automation.topology import make_plan


@pytest.mark.parametrize("profile,nas_count", [("smoke", 1), ("full", 2)])
def test_management_services_are_scoped_and_rate_limited(profile, nas_count):
    plan = make_plan(profile, load_inventory())
    rules = render(plan, "aaa-01")
    assert rules.count("limit rate over 100/second burst 200 packets") == 2 * nas_count
    assert all(
        src == plan["nodes"]["aaa-01"]["management_ip"] or limit
        for src, _, _, _, limit in services(plan, "aaa-01")
    )
    assert 'iifname "eth0"' in rules
    assert 'counter name "input_management_drop" drop' in rules
    assert "dport 22" not in rules
    assert not services(plan, "host-01")
    assert "dport 5432" not in render(plan, "cpe-01")
    assert "echo-request" not in render(plan, "cpe-01")
    assert plan["nodes"]["host-01"]["management_ip"] not in rules
    database = render(plan, "db-01")
    assert "saddr 10.255.0.30 ip daddr 10.255.0.31 tcp dport 5432" in database
    assert "dport 1812" not in database


def test_forwarding_keeps_source_device_and_return_identity():
    inventory = load_inventory()
    mapping = allocate(inventory, "full")
    plan = v4_plan(inventory, "full", mapping)
    ipv4 = ipv4_policy("bng-02", plan)
    assert "meta iif . ip saddr . meta iifgroup @cgnat_ppp" in ipv4
    assert "meta oif . ip daddr . meta oifgroup @cgnat_ppp" in ipv4
    _, profiles = ipv6_render("full", inventory)
    for node in ("bng-01.nft", "bng-02.nft"):
        rules = profiles[node]
        assert "@pd_dev_sub_001 ip6 saddr @pd_net_sub_001" in rules
        assert "@pd_dev_sub_006 ip6 daddr @pd_net_sub_006" in rules
        assert "packet-too-big" in rules
        assert "nd-neighbor-solicit" in rules
        assert "exthdr frag exists" in rules


def test_rule_fingerprint_ignores_packets_and_preserves_policy_actions():
    def document(verdict, packets):
        return {
            "nftables": [
                {
                    "rule": {
                        "handle": 10,
                        "expr": [
                            {"counter": {"packets": packets}},
                            {verdict: None},
                        ],
                    }
                }
            ]
        }

    assert signature(document("drop", 1)) == signature(document("drop", 2))
    assert signature(document("drop", 1)) != signature(document("accept", 1))


def test_capability_evidence_and_host_access_rejection():
    status = (
        "Uid:\t65534 65534 65534 65534\nGid:\t65534 65534 65534 65534\n"
        "CapEff:\t0000\nCapPrm:\t0000\nCapBnd:\t1000\n"
        "NoNewPrivs:\t0\nSeccomp:\t2\n"
    )
    assert namespace_status(status)["bounding"] == "1000"
    with pytest.raises(LabError, match="capability"):
        namespace_status(status.replace("CapEff:\t0000", "CapEff:\t1000"))
    with pytest.raises(LabError, match="host"):
        privilege_evidence({"HostConfig": {"IpcMode": "host"}}, None)
    with pytest.raises(LabError, match="socket"):
        privilege_evidence({"HostConfig": {}, "Mounts": [{"Source": "/run/docker.sock"}]}, None)
