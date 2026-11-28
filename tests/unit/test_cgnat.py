import json
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

import pytest

from automation.cgnat import same_generation, scoped_delete
from automation.ipam.validate import load_inventory
from automation.ipv4_routes import build_routes
from automation.nat_allocator.allocator import Mapping, MappingError, allocate
from automation.nat_allocator.render import render as artifacts
from automation.pppoe import cpe_rules
from automation.render_cgnat import render
from automation.render_pppoe import pppoe_plan
from automation.runtime import LabError
from automation.topology import make_plan, topology


@pytest.fixture
def inventory():
    return load_inventory()


@pytest.mark.parametrize("profile,count", [("smoke", 220), ("full", 440)])
def test_port_boundaries_inverse_and_reproducible_artifacts(inventory, profile, count):
    mapping = allocate(inventory, profile)
    assert len(mapping.entries) == count
    assert len({(b.external_ipv4, b.inside_ipv4) for b in mapping.entries}) == count // 2
    for row in mapping.entries:
        assert mapping.forward(row.inside_ipv4, row.protocol) == row
        assert mapping.reverse(row.external_ipv4, row.port_end, row.protocol) == row
        assert row.port_end - row.port_start + 1 == 512
    for external in {row.external_ipv4 for row in mapping.entries}:
        first, second, last = (
            mapping.reverse(external, port, "tcp") for port in (1024, 1536, 57343)
        )
        assert [(b.port_start, b.port_end) for b in (first, second, last)] == [
            (1024, 1535),
            (1536, 2047),
            (56832, 57343),
        ]
        assert mapping.reverse(external, 1023, "tcp") is None
        assert mapping.reverse(external, 57344, "udp") is None
        assert mapping.reverse(external, 65535, "udp") is None
        assert (65535 - 1024 + 1) // 512 == 126
    source, csv = artifacts(mapping)
    assert artifacts(allocate(inventory, profile)) == (source, csv)
    assert len(csv.splitlines()) == count + 1
    assert Mapping.load(json.loads(source)) == mapping


def test_allocator_rejects_duplicate_overlap_reserved_and_tampered_mappings(inventory):
    mapping = allocate(inventory, "smoke")
    with pytest.raises(MappingError, match="duplicate inside"):
        Mapping(mapping.profile, (*mapping.entries, mapping.entries[-1]))
    entries = (
        *mapping.entries[:-2],
        *(replace(row, port_start=1024, port_end=1535) for row in mapping.entries[-2:]),
    )
    with pytest.raises(MappingError, match="overlapping"):
        Mapping(mapping.profile, entries)
    plan = deepcopy(inventory)
    plan["pools"]["cgn"]["usable_start"] = 100
    with pytest.raises(MappingError, match="usable port"):
        allocate(plan, "smoke")
    plan = deepcopy(inventory)
    plan["pools"]["per_bng"][0]["port_end"] = 1535
    with pytest.raises(MappingError, match="capacity exhausted"):
        allocate(plan, "smoke")
    artifact = json.loads(artifacts(mapping)[0])
    artifact["mapping_version"] = 2
    with pytest.raises(MappingError, match="version"):
        Mapping.load(artifact)
    artifact["mapping_version"] = 1
    artifact["mapping_sha256"] = "0" * 64
    with pytest.raises(MappingError, match="SHA-256"):
        Mapping.load(artifact)


@pytest.mark.parametrize("profile,specific", [("smoke", 7), ("full", 12)])
def test_route_matrix_and_no_management_defaults(inventory, profile, specific):
    routes = build_routes(inventory, profile, allocate(inventory, profile))
    assert routes["simulation"] == "203.0.113.10"
    assert len(routes["routes"]) == specific
    nodes = {row["node"]: row for row in routes["routes"] if row["destination"] == "0.0.0.0/0"}
    assert set(nodes) == (
        {"bng-01", "cgn-01"} if profile == "smoke" else {"bng-01", "bng-02", "cgn-01"}
    )
    assert {row["device"] for row in nodes.values()} == {"cgn0", "edge0"}
    assert ("198.51.100.11/32" in routes["external"]) == (profile == "full")
    assert not any(row["device"] == "eth0" for row in routes["routes"])


def test_invalid_management_next_hop_and_direct_bng_edge_are_denied(inventory):
    plan = deepcopy(inventory)
    link = next(link for link in plan["links"] if link["id"] == "bng1-cgn")
    link["endpoints"][0]["addresses"][0] = "172.31.255.100/24"
    with pytest.raises(MappingError, match="next hop"):
        build_routes(plan, "full", allocate(plan, "full"))
    plan = deepcopy(inventory)
    plan["routing"]["static_routes"].append(
        {
            "node": "BNG-01",
            "via": "EDGE-01",
            "prefix": "203.0.113.10/32",
        }
    )
    with pytest.raises(MappingError, match="provider link"):
        build_routes(plan, "full", allocate(plan, "full"))


def test_provider_and_cpe_policy_keep_both_nat_stages_scoped(inventory):
    _, plan, files = render("full", inventory)
    cg = files["cgn-01.nft"]
    assert 'iifname "bng1" oifname "edge0" ip saddr @cgnat_src_bng1' in cg
    assert 'iifname "bng2" oifname "edge0" ip saddr @cgnat_src_bng2' in cg
    assert "ct state new ct mark 0 ct mark set" in cg
    assert "ct original ip saddr . ct mark @cgnat_live_bng1" in cg
    assert "ct original ip saddr . ct mark @cgnat_live_bng2" in cg
    assert "ct mark @cgnat_marks" not in cg and cg.count("flags timeout") == 6
    postrouting_rules = [
        line for line in cg.splitlines() if " cgnat_snat " in line or " cgnat_egress " in line
    ]
    assert postrouting_rules and all("iifname" not in line for line in postrouting_rules)
    assert "ct status snat tcp sport 1024-1535" in cg
    assert "ct status snat udp sport 56832-57343" in cg
    assert "ip saddr 100.64.0.0/10 counter name cgnat_egress_drop drop" in cg
    assert "ip frag-off & 0x3fff" in cg
    assert "icmp type echo-request" in cg and "snat ip to 198.51.100.11" in cg
    bng = files["bng-01.nft"]
    assert 'oifname "cgn0" meta iif . ip saddr . meta iifgroup @cgnat_ppp' in bng
    assert 'iifname "cgn0" meta oif . ip daddr . meta oifgroup @cgnat_ppp' in bng
    assert "type iface_index . ipv4_addr . devgroup; flags timeout;" in bng
    assert "ct direction reply" in bng and "destination-unreachable" in bng
    circuit = next(iter(pppoe_plan("smoke", inventory)["subscribers"].values()))
    assert "ct original ip daddr 203.0.113.10" in cpe_rules(
        circuit, plan["simulation"], plan["services"]
    )
    assert plan["simulation"] not in cpe_rules(circuit)


def test_scoped_cleanup_distinguishes_zero_from_error_and_checks_residue():
    calls = []

    def execute(*args, check=True):
        calls.append((args, check))
        if not check:
            return SimpleNamespace(
                returncode=1, stderr="conntrack v1.4.7: 0 flow entries have been deleted."
            )
        return SimpleNamespace(stdout="")

    filters = ("--orig-src", "100.64.0.10", "--mark", "513")
    scoped_delete(execute, filters)
    assert all(args[-4:] == filters for args, _ in calls)
    with pytest.raises(LabError, match="deletion failed"):
        scoped_delete(
            lambda *a, **kw: SimpleNamespace(returncode=1, stderr="Operation not permitted"),
            filters,
        )
    with pytest.raises(LabError, match="entries remain"):
        scoped_delete(lambda *a, **kw: SimpleNamespace(returncode=0, stdout="entry"), filters)


def test_session_generation_requires_both_class_and_ifindex():
    old = {
        "subscriber": "SUB-001",
        "node": "bng-01",
        "sid": "a",
        "class": "first",
        "ifindex": 12,
        "inside": "100.64.0.10",
    }
    assert same_generation(old, dict(old))
    assert not same_generation(old, {**old, "ifindex": 13})
    assert not same_generation(old, {**old, "class": "new"})
    assert not same_generation(old, {})


def test_topology_mount_is_opt_in_and_unique(inventory):
    plan = make_plan("smoke", inventory)
    instance = "a" * 32
    assert "binds" not in topology(plan, instance)["topology"]["nodes"]["cgn-01"]
    nodes = topology({**plan, "cgnat": True}, instance)["topology"]["nodes"]
    assert nodes["cgn-01"]["binds"] == [
        f"/var/lib/isp-bng-lab/data/smoke/{instance}/nat:/var/lib/isp-nat"
    ]
    assert sum("binds" in data for data in nodes.values()) == 2
