import json
import struct
from copy import deepcopy
from types import SimpleNamespace

import pytest

from automation import access, l2_evidence, lifecycle
from automation.ipam.validate import InventoryError, load_inventory
from automation.l2_frames import (
    BROADCAST,
    DISCOVERY,
    DOT1AD,
    DOT1Q,
    SESSION,
    describe,
    ethernet,
    negative_fixtures,
)
from automation.render_access import (
    C_MTU,
    PPP_IP_MTU,
    S_MTU,
    TRUNK_MTU,
    interface_name,
    make_access_plan,
    render,
)
from automation.runtime import LabError

EXPECTED = (
    ("SUB-001", "cpe-01", "asw-01", "sub1", 101, 2001, "bng-01"),
    ("SUB-002", "cpe-02", "asw-01", "sub2", 102, 2001, "bng-01"),
    ("SUB-003", "cpe-03", "asw-01", "sub3", 103, 2001, "bng-01"),
    ("SUB-004", "cpe-04", "asw-02", "sub1", 104, 2002, "bng-02"),
    ("SUB-005", "cpe-05", "asw-02", "sub2", 105, 2002, "bng-02"),
    ("SUB-006", "cpe-06", "asw-02", "sub3", 106, 2002, "bng-02"),
)


@pytest.fixture(scope="module")
def inventory():
    return load_inventory()


@pytest.fixture
def smoke(inventory):
    return make_access_plan("smoke", inventory)


@pytest.mark.parametrize(("profile", "count", "bng_count"), [("smoke", 2, 1), ("full", 6, 2)])
def test_subscriber_map_and_profiles(inventory, profile, count, bng_count):
    plan = make_access_plan(profile, inventory)
    keys = ("subscriber", "cpe", "switch", "port", "c_vlan", "s_vlan", "home")
    assert tuple(tuple(row[key] for key in keys) for row in plan["circuits"]) == EXPECTED[:count]
    assert len(plan["termination"]) == count * bng_count
    assert len({row["mac"] for row in plan["circuits"]}) == count
    for terminal in plan["termination"]:
        circuit = next(
            row for row in plan["circuits"] if row["subscriber"] == terminal["subscriber"]
        )
        s, c = circuit["s_vlan"], circuit["c_vlan"]
        assert (terminal["outer"], terminal["inner"]) == (f"s{s}", f"s{s}c{c}")
        assert terminal["role"] == ("home" if circuit["home"] == terminal["bng"] else "standby")


@pytest.mark.parametrize("profile", ["smoke", "full"])
def test_deterministic_render(inventory, profile):
    assert render(profile, inventory) == render(profile, deepcopy(inventory))


def test_scale_rejected(inventory):
    with pytest.raises(InventoryError, match="unsupported deployment profile"):
        make_access_plan("scale", inventory)


@pytest.mark.parametrize("value", ["eth0", "mgmt0", "lo", "a234567890123456", "p@e"])
def test_interface_names(value):
    with pytest.raises(InventoryError, match="invalid or reserved"):
        interface_name(value)
    assert interface_name("a23456789012345") == "a23456789012345"


@pytest.mark.parametrize(
    ("mutation", "error"),
    [
        ("duplicate-vlan", "duplicate C-VLAN"),
        ("duplicate-port", "duplicate endpoint"),
        ("duplicate-mac", "duplicate subscriber WAN MAC"),
        ("same-tags", "invalid S/C VLAN"),
        ("vlan-one", "invalid S/C VLAN"),
        ("global-mac", "locally administered unicast"),
        ("multicast-mac", "locally administered unicast"),
    ],
)
def test_conflicting_access_rows(inventory, mutation, error):
    modified = deepcopy(inventory)
    first, second = modified["vlans"]["access"][:2]
    if mutation == "duplicate-vlan":
        second["c_vlan"] = first["c_vlan"]
    if mutation == "duplicate-port":
        link = next(row for row in modified["links"] if row["id"] == second["link"])
        next(end for end in link["endpoints"] if end["node"] == "ASW-01")["interface"] = "sub1"
    if mutation == "duplicate-mac":
        first["wan_mac"] = second["wan_mac"] = "02:00:00:00:00:01"
    if mutation == "same-tags":
        first["c_vlan"] = 2001
    if mutation == "vlan-one":
        first["c_vlan"] = 1
    if mutation == "global-mac":
        first["wan_mac"] = "00:00:00:00:00:01"
    if mutation == "multicast-mac":
        first["wan_mac"] = "03:00:00:00:00:01"
    with pytest.raises(InventoryError, match=error):
        make_access_plan("full", modified)


def test_trunks_and_memberships(inventory):
    spec = access.specs(make_access_plan("full", inventory))
    assert spec["agg-01"]["access1"]["membership"] == [(2001, False)]
    assert spec["agg-01"]["access2"]["membership"] == [(2002, False)]
    for port in ("bng1", "bng2"):
        assert spec["agg-01"][port]["membership"] == [(2001, False), (2002, False)]
        assert len(spec["agg-01"][port]["filters"]) == 6
    assert spec["asw-01"]["sub1"]["membership"] == [(101, True)]
    assert spec["asw-01"]["s2001"]["membership"] == [(101, False), (102, False), (103, False)]
    assert all("eth0" not in interfaces for interfaces in spec.values())
    assert ("skip_hw", "action", "gact", "drop") == list(
        access.tc_rules("access1", spec["agg-01"]["access1"]["filters"])
    )[-1][-4:]


def test_mtu_and_exact_tag_order(smoke):
    assert (PPP_IP_MTU, C_MTU, S_MTU, TRUNK_MTU) == (1492, 1500, 1504, 1508)
    token = b"unique"
    tags = [(DOT1AD, 2001), (DOT1Q, 101)]
    frame = ethernet(token, smoke["circuits"][0]["mac"], tags=tags, size=C_MTU)
    assert len(frame) == 1522 and len(frame) + 4 == 1526
    assert describe(frame) == (tags, SESSION, C_MTU)
    padi = ethernet(token, smoke["circuits"][0]["mac"])
    assert padi[:6] == bytes.fromhex(BROADCAST.replace(":", ""))
    assert padi[14:18] == b"\x11\x09\0\0"
    assert describe(padi)[1] == DISCOVERY


def test_negative_wire_fixtures(smoke):
    one, two = smoke["circuits"]
    bad = negative_fixtures(one, two["mac"], b"token")
    assert describe(bad["customer"]["priority-tagged"])[0] == [(DOT1Q, 0)]
    assert len(describe(bad["customer"]["double-tagged"])[0]) == 2
    assert bad["customer"]["impersonation"][6:12].hex(":") == two["mac"]
    assert len(describe(bad["trunk"]["triple"])[0]) == 3
    assert describe(bad["trunk"]["service-only"])[0] == [(DOT1AD, 2001)]
    assert describe(bad["trunk"]["reverse-order"])[0][0][0] == DOT1Q
    assert describe(bad["trunk"]["native"])[0] == []


def test_pcap_verification_requires_positive_wire_evidence(tmp_path, smoke):
    point = ("asw-01", "uplink")
    pcap = tmp_path / "capture.pcap"
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    pcap.write_bytes(header)
    with pytest.raises(LabError, match="expected marker absent"):
        l2_evidence.expect({point: pcap}, point, b"probe", [], DISCOVERY)
    frame = ethernet(b"probe", smoke["circuits"][0]["mac"], tags=[(DOT1AD, 2001), (DOT1Q, 101)])
    pcap.write_bytes(header + struct.pack("<IIII", 0, 0, len(frame), len(frame)) + frame)
    l2_evidence.expect({point: pcap}, point, b"probe", [(DOT1AD, 2001), (DOT1Q, 101)], DISCOVERY)
    with pytest.raises(LabError, match="unexpected on-wire tag order"):
        l2_evidence.expect({point: pcap}, point, b"probe", [(DOT1Q, 101)], DISCOVERY)


def test_capability_failure_before_access_mutation(tmp_path, smoke, monkeypatch):
    rows = {name: {"Name": name} for name in access.specs(smoke)}
    monkeypatch.setattr(lifecycle, "access_context", lambda *a: (smoke, rows, None))
    monkeypatch.setattr(lifecycle, "execute", lambda *a: SimpleNamespace(stdout="CapEff: 0\n"))
    with pytest.raises(LabError, match="lacks effective CAP_NET_ADMIN"):
        lifecycle.apply_access(tmp_path, {}, {})
    assert not (tmp_path / "access-stage03").exists()


def test_runtime_ownership_required(tmp_path, monkeypatch, smoke):
    (tmp_path / "inventory.json").write_text(json.dumps(load_inventory()))
    monkeypatch.setattr(lifecycle, "owned_containers", lambda *_: {})
    with pytest.raises(LabError, match="incomplete deployment"):
        lifecycle.access_context(
            tmp_path, {"profile": smoke["profile"], "nodes": {"agg-01": {}}}, {"instance": "owned"}
        )


def test_access_rollback_leaves_ports_down(tmp_path, smoke, monkeypatch):
    calls = []
    monkeypatch.setattr(access, "empty_interfaces", lambda *a: None)

    def fail(*_):
        raise LabError("kernel filter unavailable")

    monkeypatch.setattr(access, "prepare_node", fail)

    def exec_for(name):
        return lambda *args: calls.append((name, args))

    with pytest.raises(LabError, match="kernel filter unavailable"):
        access.configure_access(tmp_path, smoke, exec_for)
    assert calls and all(args[-1] == "down" for _, args in calls)
    with pytest.raises(LabError, match="incomplete access configuration"):
        access.configure_access(tmp_path, smoke, exec_for)


def test_idempotent_health_only_reentry(tmp_path, smoke, monkeypatch):
    def forbidden(_):
        pytest.fail("configured access attempted to mutate interfaces")

    (tmp_path / "access-stage03").write_text("configured\n")
    checked = []
    monkeypatch.setattr(access, "verify_access", lambda plan, _: checked.append(plan))
    access.configure_access(tmp_path, smoke, forbidden)
    assert checked == [smoke]


def test_management_bridge_membership_rejected():
    def run(*_):
        return SimpleNamespace(stdout='[{"ifname":"eth0","master":"cbr"}]')

    with pytest.raises(LabError, match="management interface joined"):
        access.verify_node({}, run, active=True)


def test_evidence_cannot_pass_without_runtime_validation(tmp_path, monkeypatch, smoke):
    monkeypatch.setattr(l2_evidence, "ARTIFACTS", tmp_path)

    def blocked():
        raise LabError("uncertified deployment")

    with pytest.raises(LabError, match="uncertified deployment"):
        l2_evidence.exercise(smoke, {}, "owned", blocked)
    evidence = json.loads(next(tmp_path.glob("*/results.json")).read_text())
    assert evidence["L01"] == "FAIL"
    assert all(evidence[f"L0{check}"] == "NOT RUN" for check in range(2, 6))
