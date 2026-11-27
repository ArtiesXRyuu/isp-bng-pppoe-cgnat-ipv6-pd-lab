import subprocess
import sys
from copy import deepcopy
from hashlib import sha256

import pytest
import yaml

from automation.ipam.validate import DEFAULT_INVENTORY, ROOT, InventoryError, load_inventory
from automation.render import canonical_json, render


@pytest.fixture
def inventory():
    return yaml.safe_load(DEFAULT_INVENTORY.read_text(encoding="utf-8"))


def write_inventory(tmp_path, inventory):
    path = tmp_path / "inventory.yml"
    path.write_text(yaml.safe_dump(inventory, sort_keys=False), encoding="utf-8")
    return path


def replace(data, path, value):
    for part in path[:-1]:
        data = data[part]
    data[path[-1]] = value


def test_full_smoke_and_scale_models():
    data = load_inventory()
    assert (len(data["nodes"]), len(data["subscribers"]), len(data["links"])) == (24, 6, 23)
    assert len(data["profiles"]["smoke"]["nodes"]) == 13
    assert data["profiles"]["scale"]["session_targets"] == [10, 25, 50, 100]
    assert data["profiles"]["scale"]["default"] is False


def test_independent_renders(tmp_path):
    outputs = [tmp_path / name / "inventory.json" for name in ("first", "second")]
    for path in outputs:
        result = subprocess.run(
            [sys.executable, "-m", "automation.render", "--output", str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        assert result.stdout.strip() == f"SHA-256 {sha256(path.read_bytes()).hexdigest()}"
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    assert canonical_json(load_inventory()) == outputs[0].read_bytes()
    assert str(ROOT).encode() not in outputs[0].read_bytes()


def test_isolated_lan_and_explicit_child_networks_are_valid(inventory, tmp_path):
    data = load_inventory(write_inventory(tmp_path, inventory))
    lans = [net for net in data["networks"] if net["id"].startswith("lan-")]
    assert len(lans) == len({lan["domain"] for lan in lans}) == 6
    assert all(lan["prefixes"] == ["192.168.1.0/24"] for lan in lans)
    assert any(net.get("parent") == "ipv4-transit" for net in data["networks"])


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("nodes", 0, "management_ip"), "10.255.0.999", "CPE-01 management"),
        (("nodes", 0, "management_ip"), "10.255.0.255", "outside usable addresses"),
        (("nodes", 0, "management_ip"), "10.255.0.11", "duplicate IP"),
        (("nodes", 1, "id"), "CPE-01", "duplicate node ID"),
        (("nodes", 0, "interfaces"), ["mgmt0", "wan0", "wan0"], "duplicate interface"),
        (("networks", 1, "prefixes", 0), "10.254.0.0/33", "network ipv4-transit"),
        (("networks", 3, "prefixes", 0), "10.254.0.0/28", "unauthorized subnet overlap"),
        (("networks", 0, "parent"), "management", "network parent cycle"),
        (("networks", 7, "domain"), "lan-01", "unauthorized subnet overlap"),
        (("links", 2, "id"), "lan-01", "duplicate link ID"),
        (("links", 0, "endpoints", 0, "node"), "MISSING", "unknown link node"),
        (("links", 0, "endpoints", 0, "interface"), "missing0", "unknown interface"),
        (("links", 1, "endpoints", 0, "interface"), "lan0", "endpoint CPE-01:lan0 reused"),
        (
            ("links", 0, "endpoints", 0, "addresses", 0),
            "192.168.2.1/24",
            "endpoint subnet mismatch",
        ),
        (
            ("links", 0, "endpoints", 0, "addresses", 0),
            "192.168.1.0/24",
            "unusable network/broadcast",
        ),
        (
            ("links", 18, "endpoints", 0, "addresses", 1),
            "2001:db8:ffff:1::xyz/64",
            "bng1-edge BNG-01:edge0",
        ),
        (("vlans", "access", 1, "c_vlan"), 101, "duplicate C-VLAN"),
        (("vlans", "access", 1, "link"), "access-01", "invalid C-VLAN access mapping"),
        (("vlans", "service_tags", 1, "s_vlan"), 2001, "duplicate S-VLAN"),
        (("vlans", "service_tags", 1, "uplink"), "qinq-01", "invalid S-VLAN uplink"),
        (("subscribers", 0, "service_profile"), "missing", "unknown service profile"),
        (("pools", "per_bng", 0, "ipv4_end"), "100.64.0.247", "outside usable addresses"),
        (("pools", "per_bng", 0, "ipv4_end"), "100.64.0.108", "insufficient IPv4 pool capacity"),
        (("pools", "per_bng", 0, "ipv6_pd"), "2001:db8:1000::/50", "insufficient IPv6 PD capacity"),
        (("pools", "per_bng", 1, "ipv6_pd"), "2001:db8:1000::/49", "overlapping IPv6 PD pools"),
        (("pools", "per_bng", 0, "port_end"), 52222, "insufficient CGNAT port-block capacity"),
        (("pools", "per_bng", 0, "port_start"), 1025, "block boundary"),
        (("pools", "per_bng", 0, "cgn_external"), "198.51.100.15", "outside usable"),
        (("pools", "per_bng", 1, "cgn_external"), "198.51.100.10", "conflicting CGNAT"),
        (
            ("ipam", "ipv4_assignments"),
            [{"subscriber": "SUB-001", "value": "100.64.0.145"}],
            "outside its assigned pool",
        ),
        (
            ("ipam", "pd_assignments"),
            [{"subscriber": "SUB-099", "value": "2001:db8:1000::/56"}],
            "unknown IPAM subscriber",
        ),
        (
            ("ipam", "pd_assignments"),
            [{"subscriber": "SUB-001", "value": "2001:db8:1000:8000::/56"}],
            "outside its assigned pool",
        ),
        (("auth_fixtures", 2, "expected"), "accept", "invalid auth expectation"),
        (("routing", "static_routes", 0, "via"), "AAA-01", "lacks IPv4 transit adjacency"),
        (("profiles", "smoke", "subscribers", 0), "SUB-099", "unknown smoke profile subscriber"),
        (("profiles", "smoke", "sessions", "BNG-01"), 1, "invalid session reservation"),
    ],
)
def test_invalid_inventory_is_rejected(inventory, tmp_path, path, value, message):
    replace(inventory, path, value)
    with pytest.raises(InventoryError, match=message):
        load_inventory(write_inventory(tmp_path, inventory))


def test_duplicate_pd_allocation(inventory, tmp_path):
    inventory["ipam"]["pd_assignments"] = [
        {"subscriber": name, "value": "2001:db8:1000::/56"} for name in ("SUB-001", "SUB-002")
    ]
    with pytest.raises(InventoryError, match="conflicting pd_assignments"):
        load_inventory(write_inventory(tmp_path, inventory))


def test_missing_profile_dependency(inventory, tmp_path):
    inventory["profiles"]["smoke"]["nodes"].remove("DB-01")
    with pytest.raises(InventoryError, match=r"AAA-01 missing dependencies.*DB-01"):
        load_inventory(write_inventory(tmp_path, inventory))


def test_duplicate_yaml_key(tmp_path):
    source = tmp_path / "duplicate.yml"
    source.write_text("schema_version: 1\nschema_version: 2\n", encoding="utf-8")
    with pytest.raises(InventoryError, match="duplicate inventory key"):
        load_inventory(source)


@pytest.mark.parametrize("existing", [False, True])
def test_invalid_render_does_not_create_or_replace_output(inventory, tmp_path, existing):
    good = write_inventory(tmp_path, inventory)
    output = tmp_path / "generated" / "inventory.json"
    previous = None
    if existing:
        render(good, output)
        previous = output.read_bytes()

    bad = deepcopy(inventory)
    bad["nodes"][0]["management_ip"] = "invalid"
    source = write_inventory(tmp_path, bad)
    commands = [
        ["automation.ipam.validate", str(source)],
        ["automation.render", "--inventory", str(source), "--output", str(output)],
    ]
    for module, *args in commands:
        result = subprocess.run(
            [sys.executable, "-m", module, *args], cwd=ROOT, capture_output=True, text=True
        )
        assert result.returncode == 1
        assert "CPE-01 management" in result.stderr
    if existing:
        assert output.read_bytes() == previous
    else:
        assert not output.parent.exists()


def test_missing_required_return_route(inventory, tmp_path):
    routes = inventory["routing"]["static_routes"]
    routes.remove({"node": "CGN-01", "via": "BNG-02", "prefix": "100.64.0.128/25"})
    with pytest.raises(InventoryError, match=r"CGN-01: missing route for 100\.64\.0\.128/25"):
        load_inventory(write_inventory(tmp_path, inventory))


def test_cgn_capacity_covers_full_ipv4_range(inventory, tmp_path):
    pool = inventory["pools"]["per_bng"][0]
    pool["port_end"] = pool["port_start"] + 105 * 512 - 1
    with pytest.raises(InventoryError, match="port-block capacity for all IPv4 leases"):
        load_inventory(write_inventory(tmp_path, inventory))


def test_yaml_schema_rejects_unexpected_fields(inventory, tmp_path):
    inventory["subscribers"][0]["password"] = "unexpected-fixture-field"
    with pytest.raises(InventoryError, match=r"schema \$.subscribers\[0\].*password"):
        load_inventory(write_inventory(tmp_path, inventory))
