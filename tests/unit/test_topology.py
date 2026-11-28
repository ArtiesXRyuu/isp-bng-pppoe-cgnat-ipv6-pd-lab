import subprocess
import sys
from copy import deepcopy

import pytest
import yaml

from automation.ipam.validate import InventoryError, load_inventory
from automation.lifecycle import (
    INSTANCE_LABEL,
    PROJECT_LABEL,
    explicit_destroy,
    firewall_rules,
    verify_ownership,
)
from automation.runtime import LabError, config_evidence, gate, network_conflicts
from automation.stage02 import IMAGE_ROLES, PROJECT, ROOT, image_name, load_lock
from automation.topology import (
    dump_yaml,
    make_plan,
    service_status,
    topology,
    validate_topology,
)


@pytest.fixture(scope="module")
def inventory():
    return load_inventory()


@pytest.fixture
def smoke(inventory):
    return make_plan("smoke", deepcopy(inventory))


@pytest.mark.parametrize(("profile", "counts"), [("smoke", (13, 11)), ("full", (24, 23))])
def test_topology_profiles(inventory, profile, counts):
    plan = make_plan(profile, inventory)
    config = topology(plan)
    nodes = config["topology"]["nodes"]
    assert (len(nodes), len(config["topology"]["links"])) == counts
    assert set(nodes) == {name.lower() for name in inventory["profiles"][profile]["nodes"]}
    assert plan["subscribers"] == inventory["profiles"][profile]["subscribers"]
    for link in config["topology"]["links"]:
        for endpoint in link["endpoints"]:
            node, interface = endpoint.split(":")
            assert node in nodes and interface in plan["nodes"][node]["interfaces"]
            assert interface not in {"eth0", "mgmt0", "lo"}
    for name, node in nodes.items():
        source = plan["nodes"][name]
        assert node["mgmt-ipv4"] == source["management_ip"]
        assert node["image"] == image_name(IMAGE_ROLES[source["role"]])
        assert ("devices" in node) == (source["role"] in {"bng", "cpe"})
    assert config["mgmt"]["external-access"] is False
    assert config["topology"]["defaults"]["privileged"] is False
    assert yaml.safe_load(dump_yaml(config)) == config
    assert dump_yaml(config) == dump_yaml(topology(make_plan(profile, deepcopy(inventory))))


@pytest.mark.parametrize("profile", ["scale", "smoke/../../", "bad"])
def test_unsupported_profiles(inventory, profile):
    with pytest.raises(InventoryError, match="unsupported"):
        make_plan(profile, inventory)


@pytest.mark.parametrize("interface", ["eth0", "mgmt0", "lo", "long_interface_0", "../eth1"])
def test_invalid_interface(inventory, interface):
    changed = deepcopy(inventory)
    changed["links"][0]["endpoints"][0]["interface"] = interface
    with pytest.raises(InventoryError, match="invalid Linux interface"):
        make_plan("full", changed)


def test_duplicate_endpoint(inventory):
    changed = deepcopy(inventory)
    changed["links"][0]["endpoints"][0] = changed["links"][1]["endpoints"][0]
    with pytest.raises(InventoryError, match="duplicate endpoint"):
        make_plan("full", changed)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("binds", ["/:/mnt"]),
        ("network-mode", "host"),
        ("ports", ["10080:80"]),
        ("privileged", True),
        ("devices", ["/dev/sda"]),
    ],
)
def test_unsafe_options_rejected(smoke, key, value):
    config = topology(smoke)
    config["topology"]["nodes"]["aaa-01"][key] = value
    with pytest.raises(InventoryError, match="network policy"):
        validate_topology(config, smoke)


def test_missing_image_and_dependencies(inventory):
    for patch in ({"role": "unexpected"}, {"requires": ["BNG-99"]}):
        changed = deepcopy(inventory)
        changed["nodes"][0].update(patch)
        with pytest.raises(InventoryError, match="missing image mapping or profile dependencies"):
            make_plan("smoke", changed)


def test_subnet_conflicts():
    found = network_conflicts(
        ["10.255.0.0/24", "2001:db8:ffff:1::/64"],
        [
            ("default", "eth0"),
            ("10.255.0.9/32", "lan"),
            ("2001:db8:ffff::/48", "ipv6"),
            ("10.1.0.0/16", "other"),
            ("0.0.0.0/0", "ignored"),
        ],
    )
    assert len(found) == 2
    assert any("lan" in message for message in found)
    assert any("ipv6" in message for message in found)


@pytest.mark.parametrize("scope", ["images", "deploy", "release", "host"])
def test_unresolved_pin_blocks_gate(scope):
    lock = load_lock()
    lock["stage02"]["apt_snapshot"]["status"] = "UNRESOLVED"
    with pytest.raises(LabError, match=r"gate blocked:.*stage02.apt_snapshot"):
        gate(lock, scope)


def test_forged_verified_status_needs_snapshot_hashes():
    lock = load_lock()
    for key in ("apt_snapshot", "image_packages"):
        lock["stage02"][key]["status"] = "VERIFIED"
    lock["stage02"]["apt_snapshot"]["inrelease_sha256"] = {}
    with pytest.raises(LabError, match="pinned signed InRelease hashes"):
        gate(lock, "images")


def test_kernel_builtin_evidence():
    assert config_evidence({"CONFIG_BRIDGE": "y"}, "BRIDGE", "bridge", set(), set()) == "built in"
    assert config_evidence({}, "BRIDGE", "bridge", {"bridge"}, set()) == "built in"
    assert (
        config_evidence({"CONFIG_FOO": "y"}, "PPP", "ppp", set(), set())
        == "missing in kernel config"
    )
    assert config_evidence({}, "PPP", "ppp", set(), set()).startswith("unknown")


@pytest.mark.parametrize("action", ["deploy", "destroy"])
def test_explicit_approval_required(action):
    result = subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 2 and "requires explicit --apply" in result.stderr


def test_observational_preflight_explains_failures(monkeypatch, capsys, smoke):
    from automation import runtime

    monkeypatch.setattr(runtime, "capability_bits", lambda: 0)
    monkeypatch.setattr(runtime, "ppp_device_ready", lambda: False)
    monkeypatch.setattr(runtime.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(runtime, "docker_endpoint", lambda: "mock Docker")
    monkeypatch.setattr(runtime, "clab_version", lambda: "0.83.0")
    monkeypatch.setattr(runtime, "verify_conflicts", lambda _: None)
    monkeypatch.setattr(
        runtime, "kernel_evidence", lambda: {"veth": ("missing in kernel config", "basic")}
    )
    assert runtime.preflight(smoke, probe=True) is False
    out = capsys.readouterr().out
    assert "BLOCKED CAP_NET_ADMIN" in out and "BLOCKED CAP_SYS_ADMIN" in out
    assert "BLOCKED kernel veth" in out and "BLOCKED /dev/ppp" in out
    assert "no probe was started" in out


def test_unowned_container_is_rejected(smoke):
    row = {
        "Name": "/clab-isp-bng-smoke-aaa-01",
        "Config": {
            "Labels": {
                PROJECT_LABEL: PROJECT,
                INSTANCE_LABEL: "wrong",
                "containerlab": smoke["name"],
            }
        },
    }
    with pytest.raises(LabError, match="ownership mismatch"):
        verify_ownership([row], smoke, "right")
    row["Config"]["Labels"][INSTANCE_LABEL] = "right"
    assert verify_ownership([row], smoke, "right") == {"aaa-01": row}


def test_destroy_without_manifest_is_safe(smoke, tmp_path, monkeypatch):
    from automation import lifecycle

    path = tmp_path / "smoke"
    monkeypatch.setattr(lifecycle, "occupied_names", lambda _: {"clab-isp-bng-smoke-aaa-01"})
    with pytest.raises(LabError, match="lack an instance record"):
        explicit_destroy(path, smoke)
    monkeypatch.setattr(lifecycle, "occupied_names", lambda _: set())
    monkeypatch.setattr(lifecycle, "inspect_networks", lambda: [])
    explicit_destroy(path, smoke)
    assert not path.exists()


def test_readiness_and_isolation(smoke):
    config = topology(smoke)
    nodes = config["topology"]["nodes"]
    assert nodes["aaa-01"]["labels"]["org.isp-bng-lab.readiness"] == "aaa-capable"
    assert service_status("database") == "aaa-capable"
    assert service_status("monitoring") == "lifecycle-only"
    assert service_status("bng") == "baseline-only"
    rules = firewall_rules(smoke)
    assert "mgmt4_drop" in rules and "mgmt6_drop" in rules
    assert "hook forward priority filter; policy drop" in rules
    assert "127.0.0.11" in rules
