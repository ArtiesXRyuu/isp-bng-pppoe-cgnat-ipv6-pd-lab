from pathlib import Path
from types import SimpleNamespace

import pytest

from automation.aaa import AAA, database_storage, firewall_rules, load_or_create_keys
from automation.ipam.validate import load_inventory
from automation.render_pppoe import bng_config, pppoe_plan
from automation.render_radius import aaa_plan, render
from automation.runtime import LabError, gate
from automation.stage02 import load_lock
from automation.topology import make_plan, topology


def test_inventory_is_authoritative_for_nas_allowlists():
    inventory = load_inventory()
    assert aaa_plan("full", inventory)["hosts"] == {
        "bng-01": "10.255.0.25",
        "bng-02": "10.255.0.26",
        "aaa-01": "10.255.0.30",
        "db-01": "10.255.0.31",
    }
    smoke, full = render("smoke", inventory), render("full", inventory)
    assert full == render("full", load_inventory())
    assert smoke["clients.conf"].count("ipaddr =") == 1
    assert full["clients.conf"].count("require_message_authenticator = yes") == 2
    assert "10.255.0.27" not in full["clients.conf"]
    assert "10.255.0.30/32 scram-sha-256" in full["pg_hba.conf"]
    assert " trust" not in full["pg_hba.conf"]


@pytest.mark.parametrize("role", ["bng-01", "aaa-01", "db-01", "cpe-01", "host-01"])
def test_aaa_port_guard_is_role_local(role):
    plan = make_plan("full", load_inventory())
    rules = firewall_rules(plan, role)
    assert "priority -160" in rules and "counter drop" in rules
    if role == "bng-01":
        assert "10.255.0.30 ip daddr 10.255.0.25 udp dport 3799 accept" in rules
    if role == "db-01":
        assert "10.255.0.30 ip daddr 10.255.0.31 tcp dport 5432 accept" in rules
    if role in {"cpe-01", "host-01"}:
        assert "hook output" in rules and " accept\n" not in rules


def test_circuit_and_nas_checks_precede_password_lookup():
    files = render("full", load_inventory())
    require_nas = files["subscriber-authorization"]
    assert "&NAS-IP-Address != &Packet-Src-IP-Address" in require_nas
    assert "&Called-Station-Id !~ /^s" in require_nas
    site = files["site.conf"]
    assert (
        site.index("known_circuit") < site.index("radius_policy(") < site.index("\n        sql\n")
    )
    assert "radius_admit_checked(" in site
    assert "Framed-Pool" in site and "Framed-IP-Address :=" not in site


def test_bng_has_no_fallback_and_uses_verified_terminal_attribute():
    config = bng_config(pppoe_plan("smoke", load_inventory())["bngs"]["bng-01"])
    assert "called-sid=ifname" in config and "sid-in-auth=1" in config
    assert "chap-secrets" not in config and "blast-protection=1" in config
    assert "server=10.255.0.30,@INSTANCE_RADIUS@,1812,1813" in config
    assert "dae-allowed=10.255.0.30/32" in config and "lab-strict-reply=1" in config


def test_database_mount_uses_validated_instance_and_is_unique():
    plan = make_plan("smoke", load_inventory())
    instance = "a" * 32
    nodes = topology(plan, instance)["topology"]["nodes"]
    only = [node for node, settings in nodes.items() if settings.get("binds")]
    assert only == ["db-01"]
    assert nodes["db-01"]["binds"] == [
        f"{database_storage('smoke', instance)}/postgres:/var/lib/isp-aaa"
    ]
    with pytest.raises(LabError, match="invalid"):
        database_storage("smoke", "../foreign")


def test_secrets_are_private_distinct_and_stable(tmp_path):
    values = load_or_create_keys(tmp_path, ("bng-01", "bng-02"))
    assert len(set(values.values())) == len(values)
    assert values == load_or_create_keys(tmp_path, ("bng-01", "bng-02"))
    path = tmp_path / "keys.json"
    assert path.stat().st_mode & 0o777 == 0o600
    path.chmod(0o644)
    with pytest.raises(LabError, match="unsafe"):
        load_or_create_keys(tmp_path, ("bng-01", "bng-02"))


def test_standalone_radius_endpoint_is_not_healthy_without_sql():
    stub = SimpleNamespace(
        pg=lambda *a, **k: SimpleNamespace(returncode=0),
        db=SimpleNamespace(ready=lambda: False, schema_ready=lambda: True, seed_ready=lambda: True),
        radius_running=lambda: True,
        state=Path("unused"),
    )
    result = AAA.status(stub)
    assert result["freeradius"] and not result["sql"] and not result["ready"]
    assert result["authentication"] == "NOT RUN"


def test_release_and_aaa_dependency_gates_remain_closed():
    lock = load_lock()
    for scope, blocker in [("aaa", "stage05.packages"), ("deploy", "stage02.apt_snapshot")]:
        with pytest.raises(LabError, match=blocker):
            gate(lock, scope)


def test_signed_readiness_probe_uses_no_subscriber_data():
    sent = []

    def probe(node, attrs, *, inspect_reply):
        sent.append((node, attrs, inspect_reply))
        return SimpleNamespace(stdout='Access-Reject\n Reply-Message = "isp-aaa-ready"')

    obj = SimpleNamespace(bngs=["bng-01"], hosts={"bng-01": "10.255.0.25"}, auth_request=probe)
    assert AAA.check_authentication(obj)
    for node, attrs, inspected in sent:
        assert node == "bng-01" and inspected and attrs["User-Name"] == "ISP-READINESS"
        assert attrs["Service-Type"] == "Authenticate-Only"
        assert not {"Acct-Session-Id", "Called-Station-Id", "CHAP-Password"} & attrs.keys()
