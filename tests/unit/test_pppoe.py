import json
import struct
import subprocess
from copy import deepcopy
from types import SimpleNamespace

import pytest

from automation import pppoe
from automation import pppoe_evidence as evidence
from automation.ipam.validate import InventoryError, load_inventory
from automation.render_pppoe import (
    ICMP_PAYLOAD,
    TCP_MSS,
    bng_config,
    pppoe_plan,
    render,
    validate_pool,
)
from automation.runtime import LabError
from automation.stage02 import ROOT

CLIENT = "02:00:00:01:00:01"
SERVER = "02:00:00:02:00:01"


@pytest.fixture(scope="module")
def inventory():
    return load_inventory()


@pytest.fixture
def smoke(inventory):
    return pppoe_plan("smoke", inventory)


@pytest.mark.parametrize(("profile", "count"), [("smoke", 2), ("full", 6)])
def test_render_is_secret_free_and_home_only(inventory, profile, count):
    plan = pppoe_plan(profile, inventory)
    expected = {"bng-01": ["s2001c101", "s2001c102"]}
    if profile == "full":
        expected["bng-01"].append("s2001c103")
        expected["bng-02"] = ["s2002c104", "s2002c105", "s2002c106"]
    assert len(plan["subscribers"]) == count
    files = render(profile, inventory)
    assert files == render(profile, deepcopy(inventory))
    for bng, homes in expected.items():
        cfg = files[f"bng/{bng}.conf"]
        assert [
            line.split("=", 1)[1] for line in cfg.splitlines() if line.startswith("interface=")
        ] == homes
        assert "single-session=deny" in cfg and "auth_pap" not in cfg and "auth_chap_md5" in cfg
        assert "127.0.0.1:2001" in cfg and "radius" not in cfg
        assert f"max-sessions={len(homes)}" in cfg
    for row in plan["subscribers"].values():
        peer = files[f"cpe/{row['cpe']}.peer"]
        assert "nic-wan0" in peer and "refuse-pap" in peer and "noipv6" in peer
        assert "rp_pppoe_service" in peer and "rp_pppoe_ac" in peer
        assert "password " not in peer


def test_raw_or_management_listener_rejected(smoke):
    for iface in ("access0", "eth0", "wan0"):
        with pytest.raises(InventoryError, match="terminal VLAN"):
            bng_config({**smoke["bngs"]["bng-01"], "interfaces": {"SUB-001": iface}})


def test_pools_and_exhaustion_fixture(inventory, smoke):
    pool = deepcopy(inventory["pools"]["per_bng"][0])
    pool["ipv4_start"] = pool["ipv4_peer"]
    with pytest.raises(InventoryError, match="overlap"):
        validate_pool(pool)
    assert "100.64.0.10-10,name=subscribers" in bng_config(smoke["bngs"]["bng-01"], pool_cap=1)
    with pytest.raises(InventoryError, match="test pool exceeds"):
        bng_config(smoke["bngs"]["bng-01"], pool_cap=111)
    assert "100.64.0.138-247" in bng_config(pppoe_plan("full", inventory)["bngs"]["bng-02"])


def test_credentials_do_not_modify_policy_or_accept_unknown(inventory):
    full = pppoe_plan("full", inventory)
    normal, capacity = pppoe.credentials(full), pppoe.credentials(full, True)
    assert set(normal) == set(capacity) - {"SUB-006"}
    assert "UNKNOWN-FIXTURE" not in normal
    assert full["subscribers"]["SUB-006"]["account_status"] == "suspended"
    assert len(set(capacity.values())) == 6 and normal != pppoe.credentials(full)
    lines = pppoe.bng_secret_text(full, "bng-02", normal).splitlines()
    assert {row.split()[0] for row in lines} == {"SUB-004", "SUB-005"}
    assert all(len(row.split()) == 3 and row.split()[2] == "*" for row in lines)


def test_private_file_via_stdin_and_mode(tmp_path):
    path = tmp_path / "credential"
    observed = []

    def execute(row, *args, **opts):
        observed.extend(args)
        subprocess.run(args, input=opts["input_text"], text=True, check=True)

    private = pppoe.secrets.token_hex(24)
    pppoe.private_file(execute, None, str(path), private)
    assert all(private not in arg for arg in observed)
    assert path.read_text() == private and path.stat().st_mode & 0o777 == 0o600


def test_requires_separate_fixture_authorization():
    args = SimpleNamespace(
        local_auth=False,
        full_fixture=False,
        capacity_fixture=False,
        pap_test=False,
        pool_test=False,
    )
    with pytest.raises(LabError, match="--local-auth"):
        pppoe.authorize("smoke", args)
    args.local_auth = True
    pppoe.authorize("smoke", args)
    with pytest.raises(LabError, match="full-fixture"):
        pppoe.authorize("full", args)
    args.full_fixture = args.capacity_fixture = True
    pppoe.authorize("full", args)
    args.pap_test = True
    with pytest.raises(LabError, match="PAP evaluation"):
        pppoe.authorize("full", args)


def test_abi_marker_must_match_installed_plugin_path():
    marker = "/usr/lib/pppd/2.4.9/pppoe.so"
    assert pppoe.plugin_compatible("pppd version 2.4.9", marker, marker)
    assert not pppoe.plugin_compatible("pppd version 2.5.0", marker, marker)
    assert not pppoe.plugin_compatible("pppd version 2.4.9", marker, "/tmp/pppoe.so")


def test_nat_mss_and_management_isolation(smoke):
    rules = pppoe.cpe_rules(smoke["subscribers"]["SUB-001"])
    assert (ICMP_PAYLOAD, TCP_MSS) == (1464, 1452)
    assert rules.count("maxseg size > 1452") == rules.count("maxseg size set 1452") == 2
    assert 'oifname "ppp-lab" ip saddr 192.168.1.10 ip daddr @active' in rules
    assert "eth0" not in rules
    pppoe.guard_defaults("cpe-01", "cpe", "-4", [{"dev": "ppp-lab"}], True, {})
    with pytest.raises(LabError, match="escapes"):
        pppoe.guard_defaults("cpe-01", "cpe", "-4", [{"dev": "eth0"}], True, {})


def test_session_uses_real_cli_pool_and_endpoints(smoke):
    row = "ppp0 | SUB-001 | 100.64.0.10 | active | 19 | abcd | s2001c101 | "
    row += smoke["subscribers"]["SUB-001"]["mac"]
    entry = pppoe.parse_sessions(" | ".join(pppoe.COLUMNS) + "\n---+---\n" + row)[0]
    result = pppoe.checked_session(
        entry, smoke, "bng-01", ("100.64.0.10", "100.64.0.1"), ("100.64.0.1", "100.64.0.10"), 1492
    )
    assert result["session_identity"] == "abcd" and result["uptime_seconds"] == 19
    with pytest.raises(LabError, match="outside assigned"):
        pppoe.checked_session({**entry, "ip": "100.64.0.1"}, smoke, "bng-01", None, None, 1492)
    with pytest.raises(LabError, match="VLAN listener"):
        pppoe.checked_session({**entry, "inbound-if": "access0"}, smoke, "bng-01", None, None, 1492)


def test_up_down_hooks_ignore_stale_events(tmp_path, monkeypatch):
    root = tmp_path / "run"
    root.mkdir()
    (root / "network").write_text("192.168.1.10 100.64.0.1 100.64.0.10 100.64.0.119\n")
    (root / "generation").write_text("new-generation\n")
    log, commands = tmp_path / "commands", tmp_path / "bin"
    commands.mkdir()
    for name in ("nft", "conntrack", "ip"):
        path = commands / name
        script = f'#!/bin/sh\nprintf "%s %s\\n" {name} "$*" >> "$HOOK_LOG"\n'
        path.write_text(script + ('cat >> "$HOOK_LOG"\n' if name == "nft" else ""))
        path.chmod(0o755)
    hook = tmp_path / "hook"
    hook.write_text(
        (ROOT / "images/pppoe/session-hook")
        .read_text()
        .replace("root=/run/isp-pppoe", f"root={root}")
    )
    monkeypatch.setenv("HOOK_LOG", str(log))
    monkeypatch.setenv("PATH", f"{commands}:/usr/bin:/bin")
    monkeypatch.setenv("PPPD_PID", "123")

    def run(event, generation):
        subprocess.run(
            ["sh", hook, event, "ppp-lab", "wan0", "0", "100.64.0.10", "100.64.0.1", generation],
            check=True,
            timeout=5,
        )

    run("up", "new-generation")
    before = log.read_text()
    run("up", "new-generation")
    run("down", "old-generation")
    assert log.read_text() == before and (root / "session").exists()
    run("down", "new-generation")
    assert not (root / "session").exists()
    assert (
        "conntrack -D -f ipv4 -s 192.168.1.10 -d 100.64.0.1 --reply-dst 100.64.0.10"
        in log.read_text()
    )


def test_parser_redacts_auth_payload():
    eth = bytes.fromhex((CLIENT + SERVER).replace(":", "")) + b"\x88\x64"
    auth = b"\xc2\x23\x02\x01\x00\x10" + b"fixture-data"
    report = evidence.normalize(1, eth + struct.pack("!BBHH", 0x11, 0, 11, len(auth)) + auth)
    assert report["protocol"] == "CHAP" and report["code"] == 2 and report["sid"] == 11
    assert "fixture-data" not in json.dumps(report)


def test_discovery_rejects_missing_pads_and_wrong_ac():
    items = [
        {
            "event": ev,
            "src": src,
            "dst": dst,
            "sid": 8 if ev == "PADS" else 0,
            "service": evidence.SERVICE,
            "host_uniq": "abcd",
            "ac": "isp-bng-01",
        }
        for ev, src, dst in [
            ("PADI", CLIENT, "ff:ff:ff:ff:ff:ff"),
            ("PADO", SERVER, CLIENT),
            ("PADR", CLIENT, SERVER),
            ("PADS", SERVER, CLIENT),
        ]
    ]
    assert evidence.verify_discovery(items, CLIENT, "isp-bng-01") == ("abcd", SERVER, 8)
    with pytest.raises(LabError, match="missing ordered"):
        evidence.verify_discovery(items[:-1], CLIENT, "isp-bng-01")
    with pytest.raises(LabError, match="unexpected Access"):
        evidence.verify_discovery(items, CLIENT, "isp-bng-02")


def test_acceptance_never_marks_pass_after_daemon_failure(tmp_path, monkeypatch, smoke):
    fixture = SimpleNamespace(
        book=smoke, state=lambda: {"capacity": False, "pap": False, "pool_test": False}
    )

    def unavailable(*args, **kwargs):
        raise LabError("daemon stopped")

    monkeypatch.setattr(evidence, "discover", unavailable)
    with pytest.raises(LabError, match="daemon stopped"):
        evidence.acceptance(tmp_path, fixture, {})
    result = json.loads((tmp_path / "results.json").read_text())
    assert result["P01"] == "FAIL" and all(result[f"P0{i}"] == "NOT RUN" for i in range(2, 6))


def test_setup_failure_stops_started_workers_in_owned_fixture(tmp_path, monkeypatch, inventory):
    (tmp_path / "inventory.json").write_text(json.dumps(inventory))
    calls = []

    def execute(row, *args, **kwargs):
        calls.append((row["Id"], args, "input_text" in kwargs))
        return SimpleNamespace(returncode=0)

    fixture = pppoe.Fixture(tmp_path, "smoke", {"bng-01": {"Id": "owned"}}, execute, None)
    monkeypatch.setattr(fixture, "probe", lambda: None)

    def unavailable(*args):
        raise LabError("daemon startup failed")

    monkeypatch.setattr(fixture, "start", unavailable)
    args = SimpleNamespace(
        local_auth=True, full_fixture=False, capacity_fixture=False, pap_test=False, pool_test=False
    )
    with pytest.raises(LabError, match="daemon startup failed"):
        fixture.setup(args)
    assert json.loads(fixture.meta.read_text()) == {"phase": "pending"}
    assert ("owned", (pppoe.HELPER, "stop"), False) in calls
    assert all(identity == "owned" for identity, _, _ in calls)


def test_negotiation_requires_complete_context_and_mru():
    sequence = [
        ("LCP", 2, SERVER),
        ("LCP", 2, CLIENT),
        ("CHAP", 1, SERVER),
        ("CHAP", 2, CLIENT),
        ("CHAP", 3, SERVER),
        ("IPCP", 2, CLIENT),
    ]
    frames = [
        {
            "protocol": proto,
            "code": code,
            "mru": 1492,
            "sid": 9,
            "src": src,
            "dst": CLIENT if src == SERVER else SERVER,
        }
        for proto, code, src in sequence
    ]
    evidence.verify_negotiation(frames, CLIENT, SERVER, 9)
    frames[-1]["sid"] = 8
    with pytest.raises(LabError, match="IPCP"):
        evidence.verify_negotiation(frames, CLIENT, SERVER, 9)
