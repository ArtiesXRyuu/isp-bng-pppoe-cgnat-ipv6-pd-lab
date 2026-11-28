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
from automation.render_radius import aaa_plan
from automation.runtime import LabError
from automation.stage02 import ROOT
from automation.subscriber_manager.database import seed_sql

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
        assert "127.0.0.1:2001" in cfg
        assert "\n[radius]\n" in cfg and "chap-secrets" not in cfg
        assert "@INSTANCE_RADIUS@" in cfg and "@INSTANCE_DAE@" in cfg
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
    full = aaa_plan("full", inventory)
    statuses = {name: status for name, status, _ in full["subscribers"]}
    assert statuses["SUB-006"] == "suspended"
    assert statuses["SUB-007"] == "suspended"
    assert "UNKNOWN-FIXTURE" not in statuses
    assert len(full["circuits"]) == 6
    assert {row[0] for row in full["circuits"]} == {f"SUB-{i:03}" for i in range(1, 7)}
    first, second = seed_sql(full), seed_sql(full)
    assert first != second
    assert "ON CONFLICT DO NOTHING" in first and "DELETE FROM radacct" not in first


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
        aaa=False,
        full_fixture=False,
        capacity_fixture=False,
        pap_test=False,
        pool_test=False,
    )
    with pytest.raises(LabError, match="--aaa"):
        pppoe.authorize("smoke", args)
    args.local_auth = True
    with pytest.raises(LabError, match="removed"):
        pppoe.authorize("smoke", args)
    args.local_auth = False
    args.aaa = True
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


@pytest.fixture
def session_hook(tmp_path, monkeypatch):
    root = tmp_path / "run"
    root.mkdir()
    (root / "network").write_text("192.168.1.10 100.64.0.1 100.64.0.10 100.64.0.119\n")
    (root / "generation").write_text("new-generation\n")
    log, commands = tmp_path / "commands", tmp_path / "bin"
    commands.mkdir()
    for name in ("nft", "conntrack", "ip"):
        path = commands / name
        script = f'#!/bin/sh\nprintf "%s %s\\n" {name} "$*" >> "$HOOK_LOG"\n'
        extras = {
            "nft": (
                'input=$(cat)\nprintf "%s\\n" "$input" >> "$HOOK_LOG"\n'
                'case "$input" in add*) [ "${FAIL_ADD:-0}" = 0 ];; '
                'flush*) [ "${FAIL_FLUSH:-0}" = 0 ];; esac\n'
            ),
            "conntrack": (
                'case "${CONNTRACK:-ok}" in empty) '
                'echo "conntrack: 0 flow entries have been deleted." >&2; exit 1;; '
                'failed) echo "conntrack: Permission denied" >&2; exit 1;; esac\n'
            ),
            "ip": (
                'case "$*" in "-o link show dev ppp-lab") '
                'printf "%s: ppp-lab: <UP>\\n" "${IFINDEX:-11}";; '
                '"-4 -o addr show dev ppp-lab scope global up") '
                '[ "${LIVE:-0}" != 1 ] || '
                'echo "11: ppp-lab inet 100.64.0.10 peer 100.64.0.1/32 scope global";; esac\n'
            ),
        }
        path.write_text(script + extras[name])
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

    def run(event, generation="new-generation", *, check=True):
        args = (
            []
            if event == "cleanup"
            else ["ppp-lab", "wan0", "0", "100.64.0.10", "100.64.0.1", generation]
        )
        return subprocess.run(["sh", hook, event, *args], check=check, timeout=5).returncode

    return run, root, log


def test_up_down_hooks_ignore_stale_events(session_hook):
    run, root, log = session_hook
    run("up", "new-generation")
    before = log.read_text()
    run("up", "new-generation")
    run("down", "old-generation")
    assert log.read_text().startswith(before) and "flush set" not in log.read_text()[len(before) :]
    assert (root / "session").exists()
    run("down", "new-generation")
    assert not (root / "session").exists()
    assert (
        "conntrack -D -f ipv4 -s 192.168.1.10 -d 100.64.0.1 --reply-dst 100.64.0.10"
        in log.read_text()
    )


def test_same_pid_and_address_reconnect_uses_new_ifindex(session_hook, monkeypatch):
    run, root, log = session_hook
    run("up")
    monkeypatch.setenv("IFINDEX", "12")
    run("up")
    assert (root / "session").read_text().endswith(" 12\n")
    assert log.read_text().count("conntrack -D") == 1
    monkeypatch.setenv("LIVE", "1")
    run("down")
    assert (root / "ready").exists()
    monkeypatch.setenv("LIVE", "0")
    run("down")
    run("down")
    assert not (root / "session").exists()
    assert log.read_text().count("conntrack -D") == 2


@pytest.mark.parametrize("condition", ["FAIL_ADD", "FAIL_FLUSH", "CONNTRACK"])
def test_hook_failure_is_visible_and_retryable(session_hook, monkeypatch, condition):
    run, root, log = session_hook
    if condition != "FAIL_ADD":
        run("up")
    monkeypatch.setenv(condition, "failed" if condition == "CONNTRACK" else "1")
    assert run("up" if condition == "FAIL_ADD" else "cleanup", check=False) == 1
    if condition == "FAIL_FLUSH":
        assert "ip link set dev ppp-lab down" in log.read_text()
    else:
        assert not (root / "ready").exists()
    if condition == "CONNTRACK":
        assert (root / "session").exists()
    monkeypatch.delenv(condition)
    run("cleanup")
    assert not (root / "session").exists()
    run("up")
    assert (root / "ready").exists()


def test_conntrack_zero_matches_is_clean(session_hook, monkeypatch):
    run, root, _ = session_hook
    run("up")
    monkeypatch.setenv("CONNTRACK", "empty")
    run("cleanup")
    assert not (root / "session").exists()


def test_supervisor_rejects_unowned_pid_record(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    program = tmp_path / "supervise"
    program.write_text(
        (ROOT / "images/pppoe/supervise").read_text().replace("root=/run/isp-pppoe", f"root={root}")
    )
    (root / "child").write_text("1 1 1 1\n")
    assert subprocess.run(["sh", program, "status"], check=False, timeout=2).returncode == 1


def test_parser_redacts_auth_payload():
    eth = bytes.fromhex((CLIENT + SERVER).replace(":", "")) + b"\x88\x64"
    value = b"fixture-data-123"
    auth = control(0xC223, 2, 1, bytes([len(value)]) + value + b"lab")
    report = evidence.normalize(1, eth + struct.pack("!BBHH", 0x11, 0, 11, len(auth)) + auth)
    assert report["protocol"] == "CHAP" and report["code"] == 2 and report["sid"] == 11
    assert "fixture-data" not in json.dumps(report)


@pytest.fixture
def discovery_frames():
    return [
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


def test_discovery_rejects_missing_pads_and_wrong_ac(discovery_frames):
    items = discovery_frames
    assert evidence.verify_discovery(items, CLIENT, "isp-bng-01") == ("abcd", SERVER, 8)
    with pytest.raises(LabError, match="missing ordered"):
        evidence.verify_discovery(items[:-1], CLIENT, "isp-bng-01")
    with pytest.raises(LabError, match="unexpected Access"):
        evidence.verify_discovery(items, CLIENT, "isp-bng-02")


def test_acceptance_never_marks_pass_after_daemon_failure(tmp_path, monkeypatch, smoke):
    fixture = SimpleNamespace(
        book=smoke,
        state=lambda: {"capacity": False, "pap": False, "pool_test": False},
        aaa=SimpleNamespace(db=SimpleNamespace(subscriber_state=lambda _: "active")),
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

    state = tmp_path / "aaa.json"
    state.write_text('{"pap": false}')
    aaa = SimpleNamespace(
        state=state,
        status=lambda: {"ready": True},
        set_capacity=lambda _: None,
        bng_material=lambda _: ("ephemeral-radius", "ephemeral-dae"),
    )
    fixture = pppoe.Fixture(tmp_path, "smoke", {"bng-01": {"Id": "owned"}}, execute, None, aaa=aaa)
    monkeypatch.setattr(fixture, "probe", lambda: None)

    def unavailable(*args):
        raise LabError("daemon startup failed")

    monkeypatch.setattr(fixture, "start", unavailable)
    args = SimpleNamespace(
        aaa=True,
        local_auth=False,
        full_fixture=False,
        capacity_fixture=False,
        pap_test=False,
        pool_test=False,
    )
    with pytest.raises(LabError, match="daemon startup failed"):
        fixture.setup(args)
    assert json.loads(fixture.meta.read_text()) == {"phase": "pending"}
    assert ("owned", (pppoe.HELPER, "stop"), False) in calls
    assert all(identity == "owned" for identity, _, _ in calls)


def control(protocol, code, identifier, payload=b""):
    return struct.pack("!HBBH", protocol, code, identifier, 4 + len(payload)) + payload


@pytest.fixture
def negotiation_frames():
    mru = bytes.fromhex("010405d4")
    chap = bytes.fromhex("0305c22305")
    local = bytes.fromhex("03066440000a")
    peer = bytes.fromhex("030664400001")
    requests = [
        (0xC021, 1, 7, SERVER, mru + chap),
        (0xC021, 1, 8, CLIENT, mru),
        (0xC021, 2, 7, CLIENT, mru + chap),
        (0xC021, 2, 8, SERVER, mru),
        (0xC223, 1, 9, SERVER, b"\x04testAC"),
        (0xC223, 2, 9, CLIENT, b"\x10" + b"A" * 16 + b"lab"),
        (0xC223, 3, 9, SERVER, b"fixture-only"),
        (0x8021, 1, 10, CLIENT, local),
        (0x8021, 1, 11, SERVER, peer),
        (0x8021, 2, 10, SERVER, local),
        (0x8021, 2, 11, CLIENT, peer),
    ]
    return [
        {
            **evidence.ppp(control(proto, code, identifier, payload)),
            "sid": 9,
            "src": src,
            "dst": CLIENT if src == SERVER else SERVER,
        }
        for proto, code, identifier, src, payload in requests
    ]


def test_negotiation_requires_complete_context_and_mru(negotiation_frames):
    pair = ("100.64.0.10", "100.64.0.1")
    assert evidence.verify_negotiation(negotiation_frames, CLIENT, SERVER, 9, pair) == pair
    negotiation_frames[-1]["sid"] = 8
    with pytest.raises(LabError, match="IPCP"):
        evidence.verify_negotiation(negotiation_frames, CLIENT, SERVER, 9)


@pytest.mark.parametrize(
    ("index", "change", "message"),
    [
        (2, {"identifier": 45}, "LCP Configure-Ack"),
        (2, {"options": "changed"}, "LCP Configure-Ack"),
        (3, {"mru": 1500}, "LCP MRU"),
        (2, {"auth": [0xC223, 0x80]}, "authentication option"),
        (5, {"identifier": 45}, "CHAP response identifier"),
        (4, {"src": CLIENT, "dst": SERVER}, "challenge direction"),
        (6, {"src": CLIENT, "dst": SERVER}, "incorrect direction"),
        (8, {"identifier": 45}, "IPCP Configure-Ack"),
        (10, {"options": "changed"}, "IPCP Configure-Ack"),
        (10, {"address": "0.0.0.0"}, "invalid IPCP"),
    ],
)
def test_negotiation_rejects_conflicting_evidence(negotiation_frames, index, change, message):
    negotiation_frames[index].update(change)
    with pytest.raises(LabError, match=message):
        evidence.verify_negotiation(negotiation_frames, CLIENT, SERVER, 9)


def test_mixed_auth_attempt_cannot_reuse_response(negotiation_frames):
    frames = (
        negotiation_frames[:6]
        + [{**negotiation_frames[4], "identifier": 10}, negotiation_frames[6]]
        + negotiation_frames[7:]
    )
    with pytest.raises(LabError, match="unmatched CHAP result"):
        evidence.verify_negotiation(frames, CLIENT, SERVER, 9)


def test_ipcp_agrees_with_runtime_allocation(negotiation_frames):
    with pytest.raises(LabError, match="wire addresses disagree"):
        evidence.verify_negotiation(
            negotiation_frames, CLIENT, SERVER, 9, ("100.64.0.11", "100.64.0.1")
        )


@pytest.mark.parametrize("code", [3, 4])
def test_negative_configuration_requires_new_request(negotiation_frames, code):
    first = negotiation_frames[7]
    first_ack = negotiation_frames[9]
    alternative = {**first, "identifier": 41, "options": "alternative"}
    options = bytes.fromhex("03066440000b") if code == 3 else bytes.fromhex("03066440000a")
    negative = {**first_ack, **evidence.ppp(control(0x8021, code, 10, options))}
    frames = negotiation_frames[:7] + [
        first,
        negative,
        alternative,
        negotiation_frames[8],
        {**first_ack, "identifier": 41, "options": "alternative"},
        negotiation_frames[10],
    ]
    evidence.verify_negotiation(frames, CLIENT, SERVER, 9)
    frames.remove(alternative)
    with pytest.raises(LabError, match="IPCP Configure-Ack"):
        evidence.verify_negotiation(frames, CLIENT, SERVER, 9)


def test_reject_cannot_change_request_option_bytes(negotiation_frames):
    frames = negotiation_frames[:8]
    frame = {
        **negotiation_frames[9],
        **evidence.ppp(control(0x8021, 4, 10, bytes.fromhex("03066440000b"))),
    }
    with pytest.raises(LabError, match="Configure-Reject options"):
        evidence.verify_negotiation([*frames, frame], CLIENT, SERVER, 9)


@pytest.mark.parametrize(
    ("packet", "error"),
    [
        (bytes.fromhex("c0210104"), "truncated"),
        (bytes.fromhex("c0210104000a010405d4"), "control length"),
        (bytes.fromhex("c02101040002010405d4"), "control length"),
        (control(0xC021, 1, 1, bytes.fromhex("0100")), "option length"),
        (control(0xC021, 1, 1, bytes.fromhex("010305")), "LCP MRU"),
        (control(0x8021, 1, 1, bytes.fromhex("0305644000")), "IPCP address"),
        (control(0xC223, 2, 1, b"\x12testAC"), "CHAP value length"),
        (control(0xC223, 2, 1, b"\x03testAC"), "CHAP-MD5 response"),
        (control(0xC023, 1, 1, b"\x03abc\x05test"), "PAP password"),
    ],
)
def test_ppp_rejects_malformed_packets(packet, error):
    with pytest.raises(LabError, match=error):
        evidence.ppp(packet)


@pytest.mark.parametrize(
    ("index", "change"),
    [
        (0, {"dst": SERVER}),
        (0, {"sid": 8}),
        (1, {"src": "ff:ff:ff:ff:ff:ff"}),
        (1, {"sid": 8}),
        (2, {"dst": CLIENT}),
        (2, {"cookie": "other-cookie"}),
        (3, {"sid": 0xFFFF}),
        (3, {"host_uniq": "later"}),
    ],
)
def test_invalid_rfc2516_discovery(discovery_frames, index, change):
    discovery_frames[index].update(change)
    with pytest.raises(LabError):
        evidence.verify_discovery(discovery_frames, CLIENT, "isp-bng-01", "abcd", SERVER)


def test_discovery_validates_retries_and_rejects_spliced_attempts(discovery_frames):
    padi, pado, padr, pads = discovery_frames
    verify = evidence.verify_discovery
    assert (
        verify(
            [padi, padi, pado, pado, padr, padr, pads, pads], CLIENT, "isp-bng-01", "abcd", SERVER
        )[2]
        == 8
    )
    with pytest.raises(LabError, match="missing ordered PADR"):
        verify([padi, pado, padr, padi, pado, pads], CLIENT, "isp-bng-01", "abcd", SERVER)
    with pytest.raises(LabError, match="conflicting PADS"):
        verify([*discovery_frames, {**pads, "sid": 9}], CLIENT, "isp-bng-01", "abcd", SERVER)


def test_cannot_use_same_sid_after_another_discovery_attempt(discovery_frames, negotiation_frames):
    break_marker = {**discovery_frames[0], "host_uniq": "next"}
    frames = discovery_frames + negotiation_frames[:7] + [break_marker] + negotiation_frames[7:]
    matching = evidence.after_pads(frames, ("abcd", SERVER, 8))
    assert matching == negotiation_frames[:7]


@pytest.mark.parametrize("mutation", ["mss", "value", "interface", "rule-order", "hook", "policy"])
def test_firewall_check_detects_direction_scope_or_hook_mutation(smoke, mutation):
    circuit = smoke["subscribers"]["SUB-001"]
    table, chain = "isp_bng_baseline", "ppp_forward"
    wanted = pppoe.policy_rules(pppoe.cpe_rules(circuit), "inet", table, chain)
    actual = list(wanted)
    metadata = {"family": "inet", "table": table, "name": chain}
    if mutation == "mss":
        del actual[1]
    elif mutation == "value":
        actual[1] = actual[1].replace("> 1452", "> 1400")
    elif mutation == "interface":
        actual[1] = actual[1].replace('iifname "ppp-lab"', 'iifname "eth0"')
    elif mutation == "rule-order":
        actual[0], actual[1] = actual[1], actual[0]
    elif mutation == "hook":
        metadata["hook"] = "postrouting"
    else:
        metadata["policy"] = "accept"

    def show(_node, _nft, option, *_):
        data = (
            json.dumps({"nftables": [{"chain": metadata}]}) if option == "-j" else "\n".join(actual)
        )
        return SimpleNamespace(stdout=data)

    fixture = SimpleNamespace(exec=show)
    with pytest.raises(LabError, match="policy"):
        pppoe.Fixture.policy_chain(fixture, circuit["cpe"], "inet", table, chain, None, wanted)


def test_status_keeps_other_bng_and_checks_expected_clients(smoke):
    book = deepcopy(smoke)
    book["bngs"]["bng-02"] = {}
    session = {"subscriber": "SUB-001", "local": "100.64.0.10"}
    fixture = SimpleNamespace(
        book=book,
        state=lambda: {"capacity": False},
        aaa=SimpleNamespace(db=SimpleNamespace(subscriber_state=lambda _: "active")),
        listeners_ready=lambda node: node == "bng-01",
        sessions=lambda bngs: [session] if bngs == ("bng-01",) else [],
        started=lambda node: node == "cpe-01",
        disconnected=lambda sub: sub == "SUB-002",
        exec=lambda *_, **__: SimpleNamespace(stdout="expect-up\n", returncode=1),
    )
    result = pppoe.Fixture.status(fixture)
    assert result["bngs"] == {"bng-01": "ready", "bng-02": "unavailable"}
    assert result["sessions"] == [session]
    assert result["clients"]["SUB-001"]["ready"]
    assert not result["clients"]["SUB-002"]["ready"]
