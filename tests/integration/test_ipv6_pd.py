"""Opt-in, rootful IPv6CP and delegated-prefix acceptance in owned namespaces."""

import json
import os
import subprocess
import sys
from ipaddress import IPv6Network
from time import monotonic, sleep

import pytest

from automation.aaa import AAA
from automation.ipam.prefix import belongs, lan_subnet
from automation.ipv6_evidence import exchange, ipv6cp_verified, withdrawal_verified
from automation.ipv6_pd import linklocal
from automation.lifecycle import (
    STATE_ROOT,
    docker,
    execute,
    ipv6_context,
    lab_lock,
    load_state,
    validate_access_state,
)
from automation.pppoe import Fixture, poll
from automation.pppoe_evidence import collect
from automation.stage02 import ROOT
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_IPV6_PROFILE")
CAPACITY = os.getenv("ISP_IPV6_CAPACITY") == "1"
pytestmark = pytest.mark.skipif(
    PROFILE is None, reason="requires opt-in isolated dual-stack runtime"
)


def invoke(action, *args):
    return subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action, "--profile", PROFILE, *args],
        cwd=ROOT,
        check=True,
        timeout=300,
    )


@pytest.fixture(scope="module")
def lab():
    assert PROFILE in PROFILES and os.geteuid() == 0
    path = STATE_ROOT / PROFILE
    assert not path.exists(), "refusing to reuse an existing deployment"
    invoke("deploy", "--apply", "--cgnat")
    instance = json.loads((path / "instance.json").read_text())["instance"]
    try:
        for action in ("configure-aaa", "configure-cgnat", "configure-ipv6"):
            invoke(action, "--apply")
        flags = ["--full-fixture"] if PROFILE == "full" else []
        if CAPACITY:
            flags.append("--capacity-fixture")
        invoke("configure-pppoe", "--apply", "--aaa", "--connect-all", *flags)
        with lab_lock(wait=8):
            plan, info = load_state(path, PROFILE)
            assert info["instance"] == instance
            _, rows = validate_access_state(path, plan, info)
            aaa = AAA(path, PROFILE, instance, rows, execute, docker)
            pd = ipv6_context(path, plan, info, rows, aaa)
            fixture = Fixture(path, PROFILE, rows, execute, docker, aaa=aaa)
        poll(lambda: pd.status(fixture)["ready"], "all expected IPv6 subscribers", 60)
        invoke("healthcheck")
        yield pd, fixture
    finally:
        if path.exists():
            invoke("destroy", "--apply", "--instance", instance)


def journal(pd):
    return json.loads(pd.journal(pd.cfg()).read_text())


def live_prefix(pd, subscriber):
    row = journal(pd)["rows"].get(subscriber, {})
    return row if row.get("grant_until", 0) > monotonic() else None


def test_v01_real_ppp_ipv6cp_and_dhcpv6_exchange(lab, tmp_path):
    pd, fixture = lab
    for sub, circuit in fixture.book["subscribers"].items():
        if fixture.aaa.db.subscriber_state(sub) != "active":
            continue
        cpe = circuit["cpe"]
        prior = poll(lambda sub=sub: live_prefix(pd, sub), "initial live PD")
        invoke("pppoe-disconnect", "--apply", "--subscriber", sub)
        with collect(tmp_path / sub, fixture, [(cpe, "wan0")], seconds=55) as packets:
            invoke("pppoe-connect", "--apply", "--subscriber", sub)
            row = poll(lambda sub=sub: live_prefix(pd, sub), "renegotiated IA_PD", 40)
        events = packets[cpe, "wan0"]
        assert prior["duid"] == row["duid"] and prior["class"] != row["class"]
        assert prior["lease_id"] != row["lease_id"] and prior["token"] != row["token"]
        with lab_lock(wait=8):
            before = pd.remote(cpe, "lease.json")
            pd.exec(
                cpe,
                "env",
                "PYTHONPATH=/usr/local/lib/isp-ipv6",
                f"ISP_PD_TOKEN={prior['token']}",
                "python3",
                "-m",
                "automation.pd_client",
                "event",
                "ppp-lab",
                "stopped",
                timeout=4,
            )
            assert pd.remote(cpe, "lease.json") == before
            pd.verify_lease(row)
        (sid,) = {event["sid"] for event in events if event.get("protocol") == "IPv6CP"}
        assert ipv6cp_verified(events, sid)
        assert exchange(events, row["duid"], row["server"], row["prefix"], sid=sid)
        assert pd.installed(row, row["prefix"])
        assert belongs(row["prefix"], pd.plan["pools"][circuit["home"]])


def test_v02_prefix_uniqueness_slaac_and_normal_suspension(lab):
    pd, fixture = lab
    assert pd.status(fixture)["ready"]
    rows = [row for sub in fixture.book["subscribers"] if (row := live_prefix(pd, sub))]
    expected = 2 if PROFILE == "smoke" else 6 if CAPACITY else 5
    assert len(rows) == len({row["prefix"] for row in rows}) == expected
    assert len({row["duid"] for row in rows}) == expected
    if PROFILE == "full":
        assert {row["node"] for row in rows} == {"bng-01", "bng-02"}
        assert bool(live_prefix(pd, "SUB-006")) is CAPACITY
    for row in rows:
        assert tuple(map(str, lan_subnet(row["prefix"]))) == (row["lan"], row["gateway"])
        assert pd.host_ready(row, fixture.book["subscribers"][row["subscriber"]])


def test_v04_actual_renew_rebind_and_process_recovery(lab, tmp_path):
    pd, fixture = lab
    sub = next(iter(fixture.book["subscribers"]))
    circuit = fixture.book["subscribers"][sub]
    cpe = circuit["cpe"]
    # Begin on a newly observed lease with its normal T1/T2 values.
    invoke("pppoe-disconnect", "--apply", "--subscriber", sub)
    invoke("pppoe-connect", "--apply", "--subscriber", sub)
    initial = poll(lambda: live_prefix(pd, sub), "live IA_PD", 50)
    sleep(max(0, initial["observed"] + 48 - monotonic()))
    with collect(tmp_path / "renew", fixture, [(cpe, "wan0")], seconds=40) as events:
        renewal = poll(
            lambda: (row := live_prefix(pd, sub)) and row["observed"] > initial["observed"] and row,
            "new IA_PD deadline from renew",
            32,
        )
    wire = events[cpe, "wan0"]
    (sid,) = {event["sid"] for event in wire if event.get("client_duid") == renewal["duid"]}
    assert exchange(wire, renewal["duid"], renewal["server"], renewal["prefix"], sid=sid, request=5)
    assert renewal["valid_until"] > initial["valid_until"]

    label = "pd-controlled-rebind"
    # A lab-only rule suppresses Renew on this one PPP path. Normal lifetimes are unchanged.
    with lab_lock(wait=8):
        pd.nft(
            cpe,
            'insert rule inet isp_bng_baseline pd_output oifname "ppp-lab" '
            "udp sport 546 udp dport 547 @th,64,8 5 counter drop "
            f'comment "{label}"\n',
        )
    try:
        sleep(max(0, renewal["observed"] + 83 - monotonic()))
        with collect(tmp_path / "rebind", fixture, [(cpe, "wan0")], seconds=48) as events:
            rebound = poll(
                lambda: (row := live_prefix(pd, sub))
                and row["observed"] > renewal["observed"]
                and row,
                "rebind and deadline renewal",
                40,
            )
        wire = events[cpe, "wan0"]
        assert exchange(
            wire, rebound["duid"], rebound["server"], rebound["prefix"], sid=sid, request=6
        )
    finally:
        with lab_lock(wait=8):
            spec = pd.json(
                cpe, "nft", "-j", "-a", "list", "chain", "inet", "isp_bng_baseline", "pd_output"
            )
            (handle,) = (
                item["rule"]["handle"]
                for item in spec["nftables"]
                if item.get("rule", {}).get("comment") == label
            )
            pd.nft(cpe, f"delete rule inet isp_bng_baseline pd_output handle {int(handle)}\n")

    for role in ("radvd", "odhcp6c"):
        pid = pd.process_ready(cpe, role)
        assert pid
        pd.exec(cpe, "kill", "-KILL", str(pid))
        poll(
            lambda role=role, pid=pid: pd.process_ready(cpe, role) not in (None, pid)
            and live_prefix(pd, sub),
            f"{role} automatic recovery",
            40,
        )

    (router,) = linklocal(pd.addr(cpe, circuit["lan"]))
    with collect(
        tmp_path / "withdrawal", fixture, [(cpe, "wan0"), (cpe, circuit["lan"])], seconds=45
    ) as events:
        with lab_lock(wait=8):
            pd.stop(cpe, "odhcp6c", "/usr/local/sbin/odhcp6c")
            assert pd.installed(rebound, rebound["prefix"])
            pd.sync(fixture)
        invoke("pppoe-disconnect", "--apply", "--subscriber", sub)
        poll(
            lambda: not live_prefix(pd, sub) and not pd.installed(rebound, rebound["prefix"]),
            "old BNG route withdrawal",
            25,
        )
    wire = events[cpe, "wan0"]
    releases = {
        packet["xid"]
        for packet in wire
        if packet.get("dhcpv6_type") == 8 and packet.get("client_duid") == rebound["duid"]
    }
    assert releases
    assert not any(
        packet.get("dhcpv6_type") == 7 and packet.get("xid") in releases for packet in wire
    )
    assert any(
        withdrawal_verified(row, str(router), rebound["lan"], rebound["gateway"])
        for row in events[cpe, circuit["lan"]]
    )
    assert not any(
        hop.get("prefix") == str(IPv6Network(rebound["prefix"]))
        for hop in journal(pd)["rows"].values()
    )
