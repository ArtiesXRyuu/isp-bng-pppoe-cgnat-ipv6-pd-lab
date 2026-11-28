"""Opt-in R01–R03 evidence in a fresh, owned Stage 08 topology."""

import json
import os
import subprocess
import sys
from ipaddress import IPv4Interface, IPv6Address, IPv6Network, ip_network
from uuid import uuid4

import pytest

from automation.lifecycle import STATE_ROOT, lab_lock
from automation.pppoe import poll
from automation.stage02 import ROOT
from automation.throughput import owned_bench, reserve
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_BGP_PROFILE")
pytestmark = pytest.mark.skipif(PROFILE is None, reason="explicit owned Stage 08 opt-in required")


def lifecycle(action, *extra):
    return subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action, "--profile", PROFILE, *extra],
        cwd=ROOT,
        check=True,
        timeout=300,
    )


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    assert PROFILE in PROFILES and os.geteuid() == 0
    path = STATE_ROOT / PROFILE
    assert not path.exists(), "refusing to modify an existing deployment"
    lifecycle("deploy", "--apply", "--bgp")
    instance = json.loads((path / "instance.json").read_text())["instance"]
    try:
        for action in ("configure-aaa", "configure-cgnat", "configure-ipv6", "configure-bgp"):
            lifecycle(action, "--apply")
        full = ("--full-fixture",) if PROFILE == "full" else ()
        lifecycle("configure-pppoe", "--apply", "--aaa", "--connect-all", *full)
        with lab_lock(wait=8):
            bench = owned_bench(PROFILE, tmp_path_factory.mktemp("stage08"))
        poll(lambda: reachability(bench), "native IPv6 and NAT444 readiness", 90)
        yield bench
    finally:
        lifecycle("destroy", "--apply", "--instance", instance)


def host(bench):
    return next(
        circuit["host"]
        for sub, circuit in bench.fixture.book["subscribers"].items()
        if bench.aaa.db.subscriber_state(sub) == "active"
    )


def service(bench, family):
    address = bench.targets[family]
    target = f"[{address}]" if family == 6 else address
    token = uuid4().hex
    result = bench.execute(
        bench.rows[host(bench)],
        "curl",
        "--noproxy",
        "*",
        f"-{family}",
        "-gfsS",
        "--max-time",
        "3",
        f"http://{target}:8080/echo/{token}",
        check=False,
        timeout=4,
    )
    if result.returncode:
        return None
    evidence = json.loads(result.stdout)
    assert evidence["id"] == token
    return evidence


def reachability(bench):
    return bool(service(bench, 4) and service(bench, 6))


def test_r01_live_bgp_ribs_fibs_and_owned_host_forwarding(lab):
    state = lab.bgp.status()
    assert state["ready"], state
    v4, v6 = service(lab, 4), service(lab, 6)
    assert v4["remote_ipv4"] in {"198.51.100.10", "198.51.100.11"}
    assert IPv6Address(v6["remote_ipv6"]) in IPv6Network("2001:db8:1000::/48")
    assert (
        lab.execute(
            lab.rows["cgn-01"],
            "cat",
            "/proc/sys/net/ipv6/conf/all/forwarding",
            timeout=3,
        ).stdout.strip()
        == "0"
    )
    lab.fixture.verify_policy()


def test_r02_actual_origin_and_rejection(lab):
    from automation.cgnat_reconcile import start, stop
    from automation.ipam.validate import load_inventory
    from automation.topology import make_plan

    inventory = load_inventory(lab.path / "inventory.json")
    plan = make_plan(PROFILE, inventory)
    host_link = next(link for link in plan["links"] if link["kind"] == "subscriber-lan")

    lan = next(
        str(IPv4Interface(item).network)
        for end in host_link["endpoints"]
        for item in end["addresses"]
        if ":" not in item
    )
    prefixes = {
        4: [
            plan["management"],
            "100.64.0.0/10",
            lan,
            "0.0.0.0/0",
            "10.254.0.20/30",
            "203.0.113.10/32",
        ],
        6: ["2001:db8:2000::/48", "2001:db8:dead:1::10/128", "::/0"],
    }
    with reserve(lab.path):
        with lab_lock(wait=8):
            stop(lab.info["instance"], "bgp")
        try:
            observed = lab.bgp.leak_fixture(prefixes)
            assert set(observed["ipv4"]) == set(prefixes[4])
            assert set(observed["ipv6"]) == set(prefixes[6])
        finally:
            with lab_lock(wait=8):
                start(PROFILE, lab.info["instance"], "bgp")


def test_r03_link_withdrawal_and_actual_recovery(lab):
    from automation.cgnat_reconcile import start, stop
    from automation.ipam.validate import load_inventory
    from automation.lifecycle import drop_packets
    from automation.topology import make_plan

    plan = make_plan(PROFILE, load_inventory(lab.path / "inventory.json"))

    def disconnected():
        # The direct owned veth is down and both FIB families already withdrew.
        assert not service(lab, 4) and not service(lab, 6)
        before = drop_packets(lab.rows[host(lab)], "mgmt4_drop")
        result = lab.execute(
            lab.rows[host(lab)],
            "ping",
            "-I",
            "eth0",
            "-c",
            "1",
            "-W",
            "1",
            str(next(ip_network(plan["management"]).hosts())),
            timeout=3,
            check=False,
        )
        assert result.returncode and drop_packets(lab.rows[host(lab)], "mgmt4_drop") > before
        subscribers = list(lab.fixture.book["subscribers"].values())
        first = next(row for row in subscribers if row["host"] == host(lab))
        other = next(row for row in subscribers if row != first)
        count = drop_packets(lab.rows[first["cpe"]], "ppp_lan_drop")
        denied = lab.execute(
            lab.rows[host(lab)],
            "ping",
            "-4",
            "-c",
            "1",
            "-W",
            "1",
            other["host_ip"],
            timeout=3,
            check=False,
        )
        assert denied.returncode
        assert drop_packets(lab.rows[first["cpe"]], "ppp_lan_drop") > count
        return True

    with reserve(lab.path):
        with lab_lock(wait=8):
            stop(lab.info["instance"], "bgp")
        try:
            times = lab.bgp.flap(disconnected, lambda: reachability(lab))
        finally:
            with lab_lock(wait=8):
                start(PROFILE, lab.info["instance"], "bgp")
    assert 0 < times["withdrawal_seconds"] < 30
    assert 0 < times["recovery_seconds"] < 45
    print(json.dumps(times))
