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


@pytest.mark.parametrize(
    "override",
    ["set as-path prepend 65002 65002", "set ip next-hop 10.254.0.21"],
)
def test_r02_wrong_peer_attributes_cannot_open_transit(lab, override):
    from automation.cgnat_reconcile import start, stop
    from automation.runtime import LabError

    receiver, sender = "edge-01", "upstream-01"
    peer = "10.254.0.21"
    peer_stat = "show bgp ipv4 unicast neighbors 10.254.0.22"
    advertisement = f"show bgp ipv4 unicast neighbors {peer} advertised-routes"
    prefix = "203.0.113.0/24"
    mode = ("configure terminal", "router bgp 65002", "address-family ipv4 unicast")

    def command(*lines):
        lab.bgp.exec(
            sender,
            "/usr/bin/vtysh",
            "-d",
            "bgpd",
            *(arg for line in lines for arg in ("-c", line)),
            timeout=5,
        )

    def updates():
        return lab.bgp.vty(receiver, peer_stat)["10.254.0.22"]["messageStats"]["updatesRecv"]

    with reserve(lab.path):
        with lab_lock(wait=8):
            stop(lab.info["instance"], "bgp")
        try:
            lab.bgp.fence()
            initial_route = lab.bgp.vty(sender, advertisement)["advertisedRoutes"][prefix]
            initial = updates()
            command(
                "configure terminal",
                "route-map stage08-attribute permit 10",
                "match ip address prefix-list lab-ipv4-out",
                override,
            )
            command(*mode, f"neighbor {peer} route-map stage08-attribute out")
            command(f"clear bgp {peer} soft out")
            poll(lambda: updates() > initial, "owned peer processed changed attributes", 12)
            observed = lab.bgp.vty(sender, advertisement)["advertisedRoutes"][prefix]
            if override.startswith("set as-path"):
                assert observed["path"] != initial_route["path"]
            else:
                assert observed["nextHop"] == "10.254.0.21"
            with pytest.raises(LabError):
                lab.bgp.reconcile()
            assert not service(lab, 4)
        finally:
            command(*mode, f"neighbor {peer} route-map lab-ipv4-out out")
            command("configure terminal", "no route-map stage08-attribute")
            command(f"clear bgp {peer} soft out")
            with lab_lock(wait=8):
                start(PROFILE, lab.info["instance"], "bgp")
        poll(lambda: lab.bgp.status()["ready"] and reachability(lab), "restored owned path", 30)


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


def test_r02_shadowing_and_policy_rules_close_effective_path(lab):
    from automation.cgnat_reconcile import start, stop
    from automation.runtime import LabError

    node, prefix = "edge-01", "203.0.113.10/32"
    with reserve(lab.path):
        with lab_lock(wait=8):
            stop(lab.info["instance"], "bgp")
        try:
            # Preserve the learned /24 while an unauthorized /32 shadows it.
            for extra in ((), ("table", "203")):
                lab.bgp.exec(
                    node,
                    "ip",
                    "-4",
                    "route",
                    "add",
                    "blackhole",
                    prefix,
                    "proto",
                    "198",
                    *extra,
                    timeout=3,
                )
                rule = bool(extra)
                try:
                    if rule:
                        lab.bgp.exec(
                            node,
                            "ip",
                            "-4",
                            "rule",
                            "add",
                            "pref",
                            "123",
                            "from",
                            "198.51.100.10/32",
                            "table",
                            "203",
                            timeout=3,
                        )
                    with pytest.raises(LabError):
                        lab.bgp.reconcile()
                    assert not service(lab, 4)
                finally:
                    if rule:
                        lab.bgp.exec(node, "ip", "-4", "rule", "del", "pref", "123", timeout=3)
                    lab.bgp.exec(
                        node,
                        "ip",
                        "-4",
                        "route",
                        "del",
                        "blackhole",
                        prefix,
                        "proto",
                        "198",
                        *extra,
                        timeout=3,
                    )
                lab.bgp.reconcile()
                assert reachability(lab)
        finally:
            with lab_lock(wait=8):
                start(PROFILE, lab.info["instance"], "bgp")


def test_r03_partial_transit_update_rolls_back_actual_sets(lab, monkeypatch):
    from automation.cgnat_reconcile import start, stop
    from automation.runtime import LabError

    original = lab.bgp.nft

    def nft(node, script, **options):
        if node == "upstream-01" and "add element" in script:
            raise LabError("controlled second-node write failure")
        return original(node, script, **options)

    with reserve(lab.path):
        with lab_lock(wait=8):
            stop(lab.info["instance"], "bgp")
        try:
            with monkeypatch.context() as patch:
                patch.setattr(lab.bgp, "nft", nft)
                with pytest.raises(LabError, match="second-node"):
                    lab.bgp.fence(renew=True)
                for node in lab.bgp.routers:
                    sets = [
                        item["set"]
                        for item in lab.bgp.guard_state(node)["nftables"]
                        if "set" in item
                    ]
                    assert len(sets) == 1 and not sets[0].get("elem")
                assert not service(lab, 4) and not service(lab, 6)
            lab.bgp.reconcile()
            assert reachability(lab)
        finally:
            with lab_lock(wait=8):
                start(PROFILE, lab.info["instance"], "bgp")


def test_r03_verified_daemon_failure_leaves_owned_stale_fib_fenced(lab):
    from automation.cgnat_reconcile import stop
    from automation.runtime import LabError

    # Run last. The module fixture destroys and releases its own topology.
    bgp, node = lab.bgp, "edge-01"
    with reserve(lab.path):
        with lab_lock(wait=8):
            stop(lab.info["instance"], "bgp")
            pid, start_time = bgp.daemon_identity(node, "bgpd")
            assert [pid, start_time] == bgp.state()["daemons"][node]["bgpd"]
            bgp.exec(node, "kill", "-TERM", str(pid), timeout=3)
        # A stale alternate route is insufficient to open the provider fence.
        bgp.exec(
            node,
            "ip",
            "-4",
            "route",
            "add",
            "203.0.113.10/32",
            "via",
            "10.254.0.22",
            "dev",
            "up0",
            "proto",
            "198",
            timeout=3,
        )
        try:
            with pytest.raises(LabError):
                bgp.reconcile()
            assert not service(lab, 4) and not service(lab, 6)
        finally:
            bgp.exec(
                node,
                "ip",
                "-4",
                "route",
                "del",
                "203.0.113.10/32",
                "via",
                "10.254.0.22",
                "dev",
                "up0",
                "proto",
                "198",
                timeout=3,
            )
