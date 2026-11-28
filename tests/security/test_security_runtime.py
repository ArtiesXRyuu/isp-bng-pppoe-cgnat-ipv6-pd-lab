"""Opt-in legitimate-traffic and service-isolation tests on a fresh lab."""

import json
import os
import subprocess
import sys
from ipaddress import ip_address, ip_network
from uuid import uuid4

import pytest

from automation.lifecycle import (
    STATE_ROOT,
    drop_packets,
    execute,
    load_state,
    owned_containers,
    verify_container,
)
from automation.pppoe import poll
from automation.pppoe_evidence import collect
from automation.session_policy import TABLE, security_status
from automation.stage02 import ROOT
from automation.throughput import owned_bench
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_STAGE09_SECURITY")
pytestmark = pytest.mark.skipif(PROFILE is None, reason="explicit owned Stage 09 security opt-in")


def lifecycle(action, *extra):
    return subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action, "--profile", PROFILE, *extra],
        cwd=ROOT,
        timeout=300,
        check=True,
    )


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    assert os.geteuid() == 0 and PROFILE in PROFILES
    path = STATE_ROOT / PROFILE
    assert not path.exists(), "refusing to modify an existing deployment"
    lifecycle("deploy", "--apply", "--bgp")
    plan, info = load_state(path, PROFILE)
    try:
        for action in ("configure-aaa", "configure-cgnat", "configure-ipv6", "configure-bgp"):
            lifecycle(action, "--apply")
        flags = ("--full-fixture",) if PROFILE == "full" else ()
        lifecycle("configure-pppoe", "--apply", "--aaa", "--connect-all", *flags)
        bench = owned_bench(PROFILE, tmp_path_factory.mktemp("security"))
        yield bench, plan, info
    finally:
        lifecycle("destroy", "--apply", "--instance", info["instance"])


def counter(row, direction):
    evidence = execute(
        row, "nft", "-j", "list", "counter", *TABLE.split(), f"{direction}_management_drop"
    ).stdout
    return next(
        item["counter"]["packets"] for item in json.loads(evidence)["nftables"] if "counter" in item
    )


def test_s01_service_allowlist_denies_unapproved_management_path(lab, tmp_path):
    bench, plan, _ = lab
    host = bench.rows["host-01"]
    address = plan["nodes"]["db-01"]["management_ip"]
    point = ("db-01", "eth0")
    address_from = plan["nodes"]["host-01"]["management_ip"]
    trusted_source = plan["nodes"]["aaa-01"]["management_ip"]
    with collect(tmp_path / "management", bench.fixture, (point,), seconds=12) as trace:
        execute(bench.rows["aaa-01"], "ping", "-4", "-c", "1", "-W", "1", address, timeout=3)
        dropped = counter(host, "output")
        result = execute(
            host,
            "curl",
            "--interface",
            "eth0",
            "--noproxy",
            "*",
            "--max-time",
            "1",
            f"http://{address}:5432/",
            timeout=3,
            check=False,
        )
        assert result.returncode != 0
        assert counter(host, "output") > dropped
    assert any(
        row.get("src_ip") == trusted_source and row.get("dst_ip") == address for row in trace[point]
    )
    assert not any(
        row.get("src_ip") == address_from
        and row.get("dst_ip") == address
        and row.get("ip_protocol") == 6
        for row in trace[point]
    )


def test_s01_ordinary_hosts_cannot_forward_to_another_subscriber(lab, tmp_path):
    bench, _, _ = lab
    source = bench.fixture.book["subscribers"]["SUB-001"]
    other = bench.fixture.book["subscribers"]["SUB-002"]
    route = poll(
        lambda: bench.ipv6.status(bench.fixture)["subscribers"]["SUB-002"].get("lan"),
        "second active subscriber delegation",
        90,
    )
    rows = bench.ipv6.addr(other["host"], bench.ipv6.host_interface(other["host"]))
    ipv6 = next(
        entry["local"]
        for row in rows
        for entry in row["addr_info"]
        if ip_address(entry["local"]) in ip_network(route)
    )
    point = (other["host"], bench.ipv6.host_interface(other["host"]))
    targets = (other["host_ip"], ipv6)
    with collect(tmp_path / "subscriber", bench.fixture, (point,), seconds=12) as trace:
        state = bench.rows[source["cpe"]]
        before = (
            drop_packets(state, "ppp_lan_drop"),
            drop_packets(state, "ipv6_forward_drop"),
        )
        for family, target in zip((4, 6), targets, strict=True):
            sent = bench.fixture.exec(
                source["host"],
                "ping",
                f"-{family}",
                "-c",
                "1",
                "-W",
                "1",
                target,
                check=False,
                timeout=3,
            )
            assert sent.returncode
        assert drop_packets(state, "ppp_lan_drop") > before[0]
        assert drop_packets(state, "ipv6_forward_drop") > before[1]
    assert not any(row.get("dst_ip") in targets for row in trace[point])


def test_s02_normal_dual_stack_delivery_and_session_evidence(lab, tmp_path):
    bench, _, _ = lab

    def service(family):
        address = bench.targets[family]
        endpoint = f"[{address}]" if family == 6 else address
        key = uuid4().hex
        result = execute(
            bench.rows["host-01"],
            "curl",
            "--noproxy",
            "*",
            f"-{family}",
            "--max-time",
            "3",
            "-gfsS",
            f"http://{endpoint}:8080/echo/{key}",
            timeout=4,
            check=False,
        )
        if result.returncode:
            return None
        data = json.loads(result.stdout)
        assert data["id"] == key
        return data

    assert poll(lambda: service(4), "NAT444 HTTP", 90)["remote_ipv4"] == "198.51.100.10"
    data = poll(lambda: service(6), "native IPv6 HTTP", 90)
    assert ip_address(data["remote_ipv6"]) in ip_network("2001:db8:1000::/49")
    assert bench.ipv6.status(bench.fixture)["subscribers"]["SUB-001"]["ipv6_firewall"]
    bench.fixture.verify_policy()
    circuit = bench.fixture.book["subscribers"]["SUB-001"]
    point = (circuit["cpe"], circuit["lan"])
    with collect(tmp_path / "pmtu", bench.fixture, (point,), seconds=12) as trace:
        for size, wanted in ((1444, True), (1445, False)):
            echo = bench.fixture.exec(
                circuit["host"],
                "ping",
                "-6",
                "-M",
                "do",
                "-s",
                str(size),
                "-c",
                "1",
                "-W",
                "1",
                bench.targets[6],
                timeout=3,
                check=False,
            )
            assert (echo.returncode == 0) is wanted
    assert any(item.get("pmtu") == 1492 for item in trace[point])


def test_s05_runtime_privilege_inventory(lab):
    _, plan, info = lab
    path = STATE_ROOT / PROFILE
    rows = owned_containers(plan, info["instance"])
    evidence = security_status(path, plan, info, rows, execute, verify_container)
    assert len(evidence) == len(plan["nodes"])
    assert all(not item["privileged"] and not item["published_ports"] for item in evidence.values())
