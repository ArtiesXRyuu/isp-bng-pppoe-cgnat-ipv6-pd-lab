"""Opt-in Stage 06 capture, attribution, and bounded allocation checks."""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from time import sleep
from uuid import uuid4

import pytest

from automation.aaa import AAA
from automation.lifecycle import (
    STATE_ROOT,
    cgnat_context,
    docker,
    drop_packets,
    execute,
    lab_lock,
    load_state,
    validate_access_state,
)
from automation.nat_events import parse
from automation.nat_trace import INCOMPLETE, lookup, trace, utc_timestamp
from automation.pppoe import Fixture, poll
from automation.pppoe_evidence import collect
from automation.stage02 import ROOT
from automation.topology import PROFILES

PROFILE = os.getenv("ISP_CGNAT_PROFILE")
EXHAUSTION = os.getenv("ISP_CGNAT_EXHAUSTION") == "1"
pytestmark = pytest.mark.skipif(PROFILE is None, reason="requires explicit NAT444 fixture approval")
ECHO_CLIENT = """
import json, socket, sys
from urllib.request import urlopen
address, port, protocol, correlation = sys.argv[1:]
if protocol == "tcp":
    with urlopen(f"http://{address}:{port}/echo/{correlation}", timeout=2) as response:
        print(response.read().decode())
else:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((address, int(port)))
        client.send(correlation.encode().ljust(256))
        print(client.recv(512).decode())
"""
EXHAUST_CLIENT = r"""
import json, socket, sys
address, port, size, protocol = sys.argv[1:]
target = (address, int(port))
external, clients = [], []
kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
try:
    for n in range(int(size) + 1):
        client = socket.socket(socket.AF_INET, kind)
        clients.append(client)
        client.settimeout(1)
        try:
            client.connect(target)
            if protocol == "udp":
                client.send(f"port-{n}".encode().ljust(256))
                data = client.recv(512)
            else:
                client.sendall(f"GET /echo/port-{n} HTTP/1.0\r\nHost: lab\r\n\r\n".encode())
                with client.makefile("rb") as stream:
                    data = stream.read(1024).split(b"\r\n\r\n", 1)[1]
            external.append(json.loads(data)["remote_port"])
        except TimeoutError:
            external.append(None)
    print(json.dumps(external))
finally:
    for client in clients:
        client.close()
"""


def invoke(action, *options):
    subprocess.run(
        [sys.executable, "-m", "automation.lifecycle", action, "--profile", PROFILE, *options],
        check=True,
        cwd=ROOT,
        timeout=1200,
    )


@pytest.fixture(scope="module")
def deployment():
    assert PROFILE in PROFILES and os.geteuid() == 0, "requires an authorized rootful lab"
    path = STATE_ROOT / PROFILE
    assert not path.exists(), "refusing to reuse an existing lab"
    invoke("deploy", "--apply", "--cgnat")
    instance = json.loads((path / "instance.json").read_text())["instance"]
    try:
        invoke("configure-aaa", "--apply")
        invoke("configure-cgnat", "--apply")
        flags = ["--full-fixture"] if PROFILE == "full" else []
        if os.getenv("ISP_CGNAT_CAPACITY") == "1":
            flags.append("--capacity-fixture")
        invoke("configure-pppoe", "--apply", "--aaa", "--connect-all", *flags)
        invoke("healthcheck")
        yield path, instance
    finally:
        if path.exists():
            invoke("destroy", "--apply", "--instance", instance)


@pytest.fixture
def lab(deployment):
    path, instance = deployment
    with lab_lock():
        plan, info = load_state(path, PROFILE)
        assert info["instance"] == instance
        _, rows = validate_access_state(path, plan, info)
        aaa = AAA(path, PROFILE, instance, rows, execute, docker)
        cgn = cgnat_context(path, plan, info, rows, aaa).configured()
        fixture = Fixture(path, PROFILE, rows, execute, docker, aaa=aaa, cgnat=cgn)
        yield cgn, fixture


def echo(cgn, fixture, host, protocol):
    service = cgn.plan["services"]["http" if protocol == "tcp" else "udp"]
    correlation = uuid4().hex
    result = json.loads(
        fixture.exec(
            host,
            "python3",
            "-c",
            ECHO_CLIENT,
            cgn.plan["simulation"],
            str(service),
            protocol,
            correlation,
        ).stdout
    )
    assert result["id"] == correlation and result["server_ipv4"] == cgn.plan["simulation"]
    assert result["protocol"] == protocol and utc_timestamp(result["utc"])
    return result


def snapshot(cgn):
    output = cgn.exec("cgn-01", "conntrack", "-L", "-f", "ipv4", "-o", "extended,id").stdout
    return [row for line in output.splitlines() if (row := parse(line, snapshot=True))]


def joined(rows, inside, echo_result):
    return any(
        (row["inside_ipv4"], row["external_ipv4"], row["external_port"], row["protocol"])
        == (inside, echo_result["remote_ipv4"], echo_result["remote_port"], echo_result["protocol"])
        for row in rows
    )


@pytest.mark.skipif(EXHAUSTION, reason="separate bounded exhaustion deployment")
def test_n01_n02_n03(lab, tmp_path):
    cgn, fixture = lab
    simulated = cgn.plan["simulation"]
    sessions = fixture.sessions()
    expected = 2 if PROFILE == "smoke" else 6 if os.getenv("ISP_CGNAT_CAPACITY") == "1" else 5
    assert len(sessions) == expected
    observations = {}
    for session in sessions:
        sub, inside = session["subscriber"], session["local"]
        circuit = fixture.book["subscribers"][sub]
        lan, wan = (circuit["cpe"], circuit["lan"]), (circuit["cpe"], circuit["wan"])
        ingress, egress = (
            ("cgn-01", cgn.mapping.forward(inside, "tcp").ingress),
            ("cgn-01", "edge0"),
        )
        with collect(tmp_path / sub, fixture, [lan, wan, ingress, egress], seconds=20) as packets:
            observations[sub] = []
            for protocol in ("tcp", "udp"):
                found = echo(cgn, fixture, circuit["host"], protocol)
                allocation = cgn.mapping.forward(inside, protocol)
                assert found["remote_ipv4"] == allocation.external_ipv4
                assert (
                    cgn.mapping.reverse(found["remote_ipv4"], found["remote_port"], protocol)
                    == allocation
                )
                observations[sub].append(found)
            assert all(joined(snapshot(cgn), inside, found) for found in observations[sub])
            fixture.exec(
                circuit["host"],
                "ping",
                "-4",
                "-e",
                "12345",
                "-M",
                "do",
                "-s",
                "1464",
                "-c",
                "1",
                "-W",
                "2",
                simulated,
            )
            failed = fixture.exec(
                circuit["host"],
                "ping",
                "-4",
                "-M",
                "do",
                "-s",
                "1465",
                "-c",
                "1",
                "-W",
                "2",
                simulated,
                check=False,
            )
            assert failed.returncode and "mtu" in (failed.stdout + failed.stderr).lower()
        external = observations[sub][0]["remote_ipv4"]
        for point, source in (
            (lan, circuit["host_ip"]),
            (wan, inside),
            (ingress, inside),
            (egress, external),
        ):
            outgoing = [
                row
                for row in packets[point]
                if (row.get("src_ip"), row.get("dst_ip"), row.get("ip_protocol"))
                == (source, simulated, 6)
            ]
            incoming = [
                row
                for row in packets[point]
                if (row.get("src_ip"), row.get("dst_ip"), row.get("ip_protocol"))
                == (simulated, source, 6)
            ]
            assert outgoing and incoming
            if point == wan:
                assert any(0 < row.get("mss", 0) <= 1452 for row in outgoing)
    same_external = [
        session
        for session in sessions
        if cgn.mapping.forward(session["local"], "tcp").external_ipv4 == "198.51.100.10"
    ]
    paired = same_external[:2]

    def echo_collision(session):
        circuit = fixture.book["subscribers"][session["subscriber"]]
        fixture.exec(circuit["host"], "ping", "-4", "-e", "24680", "-c", "1", "-W", "2", simulated)

    assert len(paired) == 2
    with ThreadPoolExecutor(max_workers=2) as worker:
        list(worker.map(echo_collision, paired))
    icmp = [
        row
        for row in snapshot(cgn)
        if row["protocol"] == "icmp"
        and row["inside_port"] == 24680
        and row["external_ipv4"] == "198.51.100.10"
    ]
    assert {row["inside_ipv4"] for row in icmp} == {row["local"] for row in paired}
    assert len({row["external_port"] for row in icmp}) == 2
    if PROFILE == "full":
        assert {row["remote_ipv4"] for obs in observations.values() for row in obs} == {
            "198.51.100.10",
            "198.51.100.11",
        }
    for index in range(2):
        assert len(
            {
                (row[index]["remote_ipv4"], row[index]["remote_port"])
                for row in observations.values()
            }
        ) == len(sessions)


@pytest.mark.skipif(EXHAUSTION, reason="separate bounded exhaustion deployment")
def test_n04_egress_isolation_and_stale_revoke(lab, tmp_path):
    cgn, fixture = lab
    sessions = fixture.sessions()
    a, b = sessions[:2]
    sub, other = (fixture.book["subscribers"][session["subscriber"]] for session in (a, b))
    cpe, host = sub["cpe"], sub["host"]
    points = [("cgn-01", "edge0"), (sub["home"], "edge0"), (other["host"], "lan0")]
    targets = {"192.0.2.123", b["local"], cgn.plan["simulation"]}
    before = drop_packets(fixture.rows[cpe], "ppp_lan_drop")
    bng_before = drop_packets(fixture.rows[sub["home"]], "cgnat_forward_drop")
    with collect(tmp_path / "denials", fixture, points, seconds=25) as records:
        for target in sorted(targets - {cgn.plan["simulation"]}):
            result = fixture.exec(host, "ping", "-4", "-c", "1", "-W", "1", target, check=False)
            assert result.returncode
        assert drop_packets(fixture.rows[cpe], "ppp_lan_drop") >= before + 2
        if PROFILE == "full":
            other_bng = "bng-02" if sub["home"] == "bng-01" else "bng-01"
            wrong_source = a["local"]
            before_cgn = drop_packets(fixture.rows["cgn-01"], "cgnat_forward_drop")
            fixture.exec(other_bng, "ip", "-4", "addr", "add", f"{wrong_source}/32", "dev", "lo")
            try:
                denied = fixture.exec(
                    other_bng,
                    "ping",
                    "-4",
                    "-I",
                    wrong_source,
                    "-c",
                    "1",
                    "-W",
                    "1",
                    cgn.plan["simulation"],
                    check=False,
                )
                assert denied.returncode
                assert drop_packets(fixture.rows["cgn-01"], "cgnat_forward_drop") > before_cgn
            finally:
                fixture.exec(
                    other_bng, "ip", "-4", "addr", "del", f"{wrong_source}/32", "dev", "lo"
                )
        fixture.cgnat.revoke_subscriber(a["subscriber"])
        result = fixture.exec(
            host, "ping", "-4", "-c", "1", "-W", "1", cgn.plan["simulation"], check=False
        )
        assert result.returncode
        assert drop_packets(fixture.rows[sub["home"]], "cgnat_forward_drop") > bng_before
        assert cgn.sync(fixture)["quarantined"] == [a["subscriber"]]
    assert not any(row.get("dst_ip") in targets for packets in records.values() for row in packets)


@pytest.mark.skipif(EXHAUSTION, reason="separate bounded exhaustion deployment")
def test_n05_accounting_start_flow_stop_and_lookup(lab):
    cgn, fixture = lab
    session = next(s for s in fixture.sessions() if s["subscriber"] in cgn.status()["enabled"])
    sub = session["subscriber"]
    inside, host = session["local"], fixture.book["subscribers"][sub]["host"]
    sleep(3)
    found = echo(cgn, fixture, host, "tcp")
    external, port, at = found["remote_ipv4"], found["remote_port"], found["utc"]
    assert joined(snapshot(cgn), inside, found)
    event_time = utc_timestamp(at)
    tolerance = timedelta(seconds=cgn.options["clock_tolerance_seconds"])
    assert lookup(cgn.aaa.db, inside, event_time, tolerance) == {"result": "incomplete-interval"}
    assert trace(cgn, external, port, "tcp", at) == INCOMPLETE
    sleep(3)
    fixture.disconnect(sub)

    def stopped():
        result = lookup(cgn.aaa.db, inside, event_time, tolerance)
        return result if result["result"] == "unique-verified-match" else None

    accounting = poll(stopped, "durable Accounting-Stop", 20)

    def definitive():
        result = trace(cgn, external, port, "tcp", at)
        return result if result["result"] == "unique-verified-match" else None

    result = poll(definitive, "verified NAT event window and SQL Class", 45)
    assert (result["subscriber"], result["class"]) == (sub, accounting["class"])
    assert trace(cgn, external, 1023, "tcp", at) == {"result": "no-mapping"}
    assert trace(cgn, "198.51.100.99", port, "tcp", at) == {"result": "no-mapping"}
    assert trace(cgn, external, port, "tcp", at, version=2) == {
        "result": "mapping-version-mismatch",
    }


@pytest.mark.skipif(not EXHAUSTION, reason="requires a fresh authorized exhaustion deployment")
def test_n04_bounded_exact_block(lab):
    cgn, fixture = lab
    session = fixture.sessions()[0]
    host = fixture.book["subscribers"][session["subscriber"]]["host"]
    for protocol, service in (("tcp", "http"), ("udp", "udp")):
        block = cgn.mapping.forward(session["local"], protocol)
        width = block.port_end - block.port_start + 1
        assert width == 512
        observed = json.loads(
            fixture.exec(
                host,
                "python3",
                "-c",
                EXHAUST_CLIENT,
                cgn.plan["simulation"],
                str(cgn.plan["services"][service]),
                str(width),
                protocol,
                timeout=150,
            ).stdout
        )
        assert len(observed) == width + 1
        assert observed[-1] is None
        assert set(observed[:-1]) == set(range(block.port_start, block.port_end + 1))
        flows = [
            row
            for row in snapshot(cgn)
            if row["protocol"] == protocol and row["inside_ipv4"] == session["local"]
        ]
        assert {row["external_port"] for row in flows} == set(observed[:-1])
