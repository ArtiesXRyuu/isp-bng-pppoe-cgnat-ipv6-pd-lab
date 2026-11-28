"""Opt-in Stage 06 capture, attribution, and bounded allocation checks."""

import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from time import sleep, time
from uuid import uuid4

import pytest

from automation.aaa import AAA
from automation.cgnat import LEASE_SECONDS, scoped_delete
from automation.cgnat_reconcile import stop as stop_reconciler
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
import socket, sys, time
from urllib.request import urlopen
address, port, protocol, correlation, linger = sys.argv[1:]
if protocol == "tcp":
    with urlopen(f"http://{address}:{port}/echo/{correlation}", timeout=2) as response:
        print(response.read().decode())
else:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(2)
        client.connect((address, int(port)))
        client.send(correlation.encode().ljust(256))
        reply = client.recv(512)
        if float(linger):
            time.sleep(float(linger))
            client.send(correlation.encode().ljust(256))
            reply = client.recv(512)
        print(reply.decode())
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
    with lab_lock(wait=8):
        plan, info = load_state(path, PROFILE)
        assert info["instance"] == instance
        _, rows = validate_access_state(path, plan, info)
        aaa = AAA(path, PROFILE, instance, rows, execute, docker)
        cgn = cgnat_context(path, plan, info, rows, aaa).configured()
        fixture = Fixture(path, PROFILE, rows, execute, docker, aaa=aaa, cgnat=cgn)
    yield cgn, fixture


def echo(cgn, fixture, host, protocol, *, linger=0):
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
            str(linger),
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
        with lab_lock(wait=8):
            fixture.cgnat.revoke_subscriber(a["subscriber"])
        result = fixture.exec(
            host, "ping", "-4", "-c", "1", "-W", "1", cgn.plan["simulation"], check=False
        )
        assert result.returncode
        assert drop_packets(fixture.rows[sub["home"]], "cgnat_forward_drop") > bng_before
        journal = cgn.load_grants()["current"][a["local"]]
        assert journal["retired_monotonic"] is not None and not journal["enabled"]
    assert not any(row.get("dst_ip") in targets for packets in records.values() for row in packets)


@pytest.mark.skipif(EXHAUSTION, reason="separate bounded exhaustion deployment")
def test_n05_accounting_start_flow_stop_and_lookup(lab):
    cgn, fixture = lab
    session = next(s for s in fixture.sessions() if s["subscriber"] in cgn.status()["enabled"])
    sub = session["subscriber"]
    inside, host = session["local"], fixture.book["subscribers"][sub]["host"]

    def recent_checkpoint():
        state = cgn.collector()
        if state and state.get("clean_since"):
            return 0 <= time() - utc_timestamp(state["last_verified"]).timestamp() < 2

    poll(recent_checkpoint, "recent collector checkpoint and settled event stream", 35)
    found = echo(cgn, fixture, host, "udp", linger=3.4)
    external, port, at = found["remote_ipv4"], found["remote_port"], found["utc"]
    assert joined(snapshot(cgn), inside, found)
    event_time = utc_timestamp(at)
    tolerance = timedelta(seconds=cgn.options["clock_tolerance_seconds"])
    assert lookup(cgn.aaa.db, inside, event_time, tolerance) == {"result": "incomplete-interval"}
    assert trace(cgn, external, port, "udp", at) == INCOMPLETE

    def confirmed():
        row = cgn.load_grants()["current"][inside]
        return row["enabled"] and row["verified_through"] > (event_time + tolerance).timestamp()

    poll(confirmed, "lease covering the complete trace uncertainty interval", 15)
    with lab_lock(wait=8):
        fixture.disconnect(sub)

    def stopped():
        result = lookup(cgn.aaa.db, inside, event_time, tolerance)
        return result if result["result"] == "unique-verified-match" else None

    accounting = poll(stopped, "durable Accounting-Stop", 20)

    def definitive():
        result = trace(cgn, external, port, "udp", at)
        return result if result["result"] == "unique-verified-match" else None

    result = poll(definitive, "verified NAT event window and SQL Class", 45)
    assert (result["subscriber"], result["class"]) == (sub, accounting["class"])
    assert trace(cgn, external, 1023, "udp", at) == {"result": "no-mapping"}
    assert trace(cgn, "198.51.100.99", port, "udp", at) == {"result": "no-mapping"}
    assert trace(cgn, external, port, "udp", at, version=2) == {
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


@pytest.mark.skipif(not EXHAUSTION, reason="bounded cross-destination fixture")
def test_n04_cross_destination_reuse_and_scoped_capacity_recovery(lab, tmp_path):
    cgn, fixture = lab
    identity = fixture.sessions()[0]
    circuit = fixture.book["subscribers"][identity["subscriber"]]
    address, inside = cgn.plan["simulation"], identity["local"]
    external = cgn.mapping.forward(inside, "tcp").external_ipv4
    test = """
import socket, sys
address, http, udp, extra = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(2)
    client.sendto(b"distinct-udp".ljust(256), (address, int(udp)))
    client.recv(512)
    client.sendto(b"distinct-udp".ljust(256), (address, int(extra)))
with socket.socket() as first, socket.socket() as second:
    for client in (first, second):
        client.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        client.settimeout(2)
    first.bind(("", 0))
    second.bind(("", first.getsockname()[1]))
    first.connect((address, int(http)))
    second.connect((address, int(extra)))
"""
    # Clear only this subscriber generation left by the exhaustion workload.
    with lab_lock(wait=8):
        grant = cgn.load_grants()["current"][inside]
        scoped_delete(
            lambda *a, **kw: cgn.exec("cgn-01", *a, **kw),
            ("--orig-src", inside, "--mark", str(grant["mark"])),
        )
    edge = ("cgn-01", "edge0")
    side = ("cgn-01", cgn.mapping.forward(inside, "tcp").ingress)
    ports = [cgn.plan["services"][service] for service in ("http", "udp", "iperf3")]
    with collect(tmp_path / "distinct", fixture, [side, edge], seconds=12) as packets:
        fixture.exec(circuit["host"], "python3", "-c", test, address, *map(str, ports))
    for protocol, number, targets in (
        ("tcp", 6, (ports[0], ports[2])),
        ("udp", 17, (ports[1], ports[2])),
    ):
        block = cgn.mapping.forward(inside, protocol)
        seen = {}
        for point, source in ((side, inside), (edge, external)):
            by_port = {target: set() for target in targets}
            for row in packets[point]:
                if (row.get("src_ip"), row.get("dst_ip"), row.get("ip_protocol")) != (
                    source,
                    address,
                    number,
                ):
                    continue
                if row.get("ports") and row["ports"][1] in by_port:
                    by_port[row["ports"][1]].add(row["ports"][0])
            assert all(by_port.values())
            seen[point] = by_port
        assert all(
            block.port_start <= port <= block.port_end
            for values in seen[edge].values()
            for port in values
        )
        public_reuse = bool(set.intersection(*seen[edge].values()))
        print(f"{protocol} same public port across destination ports: {public_reuse}")


@pytest.mark.skipif(not EXHAUSTION, reason="owned invalid SNAT fault injection fixture")
def test_n04_out_of_block_snat_is_counted_and_cannot_leave_cgn(lab, tmp_path):
    cgn, fixture = lab
    session = fixture.sessions()[0]
    block = cgn.mapping.forward(session["local"], "udp")
    circuit = fixture.book["subscribers"][session["subscriber"]]
    destination, service = cgn.plan["simulation"], cgn.plan["services"]["udp"]
    spare = 65000
    assert cgn.mapping.reverse(block.external_ipv4, spare, "udp") is None
    incoming, outgoing = ("cgn-01", block.ingress), ("cgn-01", "edge0")
    label = f"n04-{uuid4().hex}"
    with lab_lock(wait=8):
        assert session["subscriber"] in cgn.sync(fixture)["enabled"]
        before = drop_packets(fixture.rows["cgn-01"], "cgnat_egress_drop")
        cgn.nft(
            "cgn-01",
            (
                "insert rule inet isp_bng_baseline cgnat_snat "
                f"ip saddr {block.inside_ipv4} ip daddr {destination} udp dport {service} "
                f'snat ip to {block.external_ipv4}:{spare} comment "{label}"\n'
            ),
        )
        try:
            with collect(
                tmp_path / "snat-fallback", fixture, [incoming, outgoing], seconds=12
            ) as packets:
                rejected = fixture.exec(
                    circuit["host"],
                    "python3",
                    "-c",
                    ECHO_CLIENT,
                    destination,
                    str(service),
                    "udp",
                    label,
                    "0",
                    check=False,
                )
                assert rejected.returncode and "TimeoutError" in rejected.stderr
            assert drop_packets(fixture.rows["cgn-01"], "cgnat_egress_drop") > before
            assert any(
                row.get("dst_ip") == destination and row.get("ip_protocol") == 17
                for row in packets[incoming]
            )
            assert not any(
                row.get("dst_ip") == destination and row.get("ip_protocol") == 17
                for row in packets[outgoing]
            )
        finally:
            document = json.loads(
                cgn.exec(
                    "cgn-01",
                    "nft",
                    "-j",
                    "-a",
                    "list",
                    "chain",
                    "inet",
                    "isp_bng_baseline",
                    "cgnat_snat",
                ).stdout
            )
            (handle,) = (
                row["rule"]["handle"]
                for row in document["nftables"]
                if "rule" in row and row["rule"].get("comment") == label
            )
            cgn.nft(
                "cgn-01", (f"delete rule inet isp_bng_baseline cgnat_snat handle {int(handle)}\n")
            )
            cgn.verify_grants(
                [row for row in cgn.load_grants()["current"].values() if row["enabled"]]
            )


@pytest.mark.skipif(EXHAUSTION, reason="collector and lease failure fixture")
def test_n04_collector_restart_and_reconciler_stop(lab, tmp_path):
    cgn, fixture = lab
    heartbeat = cgn.collector()
    assert heartbeat and heartbeat["last_verified"]
    cgn.exec("cgn-01", "kill", "-KILL", str(heartbeat["pid"]))
    poll(
        lambda: (new := cgn.collector())
        and new["generation"] != heartbeat["generation"]
        and new["last_verified"],
        "supervised collector restart",
        50,
    )

    # In a disposable lab, observe automatic quarantine recovery and then stop the timer.
    def enabled():
        status = cgn.status()
        return status["enabled"] if status["leases_verified"] else None

    sub = poll(enabled, "post-restart automatic lease recovery", 165)[0]
    circuit = fixture.book["subscribers"][sub]
    _ = echo(cgn, fixture, circuit["host"], "udp")
    with lab_lock(wait=8):
        stop_reconciler(cgn.instance)
    sleep(LEASE_SECONDS + 2)
    before = drop_packets(fixture.rows[circuit["home"]], "cgnat_forward_drop")
    with collect(tmp_path / "expired", fixture, [("cgn-01", "edge0")], seconds=10) as packets:
        denied = fixture.exec(
            circuit["host"], "ping", "-4", "-c", "1", "-W", "1", cgn.plan["simulation"], check=False
        )
        assert denied.returncode
    assert drop_packets(fixture.rows[circuit["home"]], "cgnat_forward_drop") > before
    assert not any(r.get("dst_ip") == cgn.plan["simulation"] for r in packets["cgn-01", "edge0"])


@pytest.mark.skipif(not EXHAUSTION, reason="separate bounded namespace fixture")
def test_n04_conntrack_table_limit():
    assert os.geteuid() == 0, "requires an authorized isolated rootful runtime"
    result = subprocess.run(
        [
            "unshare",
            "--net",
            "--",
            sys.executable,
            str(ROOT / "tests/integration/cgnat_table_fixture.py"),
            str(os.stat("/proc/self/ns/net").st_ino),
        ],
        check=False,
        timeout=35,
    )
    if result.returncode == 77:
        pytest.skip("kernel conntrack bound exceeds the 128-flow fixture budget")
    assert result.returncode == 0
