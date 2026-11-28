"""Bounded physical-path evidence for IPv4 CGNAT and native IPv6."""

import json
import os
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv6Address, IPv6Network
from uuid import uuid4

import pytest
from test_ipv6_pd import lab as stage07_lab
from test_ipv6_pd import live_prefix

from automation.ipv6_pd import linklocal
from automation.lifecycle import drop_packets
from automation.pppoe import poll
from automation.pppoe_evidence import collect
from automation.runtime import LabError

pytestmark = pytest.mark.skipif(
    os.getenv("ISP_IPV6_PROFILE") is None, reason="requires opt-in isolated dual-stack runtime"
)

lab = stage07_lab

UDP = """
import socket, sys
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
    client.settimeout(2)
    if len(sys.argv) == 5:
        client.bind((sys.argv[3], int(sys.argv[4])))
    client.connect((sys.argv[1], 9000))
    for _ in range(3):
        client.send(sys.argv[2].encode().ljust(256))
        response = client.recv(512)
    print(response.decode())
"""


def http(fixture, host, simulator, version):
    identifier = uuid4().hex
    literal = f"[{simulator}]" if version == "6" else simulator
    result = fixture.exec(
        host,
        "curl",
        "--noproxy",
        "*",
        f"-{version}",
        "-gfsS",
        "--max-time",
        "4",
        f"http://{literal}:8080/echo/{identifier}",
    )
    response = json.loads(result.stdout)
    assert response["id"] == identifier
    return response


def test_v03_actual_native_ipv6_service_and_pmtu(lab, tmp_path):
    pd, fixture = lab
    assert pd.status(fixture, probe=True)["ready"]
    sim = pd.plan["simulation"]
    for sub, circuit in fixture.book["subscribers"].items():
        if not (row := live_prefix(pd, sub)):
            continue
        host, cpe = circuit["host"], circuit["cpe"]
        edge = "edge-01", "up0"
        cpe_lan = cpe, circuit["lan"]
        with collect(
            tmp_path / sub, fixture, [cpe_lan, (cpe, "wan0"), edge], seconds=25
        ) as evidence:
            body = http(fixture, host, sim, "6")
            source = body["remote_ipv6"]
            assert IPv6Address(source) in IPv6Network(row["lan"])
            token = uuid4().hex
            udp = json.loads(fixture.exec(host, "python3", "-c", UDP, sim, token).stdout)
            assert udp["id"] == token and udp["remote_ipv6"] == source
            fixture.exec(host, "ping", "-6", "-M", "do", "-s", "1444", "-c", "1", "-W", "1", sim)
            larger = fixture.exec(
                host, "ping", "-6", "-M", "do", "-s", "1445", "-c", "1", "-W", "1", sim, check=False
            )
            assert larger.returncode
        for point in (cpe_lan, edge):
            assert any(
                r.get("src_ip") == source and r.get("dst_ip") == sim for r in evidence[point]
            )
            assert any(
                r.get("dst_ip") == source and r.get("src_ip") == sim for r in evidence[point]
            )
        assert any(r.get("mss", 0) == 1432 for r in evidence[cpe, "wan0"])
        assert any(r.get("pmtu") == 1492 for r in evidence[cpe_lan])
        with collect(tmp_path / (sub + "-ra"), fixture, [cpe_lan], seconds=10) as ras:
            from time import sleep

            sleep(7)
        (router,) = linklocal(pd.addr(cpe, circuit["lan"]))
        assert any(
            event.get("src_ip") == str(router)
            and event.get("hop_limit") == 255
            and 0 < event.get("router_lifetime", 0) <= 18
            and any(
                prefix == row["lan"] and flags == 0xC0 and 0 <= preferred <= valid <= 240
                for prefix, preferred, valid, flags in event.get("pio", [])
            )
            and any(
                dns == row["gateway"] and 0 < lifetime <= 12
                for dns, lifetime in event.get("rdnss_lifetimes", [])
            )
            for event in ras[cpe_lan]
        )
        assert pd.test_dns(host, row["gateway"])


def test_v05_concurrent_ipv4_and_ipv6_with_wrong_prefix_denial(lab, tmp_path):
    pd, fixture = lab
    sessions = [row for sub in fixture.book["subscribers"] if (row := live_prefix(pd, sub))]
    assert len(sessions) >= 2
    row, another = sessions[:2]
    circuit = fixture.book["subscribers"][row["subscriber"]]
    host, cpe = circuit["host"], circuit["cpe"]
    ppp_point = cpe, "wan0"
    v4_edge, v6_edge = ("cgn-01", "edge0"), (row["node"], "edge0")
    sim = pd.plan["simulation"]
    with collect(tmp_path / "dual", fixture, [ppp_point, v4_edge, v6_edge], seconds=20) as evidence:
        with ThreadPoolExecutor(max_workers=2) as pool:
            v4 = pool.submit(http, fixture, host, "203.0.113.10", "4")
            v6 = pool.submit(http, fixture, host, sim, "6")
            translated, unmodified = v4.result(), v6.result()
    assert translated["remote_ipv4"] in {"198.51.100.10", "198.51.100.11"}
    src = unmodified["remote_ipv6"]
    assert IPv6Address(src) in IPv6Network(row["lan"])
    assert any(pkt.get("src_ip") == src and pkt.get("dst_ip") == sim for pkt in evidence[v6_edge])
    assert not any(pkt.get("dst_ip") == sim for pkt in evidence[v4_edge])
    assert any(
        pkt.get("src_ip") == translated["remote_ipv4"] and pkt.get("dst_ip") == "203.0.113.10"
        for pkt in evidence[v4_edge]
    )
    assert any(
        0 < pkt.get("mss", 0) <= 1452 and pkt.get("dst_ip") == "203.0.113.10"
        for pkt in evidence[ppp_point]
    )

    interface = pd.host_interface(host)
    alien = str(IPv6Address(int(IPv6Network(another["lan"]).network_address) + 65000))
    before = drop_packets(fixture.rows[cpe], "ipv6_forward_drop")
    fixture.exec(host, "ip", "-6", "addr", "add", f"{alien}/128", "dev", interface, "nodad")
    try:
        with collect(
            tmp_path / "wrong-prefix", fixture, [(cpe, circuit["lan"]), v6_edge], seconds=15
        ) as evidence:
            poll(lambda: pd.host_ready(row, circuit), "valid IPv6 default")
            result = fixture.exec(
                host, "ping", "-6", "-I", alien, "-c", "1", "-W", "1", sim, check=False
            )
            assert result.returncode
        assert drop_packets(fixture.rows[cpe], "ipv6_forward_drop") > before
        assert any(
            pkt.get("src_ip") == alien and pkt.get("dst_ip") == sim
            for pkt in evidence[cpe, circuit["lan"]]
        )
        assert not any(
            pkt.get("src_ip") == alien and pkt.get("dst_ip") == sim for pkt in evidence[v6_edge]
        )
    finally:
        fixture.exec(host, "ip", "-6", "addr", "del", f"{alien}/128", "dev", interface)


def test_v05_control_and_unsolicited_inbound_are_counted(lab, tmp_path):
    pd, fixture = lab
    active = [row for sub in fixture.book["subscribers"] if (row := live_prefix(pd, sub))]
    first, second = active[:2]
    initial, other = (fixture.book["subscribers"][row["subscriber"]] for row in (first, second))
    cpe, host, lan = initial["cpe"], initial["host"], initial["lan"]
    same, foreign = (
        http(fixture, circuit["host"], pd.plan["simulation"], "6")["remote_ipv6"]
        for circuit in (initial, other)
    )
    sent = r"""
import socket, struct, sys
index = socket.if_nametoindex(sys.argv[1])
with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6) as ra:
    ra.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    ra.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
    ra.sendto(struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 10, 0, 0), ("ff02::1", 0, 0, index))
with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as client:
    client.bind(("::", 547))
    client.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
    client.sendto(b"\x02\x01\x02\x03", ("ff02::1:2", 546, 0, index))
"""
    counters = (
        drop_packets(fixture.rows[cpe], "ipv6_control_drop"),
        drop_packets(fixture.rows[cpe], "ipv6_forward_drop"),
        drop_packets(fixture.rows["upstream-01"], "ipv6_forward_drop"),
    )
    points = [(cpe, lan), (cpe, "wan0"), ("upstream-01", "internet0"), ("upstream-01", "edge0")]
    with collect(tmp_path / "denies", fixture, points, seconds=24) as evidence:
        fixture.exec(host, "python3", "-c", sent, pd.host_interface(host))
        for node, target in ((host, foreign), ("internet-01", same)):
            result = fixture.exec(node, "ping", "-6", "-c", "1", "-W", "1", target, check=False)
            assert result.returncode
    assert drop_packets(fixture.rows[cpe], "ipv6_control_drop") >= counters[0] + 2
    assert drop_packets(fixture.rows[cpe], "ipv6_forward_drop") > counters[1]
    assert drop_packets(fixture.rows["upstream-01"], "ipv6_forward_drop") > counters[2]
    assert any(
        p.get("icmp_type") == 134 and p.get("router_lifetime") == 10 for p in evidence[cpe, lan]
    )
    assert any(p.get("ports") == [547, 546] for p in evidence[cpe, lan])
    assert any(p.get("dst_ip") == foreign and p.get("icmp_type") == 128 for p in evidence[cpe, lan])
    assert not any(
        p.get("dst_ip") == foreign and p.get("icmp_type") == 128 for p in evidence[cpe, "wan0"]
    )
    assert any(
        p.get("dst_ip") == same and p.get("icmp_type") == 128
        for p in evidence["upstream-01", "internet0"]
    )
    assert not any(
        p.get("dst_ip") == same and p.get("icmp_type") == 128
        for p in evidence["upstream-01", "edge0"]
    )


@pytest.mark.skipif(os.getenv("ISP_IPV6_PROFILE") != "full", reason="requires the second home BNG")
def test_v05_edge_rejects_the_other_bng_pool(lab, tmp_path):
    pd, fixture = lab
    row = next(
        live_prefix(pd, sub)
        for sub, circuit in fixture.book["subscribers"].items()
        if circuit["home"] == "bng-01" and live_prefix(pd, sub)
    )
    wrong = str(IPv6Address(int(IPv6Network(row["prefix"]).network_address) + 65500))
    outside = ("edge-01", "up0")
    count = drop_packets(fixture.rows["edge-01"], "ipv6_forward_drop")
    fixture.exec("bng-02", "ip", "-6", "addr", "add", f"{wrong}/128", "dev", "lo", "nodad")
    try:
        with collect(
            tmp_path / "wrong-bng", fixture, [("edge-01", "bng2"), outside], seconds=12
        ) as evidence:
            result = fixture.exec(
                "bng-02",
                "ping",
                "-6",
                "-I",
                wrong,
                "-c",
                "1",
                "-W",
                "1",
                pd.plan["simulation"],
                check=False,
            )
            assert result.returncode
        assert drop_packets(fixture.rows["edge-01"], "ipv6_forward_drop") > count
        assert any(p.get("src_ip") == wrong for p in evidence["edge-01", "bng2"])
        assert not any(p.get("src_ip") == wrong for p in evidence[outside])
    finally:
        fixture.exec("bng-02", "ip", "-6", "addr", "del", f"{wrong}/128", "dev", "lo")


def test_v05_expired_ipv6_grant_keeps_ipv4_up(lab, tmp_path):
    from time import monotonic, sleep

    from automation.cgnat_reconcile import active, start, stop
    from automation.ipv6_pd import GRANT_SECONDS
    from automation.lifecycle import lab_lock

    pd, fixture = lab
    row = next(live_prefix(pd, sub) for sub in fixture.book["subscribers"] if live_prefix(pd, sub))
    circuit = fixture.book["subscribers"][row["subscriber"]]
    host, cpe = circuit["host"], circuit["cpe"]
    initial = http(fixture, host, pd.plan["simulation"], "6")
    with lab_lock(wait=8):
        stop(pd.instance)
    try:
        assert not active(pd.instance) and active(pd.instance, "ipv6")
        sleep(GRANT_SECONDS + 2)
        assert (
            http(fixture, host, pd.plan["simulation"], "6")["remote_ipv6"] == initial["remote_ipv6"]
        )
    finally:
        with lab_lock(wait=8):
            start(pd.profile, pd.instance)

    def ipv4_back():
        try:
            return http(fixture, host, "203.0.113.10", "4")
        except LabError:
            return None

    poll(ipv4_back, "IPv4 grant after timer recovery", 25)

    def remaining():
        current = live_prefix(pd, row["subscriber"])
        return current and current["valid_until"] - monotonic() > 65 and current

    poll(remaining, "IPv6 lifetime for expiration fixture", 70)
    address, simulator = initial["remote_ipv6"], pd.plan["simulation"]
    port = 49155
    token = uuid4().hex
    udp = fixture.exec(host, "python3", "-c", UDP, simulator, token, address, str(port))
    assert json.loads(udp.stdout)["id"] == token
    with lab_lock(wait=8):
        stop(pd.instance, "ipv6")
    sleep(GRANT_SECONDS + 2)
    before = drop_packets(fixture.rows[cpe], "ipv6_forward_drop")
    bng_before = drop_packets(fixture.rows[row["node"]], "ipv6_forward_drop")
    edge, bng, ppp = ("edge-01", "up0"), (row["node"], "edge0"), (cpe, "wan0")
    reply = """
import socket, struct, sys
payload = b"stage07-expired-udp"
with socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_UDP) as sock:
    sock.bind((sys.argv[1], 0))
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM, 6)
    sock.sendto(struct.pack("!4H", 9000, int(sys.argv[3]), 8 + len(payload), 0) + payload,
                (sys.argv[2], 0))
"""
    with collect(
        tmp_path / "expired", fixture, [(cpe, circuit["lan"]), edge, bng, ppp], seconds=14
    ) as evidence:
        test = fixture.exec(host, "ping", "-6", "-c", "1", "-W", "1", simulator, check=False)
        assert test.returncode
        fixture.exec("internet-01", "python3", "-c", reply, simulator, address, str(port))
        assert http(fixture, host, "203.0.113.10", "4")["remote_ipv4"] in {
            "198.51.100.10",
            "198.51.100.11",
        }

    def inbound(packet):
        return (
            packet.get("src_ip") == simulator
            and packet.get("dst_ip") == address
            and packet.get("ports") == [9000, port]
        )

    assert drop_packets(fixture.rows[row["node"]], "ipv6_forward_drop") > bng_before
    assert any(inbound(packet) for packet in evidence[bng])
    assert not any(inbound(packet) for packet in evidence[ppp])
    assert drop_packets(fixture.rows[cpe], "ipv6_forward_drop") > before
    assert any(
        p.get("src_ip") == address and p.get("dst_ip") == pd.plan["simulation"]
        for p in evidence[cpe, circuit["lan"]]
    )
    assert not any(
        p.get("src_ip") == address and p.get("dst_ip") == pd.plan["simulation"]
        for p in evidence[edge]
    )
