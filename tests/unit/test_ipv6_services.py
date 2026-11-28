import json
import socket
import threading

from automation.internet_service import EchoHandler, IPv6HTTPServer, serve_udp
from automation.ipv6_dns import NAME, answer, bind, receive, serve


def test_ipv6_http_preserves_peer_and_rejects_ipv4_mapped_listener():
    with IPv6HTTPServer(("::1", 0), EchoHandler) as listener:
        assert listener.socket.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) == 1
        listener.timeout = 2
        worker = threading.Thread(target=listener.handle_request)
        worker.start()
        try:
            with socket.create_connection(("::1", listener.server_port), timeout=2) as conn:
                conn.sendall(b"GET /echo/test6 HTTP/1.0\r\nHost: lab\r\n\r\n")
                with conn.makefile("rb") as incoming:
                    data = incoming.read(1024)
            body = json.loads(data.split(b"\r\n\r\n", 1)[1])
            assert body["remote_ipv6"] == body["server_ipv6"] == "::1"
            assert body["id"] == "test6"
        finally:
            worker.join(3)


def test_udp_echo_over_loopback_ipv6_is_bounded():
    stop = threading.Event()
    with bind("::1", 0, socket.SOCK_DGRAM) as listener, bind("::1", 0, socket.SOCK_DGRAM) as client:
        worker = threading.Thread(target=serve_udp, args=(listener, stop))
        worker.start()
        try:
            client.settimeout(2)
            payload = b"testudp6".ljust(256)
            client.sendto(payload, listener.getsockname())
            data, _ = client.recvfrom(512)
            assert 0 < len(data) <= len(payload)
            assert json.loads(data)["remote_ipv6"] == "::1"
        finally:
            stop.set()
            worker.join(2)


def test_ipv6_dns_serves_local_a_and_aaaa_over_udp_and_tcp():
    request = bytes.fromhex("271001000001000000000000") + NAME + b"\x00\x1c\x00\x01"
    assert answer(request)[:2] == request[:2]
    assert len(answer(request)) <= 2 * len(request)
    stop = threading.Event()
    with (
        bind("::1", 0, socket.SOCK_DGRAM) as udp,
        bind("::1", udp.getsockname()[1], socket.SOCK_STREAM) as tcp,
    ):
        # Prepare the passive socket before starting either peer.
        tcp.listen(4)
        worker = threading.Thread(target=serve, args=(udp, tcp, stop))
        worker.start()
        try:
            with bind("::1", 0, socket.SOCK_DGRAM) as client:
                client.settimeout(2)
                client.sendto(request, udp.getsockname())
                data, _peer = client.recvfrom(512)
                assert data[-16:] == socket.inet_pton(socket.AF_INET6, "2001:db8:dead:1::10")
            with socket.create_connection(("::1", tcp.getsockname()[1]), timeout=2) as stream:
                query = request[:-4] + b"\x00\x01\x00\x01"
                stream.sendall(len(query).to_bytes(2, "big") + query)
                from time import monotonic

                deadline = monotonic() + 2
                data = receive(
                    stream, int.from_bytes(receive(stream, 2, deadline), "big"), deadline
                )
                assert data[-4:] == socket.inet_aton("203.0.113.10")
        finally:
            stop.set()
            worker.join(2)
    assert b"\x00\x00" == answer(request.replace(NAME, b"\x07outside\x04test\x00"))[6:8]
    assert answer(b"malformed packet") is None


def test_probe_rejects_wrong_id_and_malformed_dns_over_ipv6():
    from automation.ipv6_dns import query

    with bind("::1", 0, socket.SOCK_DGRAM) as server:
        server.settimeout(2)

        def responder():
            for mutate in (
                lambda value: bytes([value[0] ^ 1]) + value[1:],
                lambda value: value[:-1],
                lambda value: value,
            ):
                request, peer = server.recvfrom(513)
                server.sendto(mutate(answer(request)), peer)

        thread = threading.Thread(target=responder)
        thread.start()
        try:
            port = server.getsockname()[1]
            assert not query("::1", port, 28, "2001:db8:dead:1::10")
            assert not query("::1", port, 28, "2001:db8:dead:1::10")
            assert query("::1", port, 28, "2001:db8:dead:1::10")
        finally:
            thread.join(3)


def test_connected_ipv6_dns_probe_discards_reply_from_wrong_source():
    from automation.ipv6_dns import query

    with bind("::1", 0, socket.SOCK_DGRAM) as server, bind("::1", 0, socket.SOCK_DGRAM) as wrong:
        server.settimeout(2)

        def responder():
            request, peer = server.recvfrom(513)
            wrong.sendto(answer(request), peer)

        thread = threading.Thread(target=responder)
        thread.start()
        try:
            import pytest

            with pytest.raises(TimeoutError):
                query("::1", server.getsockname()[1], 28, "2001:db8:dead:1::10")
        finally:
            thread.join(3)
