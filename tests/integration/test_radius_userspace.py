"""Opt-in RADIUS and SQL protocol integration over controlled loopback endpoints."""

import os
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from automation.ipam.validate import load_inventory
from automation.render_radius import aaa_plan, render
from automation.subscriber_manager.database import migration_sql, migrations, private_key, seed_sql

REQUIRED = ("ISP_AAA_TEST_PG_BIN", "ISP_AAA_TEST_FREERADIUS", "ISP_AAA_TEST_RADCLIENT")
pytestmark = pytest.mark.skipif(
    not all(os.getenv(name) for name in REQUIRED), reason="requires explicit FreeRADIUS userspace"
)


@pytest.mark.parametrize("profile", ["smoke", "full"])
def test_signed_radius_accounting_and_probe(pg_cluster, tmp_path, profile):
    from monitoring.exporters.aaa import QUERY, parse_rows

    with pg_cluster(tcp=True) as pg:
        sql = pg.sql
        inventory = load_inventory()
        plan = aaa_plan(profile, inventory)
        sql(migration_sql(migrations()), role="isp_owner")
        sql(seed_sql(plan), role="isp_owner")
        sql("UPDATE nas_circuits SET nas_address='127.0.0.25' WHERE nas_identifier='isp-bng-01';")
        sql("UPDATE nas_circuits SET nas_address='127.0.0.26' WHERE nas_identifier='isp-bng-02';")

        conf = tmp_path / "radius"
        conf.mkdir(mode=0o700)
        key, bad_key = conf / "nas.key", conf / "wrong.key"
        nas_key, standby_key = private_key(), private_key()
        with (
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as auth_listener,
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as acct_listener,
        ):
            auth_listener.bind(("127.0.0.1", 0))
            acct_listener.bind(("127.0.0.1", 0))
            auth_port = auth_listener.getsockname()[1]
            acct_port = acct_listener.getsockname()[1]
        files = render(
            profile,
            inventory,
            directory=str(conf),
            secrets={"sql": pg.radius_key, "bng-01": nas_key, "bng-02": standby_key},
        )
        for name, content in files.items():
            if name == "pg_hba.conf":
                continue
            for source, destination in (
                ("10.255.0.25", "127.0.0.25"),
                ("10.255.0.26", "127.0.0.26"),
                ("10.255.0.30", "127.0.0.1"),
                ("10.255.0.31", "127.0.0.1"),
                ("port = 5432", f"port = {pg.port}"),
                ("port = 1812", f"port = {auth_port}"),
                ("port = 1813", f"port = {acct_port}"),
            ):
                content = content.replace(source, destination)
            if libdir := os.getenv("ISP_AAA_TEST_RADIUS_LIBDIR"):
                content = content.replace("libdir = /usr/lib/freeradius", f"libdir = {libdir}")
            (conf / name).write_text(content)
            (conf / name).chmod(0o600)
        secondary_key = conf / "standby.key"
        for path, value in ((key, nas_key), (bad_key, private_key()), (secondary_key, standby_key)):
            path.write_text(value + "\n")
            path.chmod(0o600)

        dictionary = os.getenv("ISP_AAA_TEST_RADIUS_DICTIONARY")
        options = ["-d", str(conf), *(["-D", dictionary] if dictionary else [])]
        radius = Path(os.environ["ISP_AAA_TEST_FREERADIUS"])
        radclient = Path(os.environ["ISP_AAA_TEST_RADCLIENT"])
        version = subprocess.run([radius, "-v"], capture_output=True, text=True, check=True)
        print(next(line for line in version.stdout.splitlines() if "FreeRADIUS Version" in line))
        check = subprocess.run([radius, "-C", *options], capture_output=True, check=False)
        assert check.returncode == 0, "FreeRADIUS configuration did not validate"

        def send(fields, *, mode="auth", secret_file=key, target=None):
            port = target or (auth_port if mode == "auth" else acct_port)
            payload = "\n".join(f"{name} = {value}" for name, value in fields.items()) + "\n"
            # The pinned client uses whole wall seconds for timeouts. Leave
            # headroom for signed replies during concurrent userspace checks.
            result = subprocess.run(
                [
                    radclient,
                    *options,
                    *(["-b"] if mode == "auth" else []),
                    "-x",
                    "-S",
                    secret_file,
                    "-r",
                    "1",
                    "-t",
                    "3",
                    f"127.0.0.1:{port}",
                    mode,
                ],
                input=payload,
                capture_output=True,
                text=True,
                timeout=5,
            )
            # Only reply text is used for assertions. Sent CHAP material stays private.
            return result.returncode, result.stdout.partition("Received ")[2]

        def expect_silence(fields, *, mode="auth", secret_file=key):
            port = auth_port if mode == "auth" else acct_port
            # 3.2.x radclient can pass an unanswered request at a wall-second
            # boundary before incrementing stats.lost. Observe the actual UDP exchange.
            with (
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay,
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream,
                ThreadPoolExecutor(max_workers=1) as executor,
            ):
                relay.bind(("127.0.0.1", 0))
                relay.settimeout(3)
                upstream.bind(("127.0.0.25", 0))
                upstream.connect(("127.0.0.1", port))
                upstream.settimeout(1.5)
                client = executor.submit(
                    send, fields, mode=mode, secret_file=secret_file, target=relay.getsockname()[1]
                )
                packet, sender = relay.recvfrom(4096)
                assert sender[0] == "127.0.0.25"
                assert len(packet) >= 20 and packet[0] == (1 if mode == "auth" else 4)
                assert upstream.send(packet) == len(packet)
                with pytest.raises(TimeoutError):
                    upstream.recv(4096)
                assert client.result(timeout=5)[1] == ""

        process = subprocess.Popen(
            [radius, "-f", "-P", *options], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            probe = {
                "User-Name": "ISP-READINESS",
                "NAS-Identifier": "isp-bng-01",
                "NAS-IP-Address": "127.0.0.25",
                "Packet-Src-IP-Address": "127.0.0.25",
                "Service-Type": "Authenticate-Only",
                "Message-Authenticator": "0x00",
            }
            for _ in range(15):
                assert process.poll() is None, "isolated FreeRADIUS exited"
                _, response = send(probe)
                if 'Reply-Message = "isp-aaa-ready"' in response:
                    break
                time.sleep(0.1)
            else:
                pytest.fail("no signed SQL readiness marker")
            assert "Access-Reject" in response
            for _ in range(2):
                assert 'Reply-Message = "isp-aaa-ready"' in send(probe)[1]
            assert (
                sql("SELECT count(*) FROM radius_admissions; SELECT count(*) FROM radpostauth;")
                == "0\n0"
            )

            user, _, _, terminal, station, assigned, _ = plan["circuits"][0]
            credential = sql(f"SELECT value FROM radcheck WHERE username='{user}';")
            identity = {
                "User-Name": user,
                "NAS-Identifier": "isp-bng-01",
                "NAS-IP-Address": "127.0.0.25",
                "Packet-Src-IP-Address": "127.0.0.25",
                "Called-Station-Id": terminal,
                "Calling-Station-Id": station,
                "Acct-Session-Id": "a123abcd",
            }
            auth = {
                **identity,
                "Service-Type": "Framed-User",
                "Message-Authenticator": "0x00",
                "CHAP-Password": f'"{credential}"',
            }
            assert "Access-Accept" in send({**auth, "Service-Type": "Authenticate-Only"})[1]
            assert (
                sql("SELECT count(*) FROM radius_admissions; SELECT count(*) FROM radpostauth;")
                == "0\n0"
            )
            probe_metrics = parse_rows(sql(QUERY))["bng-01"]
            assert probe_metrics["accepts"] == probe_metrics["rejects"] == 0
            _, response = send(auth)
            assert "Access-Accept" in response and "Filter-Id" in response
            assert parse_rows(sql(QUERY))["bng-01"]["accepts"] == 1
            token = re.search(r"Class\s*=\s*0x([0-9a-f]{32})", response, re.I)[1]
            for changes in (
                {"CHAP-Password": f'"{private_key()}"'},
                {"Called-Station-Id": "s2001c102"},
                {"NAS-Identifier": "isp-bng-02"},
            ):
                assert "Access-Reject" in send(auth | changes)[1]
            assert (
                "Access-Reject"
                in send({k: v for k, v in auth.items() if k != "Called-Station-Id"})[1]
            )
            assert (
                "Access-Reject" in send({k: v for k, v in auth.items() if k != "Service-Type"})[1]
            )
            sql("UPDATE subscribers SET status = 'suspended' WHERE username='SUB-001';")
            assert "Access-Reject" in send(auth)[1]
            expect_silence(auth, secret_file=bad_key)

            acct = {**identity, "Class": f"0x{token}", "Framed-IP-Address": assigned}
            for kind in ("Start", "Start", "Interim-Update", "Stop"):
                assert (
                    "Accounting-Response"
                    in send({**acct, "Acct-Status-Type": kind}, mode="acct")[1]
                )
            aggregate = parse_rows(sql(QUERY))["bng-01"]
            assert (aggregate["starts"], aggregate["stops"], aggregate["open"]) == (1, 1, 0)
            conflicting = {**acct, "Acct-Status-Type": "Stop", "Framed-IP-Address": "100.64.0.11"}
            expect_silence(conflicting, mode="acct")
            assert (
                sql(
                    f"SELECT count(*) FROM radacct WHERE acctuniqueid='{token}' "
                    "AND acctstoptime IS NOT NULL;"
                )
                == "1"
            )

            sql("UPDATE subscribers SET status = 'active' WHERE username='SUB-001';")
            home_response = send({**auth, "Acct-Session-Id": "a123abce"})[1]
            assert "Access-Accept" in home_response
            if profile == "full":
                from ipaddress import IPv4Address
                from uuid import uuid4

                prior_class = re.search(r"Class\s*=\s*0x([0-9a-f]{32})", home_response, re.I)[1]
                prior_acct = {
                    **identity,
                    "Acct-Session-Id": "a123abce",
                    "Class": f"0x{prior_class}",
                    "Framed-IP-Address": str(IPv4Address(assigned) + 1),
                }
                assert (
                    "Accounting-Response"
                    in send({**prior_acct, "Acct-Status-Type": "Start"}, mode="acct")[1]
                )

                standby = {
                    "NAS-Identifier": "isp-bng-02",
                    "NAS-IP-Address": "127.0.0.26",
                    "Packet-Src-IP-Address": "127.0.0.26",
                }
                active_request = {**auth, **standby, "Acct-Session-Id": "b123abcd"}
                assert "Access-Reject" in send(active_request, secret_file=secondary_key)[1]
                sql(
                    "INSERT INTO nas_circuits VALUES "
                    f"('isp-bng-02','127.0.0.26','{terminal}','{station}',"
                    "'100.64.0.138','100.64.0.247');"
                )
                instance, operation, fence, epoch = (str(uuid4()) for _ in range(4))

                def change(operation, stage, previous, current, nas):
                    prior = f"'{previous}'" if previous else "NULL"
                    assert (
                        sql(
                            f"SELECT resilience_transition('{instance}','{operation}','{stage}',"
                            f"{prior},'{current}','{nas}',ARRAY['SUB-001']);"
                        )
                        == "1"
                    )

                change(operation, "fence", None, fence, "isp-bng-01")
                change(operation, "transfer", fence, epoch, "isp-bng-02")
                change(operation, "open", epoch, epoch, "isp-bng-02")
                standby_response = send(active_request, secret_file=secondary_key)[1]
                assert "Access-Accept" in standby_response
                standby_class = re.search(r"Class\s*=\s*0x([0-9a-f]{32})", standby_response, re.I)[
                    1
                ]
                standby_acct = {
                    **identity,
                    **standby,
                    "Acct-Session-Id": "b123abcd",
                    "Class": f"0x{standby_class}",
                    "Framed-IP-Address": "100.64.0.138",
                }
                assert (
                    "Accounting-Response"
                    in send(
                        {**standby_acct, "Acct-Status-Type": "Start"},
                        mode="acct",
                        secret_file=secondary_key,
                    )[1]
                )
                expect_silence({**prior_acct, "Acct-Status-Type": "Interim-Update"}, mode="acct")
                assert (
                    "Accounting-Response"
                    in send({**prior_acct, "Acct-Status-Type": "Stop"}, mode="acct")[1]
                )
                assert (
                    sql(
                        "SELECT acctstoptime IS NULL FROM radacct "
                        f"WHERE acctuniqueid='{standby_class}';"
                    )
                    == "t"
                )
                assert "Access-Reject" in send({**auth, "Acct-Session-Id": "a123abd0"})[1]
                suspended = next(row for row in plan["circuits"] if row[0] == "SUB-006")
                secret = sql("SELECT value FROM radcheck WHERE username='SUB-006';")
                request = {
                    **active_request,
                    "User-Name": "SUB-006",
                    "Called-Station-Id": suspended[3],
                    "Calling-Station-Id": suspended[4],
                    "CHAP-Password": f'"{secret}"',
                }
                assert "Access-Reject" in send(request, secret_file=secondary_key)[1]
                return_op, return_fence, home_epoch = (str(uuid4()) for _ in range(3))
                change(return_op, "fence", epoch, return_fence, "isp-bng-02")
                change(return_op, "transfer", return_fence, home_epoch, "isp-bng-01")
                home_request = {**auth, "Acct-Session-Id": "a123abd1"}
                assert "Access-Reject" in send(home_request)[1]
                change(return_op, "open", home_epoch, home_epoch, "isp-bng-01")
                assert "Access-Accept" in send(home_request)[1]
                standby_request = {**active_request, "Acct-Session-Id": "b123abd2"}
                assert "Access-Reject" in send(standby_request, secret_file=secondary_key)[1]
            pg.stop()
            assert 'Reply-Message = "isp-aaa-ready"' not in send(probe)[1]
            assert "Access-Accept" not in send({**auth, "Acct-Session-Id": "a123abcf"})[1]
        finally:
            process.terminate()
            process.wait(timeout=10)


@pytest.mark.parametrize(
    ("reply_code", "valid_signature", "wanted"),
    [(44, True, "CoA-ACK"), (45, True, "CoA-NAK"), (44, False, "UNVERIFIED")],
)
def test_pinned_radclient_dynamic_reply_verification(tmp_path, reply_code, valid_signature, wanted):
    import hashlib
    import struct
    from types import SimpleNamespace

    from automation.subscriber_manager.dynamic import outcome

    key = private_key()
    private = tmp_path / "radius.key"
    private.write_text(key + "\n")
    private.chmod(0o600)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(("127.0.0.1", 0))
        peer.settimeout(4)
        endpoint = f"127.0.0.1:{peer.getsockname()[1]}"
        options = []
        if dictionary := os.getenv("ISP_AAA_TEST_RADIUS_DICTIONARY"):
            local = tmp_path / "client"
            local.mkdir(mode=0o700)
            (local / "dictionary").touch()
            options = ["-D", dictionary, "-d", str(local)]
        with subprocess.Popen(
            [
                os.environ["ISP_AAA_TEST_RADCLIENT"],
                *options,
                "-s",
                "-r",
                "1",
                "-t",
                "1",
                "-S",
                private,
                endpoint,
                "coa",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ) as process:
            process.stdin.write(f'Event-Timestamp = {int(time.time())}\nUser-Name = "SUB-001"\n')
            process.stdin.close()
            try:
                request, client = peer.recvfrom(4096)
                header = struct.pack("!BBH", reply_code, request[1], 20)
                vector = hashlib.md5(header + request[4:20] + key.encode(), usedforsecurity=False)
                signature = vector.digest() if valid_signature else bytes(16)
                peer.sendto(header + signature, client)
                result = SimpleNamespace(
                    returncode=process.wait(timeout=4),
                    stdout=process.stdout.read(),
                    stderr=process.stderr.read(),
                )
                assert outcome("coa", result, endpoint) == wanted, result
            finally:
                if process.poll() is None:
                    process.kill()
