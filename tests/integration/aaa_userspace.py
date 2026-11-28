"""Private PostgreSQL clusters for opt-in Stage 05 userspace tests."""

import getpass
import os
import shlex
import socket
import subprocess
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from automation.subscriber_manager.database import ROLES, bootstrap_sql, private_key


def loopback_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@pytest.fixture
def pg_cluster(tmp_path):
    @contextmanager
    def cluster(*, tcp=False):
        binary = Path(os.environ["ISP_AAA_TEST_PG_BIN"])
        data, socket_dir = tmp_path / "data", tmp_path / "socket"
        socket_dir.mkdir(mode=0o700)
        assert os.geteuid() != 0, "userspace PostgreSQL requires an unprivileged test user"
        port = loopback_port() if tcp else 5432

        def run(program, *args, **kwargs):
            return subprocess.run(
                [binary / program, *args], text=True, capture_output=True, timeout=35, **kwargs
            )

        print(run("postgres", "--version", check=True).stdout.strip())
        run("initdb", "-D", data, "--auth-local=peer", "--auth-host=scram-sha-256", check=True)
        if tcp:
            (data / "pg_hba.conf").write_text(
                "host isp_aaa isp_radius 127.0.0.1/32 scram-sha-256\nlocal all all peer\n"
            )
        listen = "127.0.0.1" if tcp else "''"
        options = f"-h {listen} -k {shlex.quote(str(socket_dir))} -p {port}"
        run(
            "pg_ctl",
            "-D",
            data,
            "-l",
            tmp_path / "postgres.log",
            "-o",
            options,
            "-w",
            "start",
            check=True,
        )

        def sql(query, *, role=None, db="isp_aaa", allow_failed=False):
            if role:
                query = f"SET ROLE {role};\n" + query
            result = run(
                "psql",
                "-XqAtw",
                "-v",
                "ON_ERROR_STOP=1",
                "-h",
                socket_dir,
                "-p",
                str(port),
                "-d",
                db,
                input=query,
            )
            if allow_failed:
                return result.returncode
            assert result.returncode == 0, f"SQL as {role or 'cluster owner'} failed"
            return result.stdout.strip()

        def stop():
            run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop", check=True)

        try:
            keys = {role: private_key() for role in ROLES}
            bootstrap = bootstrap_sql(keys).replace(
                "\\connect isp_aaa postgres", f"\\connect isp_aaa {getpass.getuser()}"
            )
            sql(bootstrap, db="postgres")
            yield SimpleNamespace(sql=sql, port=port, radius_key=keys["isp_radius"], stop=stop)
        finally:
            if run("pg_ctl", "-D", data, "status").returncode == 0:
                stop()

    return cluster
