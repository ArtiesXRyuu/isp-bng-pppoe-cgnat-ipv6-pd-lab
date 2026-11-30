"""Unprivileged reference parsers and loopback, using signed extracted binaries."""

import os
import re
import socket
import subprocess
from pathlib import Path
from time import monotonic

import pytest

from automation.ipam.validate import load_inventory
from automation.render_bgp import plan, render_router
from automation.throughput import Trial, iperf_arguments, timed_measurement

REFERENCE = os.getenv("ISP_STAGE08_REFERENCE")
pytestmark = pytest.mark.skipif(
    REFERENCE is None, reason="explicit signed FRR and iperf3 reference directory required"
)


@pytest.fixture
def binaries():
    root = Path(REFERENCE).resolve(strict=True)
    libs = root / "usr" / "lib" / "x86_64-linux-gnu"
    env = {**os.environ, "LD_LIBRARY_PATH": f"{libs}:{libs / 'frr'}"}
    bgpd = root / "usr/lib/frr/bgpd"
    iperf = root / "usr/bin/iperf3"
    return bgpd, iperf, env


@pytest.mark.parametrize("profile", ["smoke", "full"])
@pytest.mark.parametrize("node", ["edge-01", "upstream-01"])
def test_frr_reference_config(binaries, tmp_path, profile, node):
    bgpd, _, env = binaries
    configuration = tmp_path / "bgpd.conf"
    configuration.write_text(render_router(plan(profile, load_inventory())[node]))
    version = subprocess.run(
        [bgpd, "--version"], env=env, capture_output=True, text=True, timeout=4, check=True
    )
    assert "bgpd version" in version.stdout
    # Noble's bgpd initializes the BGP listener before processing --dryrun.
    dry = subprocess.run(
        [
            bgpd,
            "-S",
            "-C",
            "--bgp_port",
            "0",
            "--vty_port",
            "0",
            "--vty_socket",
            tmp_path,
            "--pid_file",
            tmp_path / "bgpd.pid",
            "--socket",
            tmp_path / "zserv.api",
            "-f",
            configuration,
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=6,
        check=True,
    )
    output = dry.stderr + dry.stdout
    assert not re.search(
        r"^%|Config Failed|No such command|Unknown command|Ambiguous command",
        output,
        flags=re.IGNORECASE | re.MULTILINE,
    ), output


@pytest.mark.parametrize(("version", "address"), [(4, "127.0.0.1"), (6, "::1")])
@pytest.mark.parametrize("transport", ["tcp", "udp"])
@pytest.mark.parametrize("direction", ["upload", "download"])
def test_iperf_reference_loopback(binaries, version, address, transport, direction):
    _, iperf, env = binaries
    with socket.socket(socket.AF_INET if version == 4 else socket.AF_INET6) as sock:
        sock.bind((address, 0))
        port = sock.getsockname()[1]
    trial = Trial(version, direction, 1, transport, 2_000_000)
    with subprocess.Popen(
        [iperf, "-s", "-1", "-J", f"-{version}", "-B", address, "-p", str(port)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    ) as server:
        try:
            from time import sleep

            deadline = monotonic() + 4
            while monotonic() < deadline:
                listening = subprocess.run(
                    ["ss", f"-{version}", "-Hntl", "sport", "=", f":{port}"],
                    text=True,
                    capture_output=True,
                    timeout=1,
                    check=True,
                )
                if listening.stdout.strip():
                    break
                assert server.poll() is None, "reference listener exited"
                sleep(0.05)
            else:
                pytest.fail("reference listener failed to bind")
            launched = monotonic()
            command = iperf_arguments(address, port, trial, duration=2, omit=1)
            client = subprocess.run(
                [iperf, *command[1:]],
                env=env,
                capture_output=True,
                text=True,
                timeout=7,
                check=True,
            )
            parsed = timed_measurement(
                client.stdout, trial, launched, monotonic(), duration=2, omit=1
            )
            assert parsed["port"] == port and parsed["target"] == address
            assert parsed["receiver_bps"] > 0 and parsed["iperf_version"].startswith("iperf ")
            assert server.wait(timeout=3) == 0
        finally:
            if server.poll() is None:
                server.kill()
