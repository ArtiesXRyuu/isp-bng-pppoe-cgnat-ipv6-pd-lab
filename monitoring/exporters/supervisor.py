"""Unprivileged, instance-local monitoring process supervisor."""

import fcntl
import os
import signal
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

RUNTIME = Path("/run/isp-monitoring")


def start(root):
    with (root / "data/supervisor.lock").open("a") as lock, ExitStack() as stack:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        active = []
        stop = False

        def shutdown(_signum, _frame):
            nonlocal stop
            stop = True

        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, shutdown)

        def spawn(*args):
            child = subprocess.Popen(
                args,
                env={**os.environ, "HOME": str(root / "data")},
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )

            def cleanup():
                if child.poll() is None:
                    child.terminate()
                    try:
                        child.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()

            stack.callback(cleanup)
            active.append(child)

        child_allowed()

        def wait_for(port, path):
            from urllib.error import URLError
            from urllib.request import ProxyHandler, build_opener

            opener = build_opener(ProxyHandler({}))
            deadline = time.monotonic() + 24
            while not stop and not (root / "stop").exists() and time.monotonic() < deadline:
                if any(child.poll() is not None for child in active):
                    raise RuntimeError("monitoring child exited")
                try:
                    with opener.open(f"http://127.0.0.1:{port}{path}", timeout=1) as response:
                        if response.status == 200:
                            return
                except (OSError, URLError):
                    time.sleep(0.25)
            raise RuntimeError("monitoring readiness deadline")

        spawn(sys.executable, "-m", "monitoring.exporters.server", str(root))
        wait_for(9910, "/metrics/bng")
        spawn(
            "/usr/local/bin/prometheus",
            f"--config.file={root}/prometheus.yml",
            f"--storage.tsdb.path={root}/data/prometheus",
            "--web.listen-address=127.0.0.1:9090",
            "--storage.tsdb.retention.time=7d",
            "--storage.tsdb.retention.size=128MB",
        )
        wait_for(9090, "/-/ready")
        spawn(
            "/opt/grafana/bin/grafana",
            "server",
            "--homepath",
            "/opt/grafana",
            "--config",
            str(root / "grafana.ini"),
        )
        wait_for(3000, "/api/health")
        while not stop and not (root / "stop").exists():
            if any(child.poll() is not None for child in active):
                raise RuntimeError("monitoring child exited")
            time.sleep(0.25)


def child_allowed():
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    cap_sets = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
    if (
        os.geteuid() != 65534
        or os.getegid() != 65534
        or os.getgroups()
        or any(int(status[name].strip(), 16) for name in cap_sets)
        or status["NoNewPrivs"].strip() != "1"
    ):
        raise RuntimeError("monitoring processes require an unprivileged capability set")


if __name__ == "__main__":
    start(RUNTIME)
