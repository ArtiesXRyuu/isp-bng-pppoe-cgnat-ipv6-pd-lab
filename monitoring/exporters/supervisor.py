"""Unprivileged, instance-local monitoring process supervisor."""

import ctypes
import fcntl
import json
import os
import signal
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

RUNTIME = Path("/run/isp-monitoring")


def commands(root):
    return {
        "exporter": (sys.executable, "-m", "monitoring.exporters.server", str(root)),
        "prometheus": (
            "/usr/local/bin/prometheus",
            f"--config.file={root}/prometheus.yml",
            f"--storage.tsdb.path={root}/data/prometheus",
            "--web.listen-address=127.0.0.1:9090",
            "--storage.tsdb.retention.time=7d",
            "--storage.tsdb.retention.size=128MB",
        ),
        "grafana": (
            "/opt/grafana/bin/grafana",
            "server",
            "--homepath",
            "/opt/grafana",
            "--config",
            str(root / "grafana.ini"),
        ),
    }


def proc_stamp(pid):
    return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]


def attest(root, active):
    path = root / "data/processes.json"
    temporary = path.with_suffix(".new")
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(
                {
                    "supervisor": [os.getpid(), proc_stamp(os.getpid())],
                    "children": {
                        name: [child.pid, proc_stamp(child.pid)] for name, child in active.items()
                    },
                },
                stream,
            )
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def start(root):
    child_allowed()
    lock_path = root / "data/supervisor.lock"
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "w") as lock, ExitStack() as stack:
        details = os.fstat(lock.fileno())
        if (
            not stat.S_ISREG(details.st_mode)
            or details.st_nlink != 1
            or details.st_uid != os.geteuid()
            or stat.S_IMODE(details.st_mode) != 0o600
        ):
            raise RuntimeError("unsafe supervisor lock")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return
        active = {}
        parent = os.getpid()
        libc = ctypes.CDLL(None, use_errno=True)

        def detach_guard():
            if libc.prctl(1, int(signal.SIGKILL), 0, 0, 0) != 0 or os.getppid() != parent:
                os._exit(126)

        stop = False

        def shutdown(_signum, _frame):
            nonlocal stop
            stop = True

        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, shutdown)

        def spawn(name):
            child = subprocess.Popen(
                commands(root)[name],
                preexec_fn=detach_guard,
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
            active[name] = child

        def wait_for(port, path):
            from urllib.error import URLError
            from urllib.request import ProxyHandler, build_opener

            opener = build_opener(ProxyHandler({}))
            deadline = time.monotonic() + 24
            while not stop and not (root / "stop").exists() and time.monotonic() < deadline:
                if any(child.poll() is not None for child in active.values()):
                    raise RuntimeError("monitoring child exited")
                try:
                    with opener.open(f"http://127.0.0.1:{port}{path}", timeout=1) as response:
                        if response.status == 200:
                            return
                except (OSError, URLError):
                    time.sleep(0.25)
            raise RuntimeError("monitoring readiness deadline")

        (root / "data/processes.new").unlink(missing_ok=True)
        (root / "data/processes.json").unlink(missing_ok=True)
        stack.callback((root / "data/processes.json").unlink, missing_ok=True)
        if (root / "stop").exists():
            return
        spawn("exporter")
        wait_for(9910, "/metrics/bng")
        spawn("prometheus")
        wait_for(9090, "/-/ready")
        spawn("grafana")
        wait_for(3000, "/api/health")
        attest(root, active)
        while not stop and not (root / "stop").exists():
            if any(child.poll() is not None for child in active.values()):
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
