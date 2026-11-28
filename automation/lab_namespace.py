"""Run a host tool in an already verified container's network namespace only."""

import os
import subprocess
from pathlib import Path

from automation.runtime import LabError, bounded_timeout, docker


def namespace_run(row, *args, check=True, timeout=12, capture=True):
    pid = row["State"]["Pid"]
    if not isinstance(pid, int) or pid <= 1:
        raise LabError(f"{row['Name']}: invalid lab namespace PID")
    with Path(f"/proc/{pid}/ns/net").open("rb") as handle:
        ident = os.fstat(handle.fileno())
        for path in ("/proc/1/ns/net", "/proc/self/ns/net"):
            if os.path.samestat(ident, os.stat(path)):
                raise LabError("refusing operation in the host network namespace")
        active = docker("inspect", "--format", "{{.State.Pid}}", row["Id"]).stdout.strip()
        if active != str(pid) or not os.path.samestat(ident, os.stat(f"/proc/{pid}/ns/net")):
            raise LabError(f"{row['Name']}: namespace changed during verification")
        result = subprocess.run(
            ["nsenter", f"--net=/proc/self/fd/{handle.fileno()}", "--", *args],
            pass_fds=(handle.fileno(),),
            capture_output=capture,
            text=True,
            check=False,
            timeout=bounded_timeout(args[0], timeout),
        )
    if check and result.returncode:
        raise LabError(f"{row['Name']}: namespaced {args[0]} failed: {result.stderr}")
    return result
