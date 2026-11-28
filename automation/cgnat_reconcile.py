"""Run one bounded, ownership-checked CGNAT reconciliation per timer activation."""

import subprocess
import sys

from automation.runtime import LabError, run
from automation.stage02 import ROOT

INTERVAL = 5


def unit(instance):
    return f"isp-bng-cgnat-{instance}"


def start(profile, instance):
    run(
        "systemd-run",
        "--quiet",
        f"--unit={unit(instance)}",
        f"--on-active={INTERVAL}s",
        f"--on-unit-inactive={INTERVAL}s",
        "--timer-property=AccuracySec=1s",
        "--property=RuntimeMaxSec=25s",
        "--property=TimeoutStopSec=2s",
        f"--property=WorkingDirectory={ROOT}",
        sys.executable,
        "-m",
        "automation.lifecycle",
        "cgnat-cycle",
        "--profile",
        profile,
        "--instance",
        instance,
        "--apply",
        timeout=8,
    )
    if not active(instance):
        raise LabError("the owned CGNAT reconciliation timer did not start")


def active(instance):
    return (
        run(
            "systemctl",
            "is-active",
            "--quiet",
            f"{unit(instance)}.timer",
            check=False,
            timeout=4,
        ).returncode
        == 0
    )


def stop(instance):
    timer, service = (f"{unit(instance)}.{kind}" for kind in ("timer", "service"))
    run("systemctl", "stop", timer, service, check=False, timeout=8)
    if any(
        run("systemctl", "is-active", "--quiet", name, check=False, timeout=4).returncode == 0
        for name in (timer, service)
    ):
        raise LabError("owned CGNAT reconciliation unit did not stop")


def cycle(path, expected_instance):
    from automation.aaa import AAA
    from automation.lifecycle import (
        cgnat_context,
        docker,
        execute,
        lab_lock,
        load_state,
        owned_containers,
        require,
    )
    from automation.pppoe import Fixture

    try:
        with lab_lock():
            if not path.is_dir():
                return
            plan, info = load_state(path, path.name)
            require(
                info["instance"] == expected_instance and plan.get("cgnat"),
                "reconciler instance changed",
            )
            if not (path / "pppoe.json").is_file():
                return
            rows = owned_containers(plan, expected_instance)
            require(set(rows) == set(plan["nodes"]), "reconciler topology is incomplete")
            aaa = AAA(path, path.name, expected_instance, rows, execute, docker)
            cgnat = cgnat_context(path, plan, info, rows, aaa).configured()
            fixture = Fixture(path, path.name, rows, execute, docker, aaa=aaa, cgnat=cgnat)
            fixture.state()
            cgnat.ensure_collector()
            cgnat.sync(fixture)
    except LabError as exc:
        if isinstance(exc.__cause__, BlockingIOError):
            return  # Another owned lifecycle operation is in progress. Leases still expire.
        raise
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        raise LabError("CGNAT reconciliation failed; unrenewed leases will expire") from exc
