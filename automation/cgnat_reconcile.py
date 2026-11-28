"""Run one bounded, ownership-checked CGNAT reconciliation per timer activation."""

import subprocess
import sys

from automation.runtime import LabError, execution_budget, run
from automation.stage02 import ROOT

INTERVAL = 5
LOCK_WAIT = 2


def unit(instance, family="cgnat"):
    if family not in {"cgnat", "ipv6", "bgp"}:
        raise ValueError("unknown reconciler family")
    return f"isp-bng-{family}-{instance}"


def start(profile, instance, family="cgnat"):
    offset = {"cgnat": INTERVAL, "ipv6": 2, "bgp": 3}[family]
    run(
        "systemd-run",
        "--quiet",
        f"--unit={unit(instance, family)}",
        f"--on-active={offset}s",
        f"--on-unit-inactive={INTERVAL}s",
        "--timer-property=AccuracySec=1s",
        "--property=RuntimeMaxSec=25s",
        "--property=TimeoutStopSec=2s",
        f"--property=WorkingDirectory={ROOT}",
        sys.executable,
        "-m",
        "automation.lifecycle",
        f"{family}-cycle",
        "--profile",
        profile,
        "--instance",
        instance,
        "--apply",
        timeout=8,
    )
    if not active(instance, family):
        raise LabError("the owned reconciliation timer did not start")


def active(instance, family="cgnat"):
    return (
        run(
            "systemctl",
            "is-active",
            "--quiet",
            f"{unit(instance, family)}.timer",
            check=False,
            timeout=4,
        ).returncode
        == 0
    )


def stop(instance, family="cgnat"):
    timer, service = (f"{unit(instance, family)}.{kind}" for kind in ("timer", "service"))
    run("systemctl", "stop", timer, service, check=False, timeout=8)
    if any(
        run("systemctl", "is-active", "--quiet", name, check=False, timeout=4).returncode == 0
        for name in (timer, service)
    ):
        raise LabError("owned CGNAT reconciliation unit did not stop")


def cycle(path, expected_instance, family="cgnat"):
    from automation.aaa import AAA
    from automation.lifecycle import (
        cgnat_context,
        docker,
        execute,
        ipv6_context,
        lab_lock,
        load_state,
        owned_containers,
        require,
    )
    from automation.pppoe import Fixture

    try:
        with lab_lock(wait=LOCK_WAIT):
            if not path.is_dir():
                return
            plan, info = load_state(path, path.name)
            require(
                info["instance"] == expected_instance and plan.get("cgnat"),
                "reconciler instance changed",
            )
            if family != "bgp" and not (path / "pppoe.json").is_file():
                return
            rows = owned_containers(plan, expected_instance)
            require(set(rows) == set(plan["nodes"]), "reconciler topology is incomplete")
            if family == "bgp":
                from automation.bgp import BGP

                BGP(path, path.name, expected_instance, rows, execute, docker).reconcile()
                return
            aaa = AAA(path, path.name, expected_instance, rows, execute, docker)
            if family == "ipv6":
                ipv6 = ipv6_context(path, plan, info, rows, aaa)
                fixture = Fixture(path, path.name, rows, execute, docker, aaa=aaa)
                fixture.state()
                if plan.get("bgp"):
                    with execution_budget(19):
                        ipv6.sync(fixture)
                else:
                    ipv6.sync(fixture)
                return
            cgnat = cgnat_context(path, plan, info, rows, aaa).configured()
            fixture = Fixture(path, path.name, rows, execute, docker, aaa=aaa, cgnat=cgnat)
            fixture.state()
            if plan.get("bgp"):
                with execution_budget(19):
                    cgnat.ensure_collector()
                    cgnat.sync(fixture)
            else:
                cgnat.ensure_collector()
                cgnat.sync(fixture)
    except LabError as exc:
        if isinstance(exc.__cause__, BlockingIOError):
            print(f"{family} reconciliation deferred by the shared lab lock", file=sys.stderr)
            return  # Kernel lease deadlines remain unchanged.
        raise
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        raise LabError(f"{family} reconciliation failed; unrenewed leases expire") from exc
