"""Bring up one owned broadband profile using the existing lifecycle."""

import argparse
import os
import signal
import subprocess
import sys
import uuid
from contextlib import nullcontext

from automation.lifecycle import STATE_ROOT, require, require_root, stop_on_signal
from automation.runtime import LabError, run
from automation.security_gate import release as verify_images
from automation.stage02 import ROOT
from automation.validation import exclusive, runtime_scope


def up(profile, monitoring=False):
    require(not monitoring or profile == "full", "monitoring requires the full profile")
    require_root("service deployment")
    inherited = os.environ.get("ISP_VALIDATION_RUN")
    run_id = inherited or uuid.uuid4().hex
    env = {**os.environ, "ISP_VALIDATION_RUN": run_id}
    path = STATE_ROOT / profile

    def action(name, *options, timeout=180):
        run(
            sys.executable,
            "-m",
            "automation.lifecycle",
            name,
            "--profile",
            profile,
            *options,
            env=env,
            cwd=ROOT,
            capture=False,
            timeout=timeout,
        )

    with nullcontext() if inherited else exclusive():
        require(
            not any((STATE_ROOT / name).exists() for name in ("smoke", "full")),
            "service deployment requires both profiles to be empty",
        )
        action("preflight", "--bgp", "--cgnat")
        verify_images(write=False)
        try:
            action(
                "deploy",
                "--apply",
                "--bgp",
                *(("--monitoring",) if monitoring else ()),
                timeout=420,
            )
            owned = runtime_scope(path, run_id)
            require(owned, "could not verify the newly deployed instance")
            instance = owned["instance"]
            print(f"Configuring {profile} instance {instance}", flush=True)
            for name in ("aaa", "cgnat", "ipv6", "bgp"):
                action(f"configure-{name}", "--apply")
            fixture = ("--full-fixture",) if profile == "full" else ()
            action("configure-pppoe", "--apply", "--aaa", "--connect-all", *fixture)
            action("healthcheck")
        except (
            LabError,
            OSError,
            ValueError,
            subprocess.SubprocessError,
            KeyboardInterrupt,
        ) as exc:
            owned = runtime_scope(path, run_id)
            if owned:
                try:
                    action("destroy", "--apply", "--instance", owned["instance"])
                except (LabError, OSError, subprocess.SubprocessError) as error:
                    raise LabError(f"{exc}; owned rollback incomplete: {error}") from exc
                if path.exists():
                    raise LabError(f"{exc}; deployment retained at {path}") from exc
            raise
        if monitoring:
            try:
                action("configure-monitoring", "--apply", "--instance", instance)
                action("monitoring-status", "--instance", instance)
            except (LabError, OSError, subprocess.SubprocessError) as exc:
                raise LabError(
                    f"monitoring failed; broadband instance {instance} retained: {exc}"
                ) from exc
        print(f"Broadband healthcheck passed for {profile} instance {instance}", flush=True)
        return instance


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("smoke", "full"), required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--monitoring", action="store_true")
    args = parser.parse_args()
    if not args.apply:
        parser.exit(2, "up requires explicit --apply\n")
    signal.signal(signal.SIGTERM, stop_on_signal)
    try:
        up(args.profile, args.monitoring)
    except (LabError, OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"up: {exc}\n")
    except KeyboardInterrupt:
        parser.exit(130, "up interrupted\n")


if __name__ == "__main__":
    main()
