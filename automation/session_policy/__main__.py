"""Render and validate the Stage 09 service-plane policy."""

import argparse
import json
import subprocess
import sys

from automation.ipam.validate import load_inventory
from automation.lifecycle import STATE_ROOT, execute, load_state, owned_containers, verify_container
from automation.runtime import LabError
from automation.session_policy import render, security_status
from automation.topology import PROFILES, make_plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--status", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    if args.status:
        path = STATE_ROOT / args.profile
        plan, info = load_state(path, args.profile)
        rows = owned_containers(plan, info["instance"])
        print(
            json.dumps(security_status(path, plan, info, rows, execute, verify_container), indent=2)
        )
        return
    inventory = load_inventory()
    for profile in PROFILES if args.check else (args.profile,):
        plan = make_plan(profile, inventory)
        files = {name: render(plan, name) for name in plan["nodes"]}
        if args.check:
            assert files == {name: render(plan, name) for name in plan["nodes"]}
            print(f"{profile}: {len(files)} deterministic security policies")
        else:
            for name, rules in files.items():
                print(f"# {name}.nft\n{rules}")


if __name__ == "__main__":
    try:
        main()
    except (LabError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"Security status BLOCKED: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
