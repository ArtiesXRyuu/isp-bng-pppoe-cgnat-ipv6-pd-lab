"""Inspect or recover the full-profile BNG circuit owners."""

import argparse
import json
import os
import signal
import sys
from pathlib import Path

from automation.aaa import AAA
from automation.lifecycle import (
    STATE_ROOT,
    docker,
    docker_endpoint,
    execute,
    lab_lock,
    load_state,
    owned_containers,
    require,
    require_root,
    stop_on_signal,
    verify_container,
)
from automation.resilience import PRIMARY, STANDBY, load_record, standby_terminals
from automation.resilience.controller import CHECK_ERRORS, Controller
from automation.runtime import execution_budget
from automation.session_policy import read_signature
from automation.throughput import reserve


def owned_controller(path, *, read_only=False):
    plan, info = load_state(path, "full")
    validation_run = os.environ.get("ISP_VALIDATION_RUN")
    require(
        not validation_run or info.get("validation_run") == validation_run,
        "validation refused a foreign resilience deployment",
    )
    require(plan.get("bgp"), "resilience requires the owned full dual-stack BGP profile")
    rows = owned_containers(plan, info["instance"])
    require(rows.keys() == plan["nodes"].keys(), "owned resilience topology is incomplete")
    security = json.loads((path / "security.json").read_text())
    require(security["instance"] == info["instance"], "security deployment identity changed")
    for node in (PRIMARY, STANDBY, "cgn-01", "edge-01", "upstream-01", "aaa-01", "db-01"):
        if read_only and not rows[node]["State"]["Running"]:
            require(rows[node]["Image"] in info["image_ids"].values(), "stopped node image changed")
            continue
        verify_container(rows[node], plan["nodes"][node], info["image_ids"], plan)
        require(
            read_signature(execute, rows[node]) == security["nodes"][node],
            f"{node}: namespace security policy changed",
        )
    aaa = AAA(path, "full", info["instance"], rows, execute, docker)
    return Controller(path, plan, info, rows, execute, docker, aaa)


def status(controller, record):
    fixture = controller.fixture()
    result = {
        "journal": record,
        "owners": {
            sub: {
                "home": circuit["home"],
                "active": circuit.get("active_owner", circuit["home"]),
                "admission_blocked": circuit.get("admission_blocked", False),
            }
            for sub, circuit in fixture.book["subscribers"].items()
        },
        "standby_scope": sorted(standby_terminals(fixture.book)),
        "pending_cleanup": bool(
            record
            and record["stage"]
            not in (
                "OWNER_TRANSFERRED",
                "STANDBY_ENABLED",
                "RECONNECTING",
                "VERIFYING",
                "RECOVERED",
            )
        ),
    }
    from automation.qos import status as qos_status

    probes = {
        "aaa": lambda: controller.aaa.status(probe=False),
        "sql_owners": lambda: json.loads(
            controller.aaa.db.psql(
                "SELECT COALESCE(json_agg(row_to_json(o) ORDER BY username), '[]') "
                "FROM resilience_owners o;"
            )
        ),
        "retired_open_accounting": lambda: int(
            controller.aaa.db.psql(
                "SELECT count(*) FROM radacct r JOIN radius_admissions a "
                "ON a.token = r.acctuniqueid "
                "JOIN resilience_owners o ON o.username = r.username WHERE r.acctstoptime IS NULL "
                "AND a.owner_epoch IS DISTINCT FROM o.epoch;"
            )
        ),
        "discovery": lambda: {
            node: {
                "running": controller.rows[node]["State"]["Running"] and fixture.started(node),
                "policy_matches": (
                    controller.rows[node]["State"]["Running"] and fixture.listeners_ready(node)
                ),
            }
            for node in fixture.book["bngs"]
        },
        "ppp": fixture.status,
        "cgnat": lambda: controller.cgn.configured().status(),
        "ipv6": lambda: controller.ipv6.status(fixture),
        "qos": lambda: qos_status(fixture, controller.info["instance"]),
        "bgp": controller.bgp.status,
    }
    for name, probe in probes.items():
        try:
            with execution_budget(10):
                result[name] = probe()
        except CHECK_ERRORS as exc:
            result[name] = {"state": "UNAVAILABLE", "failure": type(exc).__name__}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("failover", "failback", "reconcile", "status"))
    parser.add_argument("--profile", choices=("full",), default="full")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--mode", choices=("planned", "worker-failure"), default="planned")
    args = parser.parse_args()
    if args.apply and args.action == "status":
        parser.error("status is read-only")
    if args.mode != "planned" and args.action != "failover":
        parser.error("worker-failure mode requires failover")
    path = STATE_ROOT / args.profile
    signal.signal(signal.SIGTERM, stop_on_signal)
    try:
        if not args.apply and args.action != "status":
            row = load_record(path) if Path(path).is_dir() else None
            print(
                json.dumps(
                    {
                        "operation": args.action,
                        "profile": args.profile,
                        "mode": "dry-run",
                        "recovery_mode": args.mode,
                        "pending": row["stage"] if row else None,
                    }
                )
            )
            return 0
        require_root(args.action)
        docker_endpoint()
        if args.action == "status":
            result = status(owned_controller(path, read_only=True), load_record(path))
        else:
            with reserve(path, resilience=True):
                with lab_lock(wait=8), execution_budget(19):
                    controller = owned_controller(path)
                    controller.cgn.configured()
                    controller.ipv6.cfg()
                    controller.bgp.state()
                    row = load_record(path)
                    if args.action == "reconcile":
                        require(row and row["stage"] != "RECOVERED", "no pending operation")
                    else:
                        row = controller.prepare(args.action, row, mode=args.mode)
                result = controller.run(row)
        print(json.dumps(result, indent=2))
    except (*CHECK_ERRORS, KeyboardInterrupt) as exc:
        print(f"{args.action} BLOCKED or interrupted: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
