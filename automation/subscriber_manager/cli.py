"""Provision SQL-backed subscriber policy for an owned laboratory instance."""

import argparse
import json
import os
import pwd
import re
import subprocess
from uuid import UUID

from automation.aaa import AAA
from automation.lifecycle import (
    STATE_ROOT,
    docker,
    execute,
    lab_lock,
    load_state,
    require_root,
    validate_access_state,
)
from automation.pppoe import Fixture
from automation.runtime import LabError, docker_endpoint
from automation.subscriber_manager.database import copy_parameters, private_key
from automation.topology import PROFILES

PROFILES_SQL = ("basic", "standard", "premium")
BENCHMARK_ACTIONS = ("benchmark-apply", "benchmark-restore")
MUTATIONS = (
    "add",
    "activate",
    "suspend",
    "plan",
    "reset-password",
    "disconnect",
    "reconcile",
    *BENCHMARK_ACTIONS,
)


def account_id(value):
    if not re.fullmatch(r"SUB-[0-9]{3}", value):
        raise argparse.ArgumentTypeError("subscriber must match SUB-NNN")
    return value


def actor_name():
    uid = os.environ.get("SUDO_UID", "")
    return pwd.getpwuid(int(uid) if uid.isdecimal() else os.getuid()).pw_name


def provision_sql(action, username, actor, profile=None, credential=None):
    changes = {
        "add": "INSERT INTO subscribers (username, status, profile) "
        "SELECT username, 'suspended', profile FROM request;",
        "activate": "UPDATE subscribers s SET status = 'active', changed_at = now() "
        "FROM request r WHERE r.username = s.username;",
        "suspend": "UPDATE subscribers s SET status = 'suspended', changed_at = now() "
        "FROM request r WHERE r.username = s.username;",
        "plan": "UPDATE subscribers s SET profile = r.profile, changed_at = now() "
        "FROM request r WHERE r.username = s.username;",
        "reset-password": "UPDATE radcheck c SET value = r.credential FROM request r "
        "WHERE c.username = r.username AND c.attribute = 'Cleartext-Password';",
    }
    if action not in changes:
        raise LabError("unsupported provisioning mutation")
    account_id(username)
    if (action in {"add", "plan"} and profile not in PROFILES_SQL) or (
        action not in {"add", "plan"} and profile is not None
    ):
        raise LabError("unknown service profile")
    if (
        action in {"add", "reset-password"}
        and (credential is None or not re.fullmatch(r"[0-9a-f]{64}", credential))
    ) or (action not in {"add", "reset-password"} and credential is not None):
        raise LabError("invalid generated credential")
    query = copy_parameters(
        "request",
        "username text, actor text, profile text, credential text",
        [(username, actor, profile, credential)],
    )
    insert_credential = (
        "INSERT INTO radcheck (username, attribute, op, value) "
        "SELECT username, 'Cleartext-Password', ':=', credential FROM request;"
    )
    followup = {"suspend": "disconnect", "reset-password": "credential-refresh"}.get(action)
    runtime = (
        f"""INSERT INTO subscriber_runtime_actions (username, kind, state, outcome)
SELECT username, '{followup}', 'pending', 'awaiting owned runtime' FROM request
ON CONFLICT (username, kind) DO UPDATE SET
generation = gen_random_uuid(), state = 'pending',
target_class = CASE WHEN subscriber_runtime_actions.state = 'pending'
                    THEN subscriber_runtime_actions.target_class END,
outcome = EXCLUDED.outcome, updated_at = now();"""
        if followup
        else ""
    )
    if action == "activate":
        runtime = """UPDATE subscriber_runtime_actions
SET state = 'cancelled', outcome = 'account activated', updated_at = now()
WHERE kind = 'disconnect' AND state = 'pending' AND username = (SELECT username FROM request);"""
    return f"""
BEGIN;
{query}
SELECT pg_advisory_xact_lock(hashtextextended(username, 105052)) FROM request;
SELECT 1 FROM subscribers s JOIN request r USING (username) FOR UPDATE OF s;
CREATE TEMP TABLE previous AS SELECT s.username, s.status, s.profile
FROM subscriber_status s JOIN request USING (username);
DO $$
DECLARE changed integer;
BEGIN
    {changes[action]}
    GET DIAGNOSTICS changed = ROW_COUNT;
    IF changed <> 1 THEN RAISE EXCEPTION 'expected exactly one subscriber mutation'; END IF;
    {insert_credential if action == "add" else ""}
END
$$;
{runtime}
INSERT INTO provisioning_events(actor, username, action, before_state, after_state)
SELECT r.actor, r.username, '{action}',
       (SELECT to_jsonb(p) FROM previous p), to_jsonb(s)
FROM request r LEFT JOIN LATERAL (
    SELECT status, profile, nas_identifier, terminal FROM subscriber_status
    WHERE username = r.username
) s ON true;
COMMIT;
"""


def listing(db, action, username):
    source = "radacct" if action == "sessions" else "subscriber_status"
    if username:
        bindings = copy_parameters("target", "username text", [(username,)])
        join = " JOIN target USING (username)"
    else:
        bindings, join = "", ""
    if action == "sessions":
        columns = (
            "r.username, r.nasidentifier, r.acctsessionid, r.calledstationid, "
            "host(r.framedipaddress) AS framed_ip, r.acctstarttime, r.acctupdatetime, "
            "r.acctstoptime, r.acctinputoctets, r.acctoutputoctets, r.acctterminatecause"
        )
        order = "r.acctupdatetime DESC"
    else:
        columns, order = "r.*", "r.username"
        if action == "status":
            columns += (
                ", (SELECT COALESCE(json_agg(a ORDER BY a.kind), '[]'::json) "
                "FROM subscriber_runtime_actions a WHERE a.username = r.username) "
                "AS runtime_actions"
            )
    text = db.psql(
        bindings + f"SELECT row_to_json(s) FROM (SELECT {columns} FROM {source} r"
        f"{join} ORDER BY {order} LIMIT 200) s;",
        "isp_provision",
    )
    return [json.loads(line) for line in text.splitlines()]


def apply_runtime(aaa, fixture, args, actor, old):
    from automation.subscriber_manager.dynamic import manage_live_session, reconcile_disconnect

    if args.action in {"disconnect", "plan"}:
        return manage_live_session(aaa, fixture, args.username, args.action, actor, args.plan)
    result = {}
    if args.action in {"reset-password", "reconcile"}:
        from automation.subscriber_manager.credentials import reconcile_credential

        result["credential_refresh"] = reconcile_credential(aaa, fixture, args.username, old=old)
    if args.action in {"suspend", "reconcile"}:
        result["disconnect"] = reconcile_disconnect(aaa, fixture, args.username, actor)
    return result


def fence_qos_change(path, plan, info, rows, aaa, username):
    if not (path / "bgp.json").is_file():
        return
    from automation.lifecycle import cgnat_context, ipv6_context

    failures = []
    for close in (
        lambda: cgnat_context(path, plan, info, rows, aaa).revoke_subscriber(username),
        lambda: ipv6_context(path, plan, info, rows, aaa).gate({"subscriber": username}),
    ):
        try:
            close()
        except (LabError, OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            failures.append(exc)
    if failures:
        raise LabError("subscriber gates could not be closed before changing QoS") from failures[0]


def benchmark_operation(aaa, fixture, path, instance, args, actor):
    from automation.throughput import plan_record

    record = plan_record(path)
    if (
        record["state"] != "pending"
        or record["instance"] != instance
        or record["operation"] != str(UUID(args.operation))
        or record["subscriber"] != args.username
    ):
        raise LabError("benchmark operation does not match the owned recovery record")
    from automation.bgp import BGP

    apply = args.action == "benchmark-apply"
    bgp = BGP(path, args.profile, instance, fixture.rows, fixture.execute, fixture.docker)
    try:
        active_generation = bgp.state()["identity"] == record["generation"]
    except (LabError, OSError, ValueError, KeyError):
        active_generation = False
    if apply and not active_generation:
        raise LabError("benchmark cannot start in a changed deployment generation")
    expected = record["temporary" if apply else "original"]
    parameters = copy_parameters(
        "benchmark",
        "operation uuid, account text, original text, temporary text, "
        "revision uuid, actor text, restore boolean",
        [
            (
                record["operation"],
                args.username,
                record["original"],
                record["temporary"],
                record["revision"],
                actor,
                "false" if apply else "true",
            )
        ],
    )
    policy = json.loads(
        aaa.db.psql(
            parameters + "SELECT benchmark_transition(operation, account, original, temporary, "
            "revision, actor, restore) FROM benchmark;",
            "isp_provision",
        )
    )
    if policy["profile"] != expected:
        raise LabError("benchmark SQL profile differs after mutation")
    from automation.subscriber_manager.dynamic import manage_live_session

    if not active_generation:
        return {"sql": policy, "runtime": "PENDING: the restored SQL needs live verification"}
    try:
        result = manage_live_session(aaa, fixture, args.username, "plan", actor, expected)
    except (LabError, OSError, ValueError, subprocess.SubprocessError):
        result = "UNVERIFIED: check owned runtime or reconnect"
    return {"sql": policy, "runtime": result}


def main():
    parser = argparse.ArgumentParser(description=__doc__, prog="subscriberctl")
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--apply", action="store_true", help="apply an audited mutation")
    parser.add_argument("action", choices=(*MUTATIONS, "list", "status", "sessions"))
    parser.add_argument("username", nargs="?", type=account_id)
    parser.add_argument("--plan", choices=PROFILES_SQL)
    parser.add_argument("--operation", help="owned benchmark recovery operation UUID")
    args = parser.parse_args()
    if (args.action in BENCHMARK_ACTIONS) != (args.operation is not None):
        parser.error("--operation is required only for benchmark recovery actions")
    if args.action in (*MUTATIONS, "status") and not args.username:
        parser.error("a subscriber username is required")
    if (args.action in {"add", "plan"}) != (args.plan is not None):
        parser.error("add and plan require --plan")
    if args.apply and args.action not in MUTATIONS:
        parser.error("--apply is for mutations")
    if args.action in MUTATIONS and not args.apply:
        print(json.dumps({"preview": args.action, "subscriber": args.username, "plan": args.plan}))
        return 0
    try:
        require_root("subscriberctl")
        docker_endpoint()
        path = STATE_ROOT / args.profile
        with lab_lock(wait=8 if (path / "cgnat.json").is_file() else 0):
            plan, info = load_state(path, args.profile)
            _, rows = validate_access_state(path, plan, info)
            aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
            if not aaa.state.is_file():
                raise LabError("AAA has not been configured")
            if args.action not in MUTATIONS:
                print(json.dumps(listing(aaa.db, args.action, args.username), indent=2))
                return 0
            from automation.resilience import load_record

            ownership = load_record(path)
            if ownership and ownership["stage"] != "RECOVERED":
                raise LabError("resilience recovery is pending")
            actor = actor_name()
            if args.action in BENCHMARK_ACTIONS:
                fence_qos_change(path, plan, info, rows, aaa, args.username)
                fixture = Fixture(path, args.profile, rows, execute, docker, aaa=aaa)
                print(
                    json.dumps(
                        benchmark_operation(aaa, fixture, path, info["instance"], args, actor)
                    )
                )
                return 0
            if args.action == "plan":
                fence_qos_change(path, plan, info, rows, aaa, args.username)
            old = None
            if args.action == "reset-password":
                old = aaa.db.credential(args.username)
            if args.action not in {"disconnect", "reconcile"}:
                credential = private_key() if args.action in {"add", "reset-password"} else None
                aaa.db.psql(
                    provision_sql(args.action, args.username, actor, args.plan, credential),
                    "isp_provision",
                )
            result = {"subscriber": args.username, "action": args.action, "sql": "applied"}
            if args.action in {"disconnect", "reconcile"}:
                result["sql"] = "no subscriber mutation"
            if args.action == "add":
                result["access_circuit"] = "unassigned"
            if args.action in {"suspend", "disconnect", "plan", "reset-password", "reconcile"}:
                fixture = Fixture(path, args.profile, rows, execute, docker, aaa=aaa)
                try:
                    if (
                        plan.get("cgnat")
                        and (path / "cgnat.json").exists()
                        and (
                            args.action in {"suspend", "disconnect"}
                            or args.action == "reconcile"
                            and aaa.db.subscriber_state(args.username) != "active"
                        )
                    ):
                        from automation.lifecycle import cgnat_context

                        try:
                            cgnat_context(path, plan, info, rows, aaa).revoke_subscriber(
                                args.username
                            )
                        except (
                            LabError,
                            OSError,
                            ValueError,
                            KeyError,
                            TypeError,
                            subprocess.SubprocessError,
                        ):
                            result["cgnat"] = "UNVERIFIED; unrenewed leases expire automatically"
                    result["runtime"] = apply_runtime(aaa, fixture, args, actor, old)
                except (LabError, OSError, ValueError):
                    result["runtime"] = "UNVERIFIED; inspect durable pending actions and reconcile"
            print(json.dumps(result, indent=2))
            return 0
    except (LabError, OSError, ValueError) as exc:
        parser.exit(1, f"subscriberctl: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
