"""Provision SQL-backed subscriber policy for an owned laboratory instance."""

import argparse
import json
import os
import pwd
import re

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
MUTATIONS = ("add", "activate", "suspend", "plan", "reset-password", "disconnect")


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
    if profile is not None and profile not in PROFILES_SQL:
        raise LabError("unknown service profile")
    if credential is not None and not re.fullmatch(r"[0-9a-f]{64}", credential):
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
    return f"""
BEGIN;
{query}
SELECT pg_advisory_xact_lock(hashtextextended(username, 105052)) FROM request;
CREATE TEMP TABLE previous AS SELECT s.username, s.status, s.profile
FROM subscriber_status s JOIN request USING (username);
{changes[action]}
{insert_credential if action == "add" else ""}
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
    text = db.psql(
        bindings + f"SELECT row_to_json(s) FROM (SELECT {columns} FROM {source} r"
        f"{join} ORDER BY {order} LIMIT 200) s;",
        "isp_provision",
    )
    return [json.loads(line) for line in text.splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__, prog="subscriberctl")
    parser.add_argument("--profile", choices=PROFILES, default="smoke")
    parser.add_argument("--apply", action="store_true", help="apply an audited mutation")
    parser.add_argument("action", choices=(*MUTATIONS, "list", "status", "sessions"))
    parser.add_argument("username", nargs="?", type=account_id)
    parser.add_argument("--plan", choices=PROFILES_SQL)
    args = parser.parse_args()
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
        with lab_lock():
            path = STATE_ROOT / args.profile
            plan, info = load_state(path, args.profile)
            _, rows = validate_access_state(path, plan, info)
            aaa = AAA(path, args.profile, info["instance"], rows, execute, docker)
            if not aaa.state.is_file():
                raise LabError("AAA has not been configured")
            if args.action not in MUTATIONS:
                print(json.dumps(listing(aaa.db, args.action, args.username), indent=2))
                return 0
            actor = actor_name()
            if args.action != "disconnect":
                credential = private_key() if args.action in {"add", "reset-password"} else None
                aaa.db.psql(
                    provision_sql(args.action, args.username, actor, args.plan, credential),
                    "isp_provision",
                )
            result = {"subscriber": args.username, "action": args.action, "sql": "applied"}
            if args.action in {"suspend", "disconnect", "plan"}:
                from automation.subscriber_manager.dynamic import manage_live_session

                fixture = Fixture(path, args.profile, rows, execute, docker, aaa=aaa)
                result["runtime"] = manage_live_session(
                    aaa, fixture, args.username, args.action, actor, args.plan
                )
            print(json.dumps(result, indent=2))
            return 0
    except (LabError, OSError, ValueError) as exc:
        parser.exit(1, f"subscriberctl: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
