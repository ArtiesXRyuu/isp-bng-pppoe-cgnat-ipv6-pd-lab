"""Dynamic Authorization from AAA-01 to inventory-owned NAS sessions."""

import re
from ipaddress import IPv4Address

from automation.pppoe import COLUMNS, parse_sessions, poll
from automation.render_radius import RADIUS_DIR
from automation.runtime import LabError
from automation.subscriber_manager.database import copy_parameters, private_key

REPLIES = {
    "disconnect": ("Disconnect-ACK", "Disconnect-NAK"),
    "coa": ("CoA-ACK", "CoA-NAK"),
}


def outcome(operation, result):
    for code in REPLIES[operation]:
        if re.search(rf"\b{code}\b", result.stdout):
            return code
    if "no reply" in (result.stdout + result.stderr).lower():
        return "TIMEOUT"
    return "UNVERIFIED"


def send(
    aaa, target, operation, rate=None, *, wrong_secret=False, source="aaa-01", nas_override=None
):
    node, user, sid, address = (target[key] for key in ("node", "subscriber", "sid", "address"))
    if node not in aaa.bngs or not re.fullmatch(r"SUB-[0-9]{3}", user):
        raise LabError("invalid Dynamic Authorization target")
    if not re.fullmatch(r"[0-9a-fA-F]{1,32}", sid):
        raise LabError("invalid NAS session identifier")
    if operation not in REPLIES or (operation == "coa") != (rate is not None):
        raise LabError("invalid Dynamic Authorization operation")
    if source not in {*aaa.bngs, "aaa-01"}:
        raise LabError("invalid Dynamic Authorization source")
    if nas_override is not None and not re.fullmatch(r"isp-bng-0[12]", nas_override):
        raise LabError("invalid NAS-Identifier")
    nas = aaa.hosts[node]
    fields = [
        f'User-Name = "{user}"',
        f'Acct-Session-Id = "{sid}"',
        f'NAS-Identifier = "{nas_override or f"isp-{node}"}"',
        f"NAS-IP-Address = {nas}",
        f"Framed-IP-Address = {IPv4Address(address)}",
    ]
    if rate is not None:
        if not re.fullmatch(r"[0-9]{1,7}/[0-9]{1,7}", rate):
            raise LabError("invalid Filter-Id rate")
        fields.append(f'Filter-Id = "{rate}"')
    key = f"{RADIUS_DIR}/{node}.dae"
    temporary = wrong_secret or source != "aaa-01"
    if temporary:
        key = f"{RADIUS_DIR}/negative.dae"
        value = private_key() if wrong_secret else aaa.bng_material(node)[1]
        aaa.write(source, key, value + "\n")
    try:
        reply = aaa.exec(
            source,
            "radclient",
            "-r",
            "1",
            "-t",
            "2",
            "-S",
            key,
            f"{nas}:3799",
            operation,
            input_text="\n".join(fields) + "\n",
            check=False,
        )
        return outcome(operation, reply)
    finally:
        if temporary:
            aaa.exec(source, "rm", "-f", key)


def open_record(aaa, target):
    values = [target[key] for key in ("subscriber", "sid", "node", "address")]
    bindings = copy_parameters(
        "target", "username text, sid text, node text, address inet", [values]
    )
    return aaa.db.psql(
        bindings + "SELECT acctuniqueid FROM radacct a JOIN target t USING (username) "
        "WHERE a.nasidentifier = 'isp-' || t.node AND a.acctsessionid = t.sid "
        "AND a.framedipaddress = t.address AND a.acctstoptime IS NULL "
        "AND now() - a.acctupdatetime <= interval '90 seconds';",
        "isp_provision",
    )


def live_target(fixture, username):
    if username not in fixture.book["subscribers"] or not fixture.meta.is_file():
        return None
    circuit = fixture.book["subscribers"][username]
    node = circuit["home"]
    rows = parse_sessions(fixture.cmd(node, "show", "sessions", ",".join(COLUMNS)))
    match = [
        row
        for row in rows
        if row["username"] == username
        and row["state"] == "active"
        and row["inbound-if"] == fixture.book["bngs"][node]["interfaces"][username]
        and row["calling-sid"].lower() == circuit["mac"]
    ]
    if len(match) > 1:
        raise LabError("ambiguous NAS session identity")
    if not match:
        return None
    row = match[0]
    return {
        "subscriber": username,
        "node": node,
        "sid": row["sid"],
        "address": row["ip"],
        "interface": row["ifname"],
    }


def verify_stop(aaa, fixture, target, token):
    username = target["subscriber"]
    poll(
        lambda: live_target(fixture, username) is None and fixture.disconnected(username),
        "BNG termination and CPE cleanup",
        25,
    )
    bindings = copy_parameters("target", "token text", [(token,)])

    def stopped():
        return (
            aaa.db.psql(
                bindings + "SELECT acctstoptime IS NOT NULL FROM radacct "
                "JOIN target ON acctuniqueid = token;",
                "isp_provision",
            )
            == "t"
        )

    poll(stopped, "SQL Accounting-Stop for the disconnected session", 15)


def shaper(fixture, target):
    columns = (*COLUMNS, "rate-limit")
    rows = parse_sessions(
        fixture.cmd(target["node"], "show", "sessions", ",".join(columns)), columns
    )
    match = [
        row["rate-limit"]
        for row in rows
        if row["sid"] == target["sid"]
        and row["username"] == target["subscriber"]
        and row["ifname"] == target["interface"]
    ]
    if len(match) != 1:
        raise LabError("ambiguous BNG shaper state")
    qdiscs = fixture.exec(target["node"], "tc", "qdisc", "show", "dev", target["interface"])
    if "qdisc tbf " not in qdiscs.stdout:
        raise LabError("BNG did not install the expected downstream qdisc")
    return match[0]


def manage_live_session(aaa, fixture, username, action, actor, plan=None):
    try:
        target = live_target(fixture, username)
    except LabError:
        return "PENDING: NAS unavailable"
    if target is None:
        return "NO ACTIVE SESSION"
    token = open_record(aaa, target)
    if not re.fullmatch(r"[0-9a-f]{32}", token):
        return "PENDING: no unique current accounting row"
    if action == "plan":
        binding = copy_parameters("target", "profile text", [(plan,)])
        rate = aaa.db.psql(
            binding + "SELECT download_kbps || '/' || upload_kbps FROM service_profiles "
            "JOIN target ON name = profile;",
            "isp_provision",
        )
        result = send(aaa, target, "coa", rate)
        aaa.audit(username, actor, f"coa:{result}")
        if result == "CoA-ACK":
            try:
                poll(lambda: shaper(fixture, target) == rate, "NAS shaper update", 8)
            except LabError:
                return "CoA-ACK: shaper unverified, reconnect required"
            return "CoA-ACK; NAS shaper state verified"
        return f"{result}: reconnect required for updated policy"
    result = send(aaa, target, "disconnect")
    aaa.audit(username, actor, f"disconnect:{result}")
    if result != "Disconnect-ACK":
        return f"PENDING: {result}"
    try:
        poll(
            lambda: live_target(fixture, username) is None,
            "Dynamic Authorization removed the live NAS session",
            8,
        )
        fixture.disconnect(username)
        verify_stop(aaa, fixture, target, token)
    except LabError:
        return "PENDING: Disconnect-ACK received, cleanup or accounting unverified"
    return "Disconnect-ACK; NAS, CPE and Accounting-Stop verified"
