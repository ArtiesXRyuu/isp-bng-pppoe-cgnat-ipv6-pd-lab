"""Class-bound Dynamic Authorization from AAA-01 to an owned NAS."""

import json
import re
import time
from ipaddress import IPv4Address

from automation.pppoe import COLUMNS, parse_sessions, poll
from automation.render_radius import RADIUS_DIR
from automation.runtime import LabError
from automation.subscriber_manager.database import copy_parameters, private_key

REPLIES = {
    "disconnect": ("Disconnect-ACK", "Disconnect-NAK"),
    "coa": ("CoA-ACK", "CoA-NAK"),
}
REQUEST = {"disconnect": "Disconnect-Request", "coa": "CoA-Request"}
CLASS = re.compile(r"[0-9a-f]{32}")
HEADER = re.compile(r"^(Sent|Received) (\S+) Id (\d+) from (\S+) to (\S+)(?: length \d+)?$", re.M)


def outcome(operation, result, peer):
    # FreeRADIUS 3.2.5 emits Received only after verification and decoding.
    # The Noble build defaults to ACK as its response filter. A verified NAK
    # fails that filter, whereas a missing or invalid signature is a lost packet.
    counts = dict(
        re.findall(
            r"^\s*(Accepted|Rejected|Lost|Passed filter|Failed filter)\s*:\s*(\d+)$",
            result.stdout,
            re.M,
        )
    )
    lines = HEADER.findall(result.stdout)
    sent = [line for line in lines if line[0] == "Sent"]
    replies = [line for line in lines if line[0] == "Received"]
    if len(sent) != 1 or sent[0][1] != REQUEST[operation] or sent[0][4] != peer:
        return "UNVERIFIED"
    if counts == {
        "Accepted": "0",
        "Rejected": "0",
        "Lost": "1",
        "Passed filter": "0",
        "Failed filter": "0",
    }:
        if (
            result.returncode == 1
            and not replies
            and "no reply" in (result.stdout + result.stderr).lower()
        ):
            return "TIMEOUT"
        return "UNVERIFIED"
    if len(replies) != 1:
        return "UNVERIFIED"
    _, reply, identifier, sender, _ = replies[0]
    if identifier != sent[0][2] or sender != peer or reply not in REPLIES[operation]:
        return "UNVERIFIED"
    ack, nak = REPLIES[operation]
    if reply == ack:
        verified = (
            counts
            == {
                "Accepted": "1",
                "Rejected": "0",
                "Lost": "0",
                "Passed filter": "1",
                "Failed filter": "0",
            }
            and result.returncode == 0
        )
    else:
        regular = (counts.get("Passed filter"), counts.get("Failed filter"), result.returncode)
        verified = (
            counts.get("Accepted") == "0"
            and counts.get("Rejected") == "1"
            and counts.get("Lost") == "0"
            and (
                regular == ("1", "0", 0)
                or regular == ("0", "1", 1)
                and f"Expected {ack} got {nak}" in result.stderr
            )
        )
    return reply if verified else "UNVERIFIED"


def send(
    aaa,
    target,
    operation,
    rate=None,
    *,
    wrong_secret=False,
    source="aaa-01",
    nas_override=None,
    timestamp=None,
):
    node, user, sid, address = (target[key] for key in ("node", "subscriber", "sid", "address"))
    if node not in aaa.bngs or not re.fullmatch(r"SUB-[0-9]{3}", user):
        raise LabError("invalid Dynamic Authorization target")
    if not re.fullmatch(r"[0-9a-fA-F]{1,32}", sid):
        raise LabError("invalid NAS session identifier")
    if not CLASS.fullmatch(target.get("class", "")):
        raise LabError("missing or invalid Dynamic Authorization Class")
    if operation not in REPLIES or (operation == "coa") != (rate is not None):
        raise LabError("invalid Dynamic Authorization operation")
    if source not in {*aaa.bngs, "aaa-01"}:
        raise LabError("invalid Dynamic Authorization source")
    if nas_override is not None and not re.fullmatch(r"isp-bng-0[12]", nas_override):
        raise LabError("invalid NAS-Identifier")
    nas = aaa.hosts[node]
    peer = f"{nas}:3799"
    fields = [
        f'User-Name = "{user}"',
        f'Acct-Session-Id = "{sid}"',
        f'NAS-Identifier = "{nas_override or f"isp-{node}"}"',
        f"NAS-IP-Address = {nas}",
        f"Framed-IP-Address = {IPv4Address(address)}",
        f"Class = 0x{target['class']}",
        f"Event-Timestamp = {int(time.time() if timestamp is None else timestamp)}",
    ]
    if rate is not None:
        if not re.fullmatch(r"[0-9]{1,7}/[0-9]{1,7}", rate):
            raise LabError("invalid Filter-Id rate")
        down, up = map(int, rate.split("/"))
        if not 1 <= up <= down <= 1_000_000:
            raise LabError("Filter-Id rate outside supported bounds")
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
            "-s",
            "-r",
            "1",
            "-t",
            "2",
            "-S",
            key,
            peer,
            operation,
            input_text="\n".join(fields) + "\n",
            check=False,
        )
        return outcome(operation, reply, peer)
    finally:
        if temporary:
            aaa.exec(source, "rm", "-f", key)


def open_record(aaa, target):
    fields = ("subscriber", "sid", "node", "address", "class", "terminal", "station", "nas_address")
    bindings = copy_parameters(
        "target",
        "username text, sid text, node text, address inet, token text, "
        "terminal text, station text, nas_address inet",
        [[target[name] for name in fields]],
    )
    return aaa.db.psql(
        bindings + "SELECT class FROM radius_dynamic_targets a JOIN target t USING (username) "
        "WHERE (a.nasidentifier, a.acctsessionid, a.framedipaddress, a.class, "
        "a.calledstationid, a.callingstationid, a.nasipaddress) = "
        "('isp-' || t.node, t.sid, t.address, t.token, t.terminal, t.station, t.nas_address);",
        "isp_provision",
    )


def live_target(fixture, username):
    from automation.resilience import active_owner

    if username not in fixture.book["subscribers"] or not fixture.meta.is_file():
        return None
    circuit = fixture.book["subscribers"][username]
    if circuit.get("admission_blocked"):
        return None
    node = active_owner(circuit)
    columns = (*COLUMNS, "radius-class")
    rows = parse_sessions(fixture.cmd(node, "show", "sessions", ",".join(columns)), columns)
    match = [row for row in rows if row["username"] == username and row["state"] == "active"]
    if not match:
        return None
    if len(match) != 1:
        raise LabError("ambiguous NAS session identity")
    row = match[0]
    bng = fixture.book["bngs"][node]
    if (
        row["inbound-if"] != bng["interfaces"][username]
        or row["calling-sid"].lower() != circuit["mac"]
        or not CLASS.fullmatch(row["radius-class"])
        or not IPv4Address(bng["start"]) <= IPv4Address(row["ip"]) <= IPv4Address(bng["end"])
    ):
        raise LabError("NAS session lacks trusted circuit, address or Class")
    return {
        "subscriber": username,
        "node": node,
        "sid": row["sid"],
        "address": row["ip"],
        "interface": row["ifname"],
        "class": row["radius-class"],
        "terminal": row["inbound-if"],
        "station": circuit["mac"],
        "nas_address": bng["address"],
    }


def accounting_stop(aaa, token):
    bindings = copy_parameters("target", "token text", [(token,)])
    return (
        aaa.db.psql(
            bindings
            + "SELECT acctstoptime IS NOT NULL FROM radacct JOIN target ON acctuniqueid = token;",
            "isp_provision",
        )
        == "t"
    )


def verify_stop(aaa, fixture, target, token):
    username = target["subscriber"]

    def gone():
        current = live_target(fixture, username)
        if current is not None:
            return "new-session" if current["class"] != token else None
        return "cleanup" if fixture.disconnected(username) else None

    verified = poll(gone, "old NAS session termination and isolated CPE state", 25)
    poll(lambda: accounting_stop(aaa, token), "SQL Accounting-Stop for the original Class", 15)
    return verified


def tc_rates(qdiscs, classes, filters):
    downstream = [
        entry for entry in qdiscs if entry.get("kind") == "tbf" and entry.get("root") is True
    ]
    ingress = [entry for entry in qdiscs if entry.get("kind") == "ingress"]
    policing = [
        action.get("rate", action.get("options", {}).get("rate"))
        for entry in filters
        if entry.get("kind") == "u32"
        for action in entry.get("options", {}).get("actions", [])
        if action.get("kind") == "police"
    ]
    if len(ingress) != 1 or len(downstream) != 1 or len(policing) != 1:
        return None
    root = downstream[0]
    if len(classes) > 1 or any(
        row.get("kind") != "tbf" or row.get("parent") != root.get("handle") for row in classes
    ):
        return None
    return root.get("options", {}).get("rate"), policing[0]


def shaper(fixture, target):
    if (fixture.path / "bgp.json").is_file():
        from automation.qos import inspect

        instance = json.loads((fixture.path / "instance.json").read_text())["instance"]
        evidence = inspect(fixture, target["subscriber"], instance, target)
        return f"{evidence['download_kbps']}/{evidence['upload_kbps']}"
    columns = (*COLUMNS, "radius-class", "rate-limit")
    rows = parse_sessions(
        fixture.cmd(target["node"], "show", "sessions", ",".join(columns)), columns
    )
    match = [
        row["rate-limit"]
        for row in rows
        if row["sid"] == target["sid"]
        and row["radius-class"] == target["class"]
        and row["username"] == target["subscriber"]
        and row["ifname"] == target["interface"]
    ]
    if len(match) != 1 or not re.fullmatch(r"[0-9]+/[0-9]+", match[0]):
        raise LabError("missing or ambiguous BNG rate for the intended Class")
    node, device = target["node"], target["interface"]
    states = [
        json.loads(fixture.exec(node, "tc", "-j", "-d", kind, "show", "dev", device, *extra).stdout)
        for kind, extra in (("qdisc", ()), ("class", ()), ("filter", ("parent", "ffff:")))
    ]
    wanted = tuple(int(kbit) * 125 for kbit in match[0].split("/"))
    if tc_rates(*states) != wanted or live_target(fixture, target["subscriber"]) != target:
        raise LabError("bidirectional tc rate or NAS Class could not be verified")
    return match[0]


def manage_live_session(aaa, fixture, username, action, actor, plan=None):
    target = live_target(fixture, username)
    if target is None:
        return "NO ACTIVE SESSION"
    token = open_record(aaa, target)
    if token != target["class"] or live_target(fixture, username) != target:
        return "PENDING: live NAS and fresh accounting do not agree"
    if action == "plan":
        rate = current_rate(aaa.db, username)
        if aaa.db.subscriber(username)["profile"] != plan:
            return "PENDING: SQL plan changed before CoA"
        result = send(aaa, target, "coa", rate)
        aaa.audit(username, actor, f"coa:{result}")
        if result == "CoA-ACK":
            try:
                poll(lambda: shaper(fixture, target) == rate, "bidirectional NAS shaper update", 8)
                if current_rate(aaa.db, username) != rate:
                    raise LabError("SQL plan changed during CoA")
            except LabError:
                return "CoA-ACK: rate unverified, reconnect required"
            return "CoA-ACK; SQL profile and bidirectional NAS shaper state verified"
        return f"{result}: reconnect required for updated policy"
    return disconnect(aaa, fixture, target, actor)


def current_rate(db, username):
    bindings = copy_parameters("target", "username text", [(username,)])
    return db.psql(
        bindings + "SELECT download_kbps || '/' || upload_kbps FROM service_profiles p "
        "JOIN subscriber_status s ON p.name = s.profile JOIN target USING (username);",
        "isp_provision",
    )


def disconnect(aaa, fixture, target, actor):
    result = send(aaa, target, "disconnect")
    aaa.audit(target["subscriber"], actor, f"disconnect:{result}")
    if result != "Disconnect-ACK":
        return f"PENDING: {result}"
    try:
        observed = verify_stop(aaa, fixture, target, target["class"])
    except LabError:
        return "PENDING: Disconnect-ACK received, cleanup or accounting unverified"
    if observed == "new-session":
        return "Disconnect-ACK; old Class closed; replacement session left intact"
    return "Disconnect-ACK; old Class, CPE cleanup and Accounting-Stop verified"


def reconcile_disconnect(aaa, fixture, username, actor):
    db = aaa.db
    action = db.pending(username, "disconnect")
    if not action:
        return "NO PENDING DISCONNECT"
    if db.subscriber(username)["effective_status"] != "suspended":
        return db.update_action(action, "PENDING: account is not effectively suspended")
    try:
        target = live_target(fixture, username)
    except (LabError, ValueError):
        return db.update_action(action, "PENDING: current NAS target unverified")
    token = action["target_class"]
    if target is None:
        if token and accounting_stop(aaa, token) and fixture.disconnected(username):
            return db.update_action(
                action, "Old Class closed and CPE cleanup verified", finished=True
            )
        if not token and not db.subscriber(username)["open_accounting"]:
            if username not in fixture.book["subscribers"] or fixture.disconnected(username):
                return db.update_action(action, "NO ACTIVE SESSION", finished=True)
        return db.update_action(action, "PENDING: no live target or recorded Stop")
    if token not in (None, target["class"]) or open_record(aaa, target) != target["class"]:
        return db.update_action(action, "PENDING: NAS, queued Class and fresh accounting disagree")
    db.update_action(action, "PENDING: transmitting Class-bound Disconnect", token=target["class"])
    if live_target(fixture, username) != target:
        return db.update_action(action, "PENDING: target changed before send")
    outcome_text = disconnect(aaa, fixture, target, actor)
    complete = outcome_text.startswith("Disconnect-ACK") and "replacement" not in outcome_text
    return db.update_action(action, outcome_text, finished=complete)
