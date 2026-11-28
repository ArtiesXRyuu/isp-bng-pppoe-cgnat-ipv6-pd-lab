"""Refresh an inventory-owned CPE after a durable SQL credential rotation."""

import json

from automation.runtime import LabError
from automation.subscriber_manager.database import private_key


def diagnostic(aaa, circuit, password, *, pap=False):
    account, nas, ip, terminal, mac, *_ = circuit
    return aaa.auth_request(
        nas.removeprefix("isp-"),
        {
            "User-Name": account,
            "NAS-Identifier": nas,
            "NAS-IP-Address": ip,
            "Service-Type": "Authenticate-Only",
            "Called-Station-Id": terminal,
            "Calling-Station-Id": mac,
            "Acct-Session-Id": private_key()[:16],
            "Message-Authenticator": "0x00",
            "User-Password" if pap else "CHAP-Password": password,
        },
    )


def reconcile_credential(aaa, fixture, username, *, old=None):
    db = aaa.db
    action = db.pending(username, "credential-refresh")
    if not action:
        return "NO PENDING CREDENTIAL REFRESH"
    subscriber = db.subscriber(username)
    terminal = subscriber["terminal"]
    if terminal is None:
        return db.update_action(action, "NO PHYSICAL CIRCUIT", finished=True)
    if username not in fixture.book["subscribers"] or not fixture.meta.is_file():
        return db.update_action(action, "PENDING: CPE is not configured in this instance")
    circuit = next(row for row in aaa.plan["circuits"] if row[0] == username)
    if (subscriber["nas_identifier"], terminal) != (circuit[1], circuit[3]):
        return db.update_action(action, "PENDING: assigned circuit differs from owned CPE")
    try:
        fixture.refresh_credential(username)
        if subscriber["effective_status"] != "active":
            return db.update_action(
                action, "CPE refreshed; authentication awaits activation", finished=True
            )
        pap = json.loads(aaa.state.read_text())["pap"]
        success = diagnostic(aaa, circuit, db.credential(username), pap=pap)
        if "Access-Accept" not in success.stdout:
            return db.update_action(action, "PENDING: new credential authentication unverified")
        if old is not None:
            denied = diagnostic(aaa, circuit, old, pap=pap)
            if "Access-Reject" not in denied.stdout:
                return db.update_action(action, "PENDING: previous credential rejection unverified")
    except (LabError, OSError, ValueError):
        return db.update_action(action, "PENDING: CPE refresh or RADIUS verification failed")
    outcome = "CPE refreshed; new credential verified; existing PPP session retained"
    if old is None:
        outcome += "; previous credential was not retained for retry"
    return db.update_action(action, outcome, finished=True)
