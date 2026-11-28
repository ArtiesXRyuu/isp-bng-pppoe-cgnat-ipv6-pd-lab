"""Inventory-owned per-circuit standby state."""

import hashlib
import json
import re
from pathlib import Path
from uuid import UUID

from automation.nat_events import atomic_json
from automation.runtime import LabError

MARKER = "resilience.json"
PRIMARY = "bng-01"
STANDBY = "bng-02"
STAGES = (
    "FAILOVER_PENDING",
    "PRIMARY_FENCED",
    "OLD_STATE_RETIRED",
    "OWNER_TRANSFERRED",
    "STANDBY_ENABLED",
    "RECONNECTING",
    "VERIFYING",
    "RECOVERED",
)
RTO_TARGET = 60


def identity(path):
    return {
        "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "topology": hashlib.sha256((path / "lab.clab.yml").read_bytes()).hexdigest(),
        "inventory": hashlib.sha256((path / "inventory.json").read_bytes()).hexdigest(),
        "instance": json.loads((path / "instance.json").read_text())["instance"],
    }


def load_record(path):
    marker = path / MARKER
    if not marker.exists() and not marker.is_symlink():
        return None
    try:
        if marker.is_symlink() or marker.stat().st_mode & 0o077:
            raise ValueError("journal must be private")
        value = json.loads(marker.read_text())
        if value["identity"] != identity(path) or value["stage"] not in STAGES:
            raise ValueError("scope or stage")
        for field in ("operation", "fence_epoch", "epoch"):
            UUID(value[field])
        if value["prior_epoch"] is not None:
            UUID(value["prior_epoch"])
        if {value["old"], value["new"]} != {PRIMARY, STANDBY}:
            raise ValueError("owners")
        subjects = value["subjects"]
        if (
            not subjects
            or sorted(set(subjects)) != subjects
            or any(not re.fullmatch(r"SUB-[0-9]{3}", sub) for sub in subjects)
            or type(value["opened"]) is not bool
            or value["opened"] != (STAGES.index(value["stage"]) >= STAGES.index("RECONNECTING"))
            or len({value["prior_epoch"], value["fence_epoch"], value["epoch"]}) != 3
        ):
            raise ValueError("circuit set")
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise LabError("RECOVERY_REQUIRED: standby ownership journal is invalid or stale") from exc
    return value


def save_record(path, record):
    atomic_json(path / MARKER, record)
    return record


def standby_terminals(book):
    return {
        username: row["home"]
        for username, row in book["subscribers"].items()
        if row["home"] == PRIMARY
    }


def apply_owners(path, book):
    """Modify the runtime copy. Inventory home identities remain intact."""
    state = load_record(path)
    if state is None:
        return book
    subjects = standby_terminals(book)
    if book["profile"] != "full" or sorted(subjects) != state["subjects"]:
        raise LabError("standby ownership differs from the inventory circuit set")
    index = STAGES.index(state["stage"])
    owner = state["new"] if index >= STAGES.index("OWNER_TRANSFERRED") else state["old"]
    for username in subjects:
        circuit = book["subscribers"][username]
        terminal = book["bngs"][circuit["home"]]["interfaces"].pop(username)
        circuit["active_owner"] = owner
        circuit["admission_blocked"] = not state["opened"]
        if state["stage"] == "FAILOVER_PENDING":
            book["bngs"][state["old"]]["interfaces"][username] = terminal
        elif index >= STAGES.index("STANDBY_ENABLED"):
            book["bngs"][state["new"]]["interfaces"][username] = terminal
    return book


def active_owner(circuit):
    return circuit.get("active_owner", circuit["home"])


def rto(start, completion):
    seconds = completion - start
    if seconds < 0:
        raise LabError("non-monotonic recovery evidence")
    return {
        "seconds": round(seconds, 3),
        "target_seconds": RTO_TARGET,
        "met": seconds <= RTO_TARGET,
    }
