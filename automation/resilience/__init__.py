"""Inventory-owned per-circuit standby state."""

import hashlib
import json
import math
import os
import re
import stat
from pathlib import Path
from time import monotonic, time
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
        fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "r") as stream:
            metadata = os.fstat(stream.fileno())
            if (
                metadata.st_uid != os.geteuid()
                or metadata.st_nlink != 1
                or not stat.S_ISREG(metadata.st_mode)
                or stat.S_IMODE(metadata.st_mode) != 0o600
                or metadata.st_size > 256 * 1024
            ):
                raise ValueError("journal must be an owned private file")
            value = json.load(stream)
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
        if "version" in value:
            validate_versioned_record(value)
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise LabError("RECOVERY_REQUIRED: standby ownership journal is invalid or stale") from exc
    return value


def validate_versioned_record(row):
    def timestamp(value, upper):
        return type(value) in (int, float) and math.isfinite(value) and 0 <= value <= upper

    if row["version"] != 2 or row["mode"] not in {"planned", "worker-failure"}:
        raise ValueError("unsupported journal version or mode")
    allowed = STAGES[: STAGES.index(row["stage"]) + 1]
    phases = row["phases"]
    now = monotonic()
    if set(phases) != set(allowed) or not timestamp(row["created_wall"], time() + 1):
        raise ValueError("invalid journal phase ordering")
    stamps = [phases[stage] for stage in allowed]
    if not all(timestamp(value, now) for value in stamps) or stamps != sorted(stamps):
        raise ValueError("invalid journal timestamps")
    start, observed = row["failure_start"], row["failure_observed"]
    if row["mode"] == "worker-failure":
        if (
            start is not None
            or not timestamp(observed, stamps[0])
            or not re.fullmatch(r"[1-9][0-9]* [1-9][0-9]*", row["worker_witness"])
        ):
            raise ValueError("worker failure lacks independently observed state")
    elif (
        observed is not None
        or row["worker_witness"] is not None
        or (start is not None and (not timestamp(start, now) or start < stamps[0]))
    ):
        raise ValueError("invalid switchover timing")
    history = row["old_sessions"]
    completed = row["completed"]
    if (
        not history
        or not set(history) <= set(row["subjects"])
        or not set(completed) <= set(history)
        or row["stage"] == "RECOVERED"
        and set(completed) != set(history)
        or bool(row["previous_operation"]) != bool(row["prior_epoch"])
    ):
        raise ValueError("invalid journal session membership")
    if row["previous_operation"]:
        if UUID(row["previous_operation"]) == UUID(row["operation"]):
            raise ValueError("operation is its own predecessor")
    for session in history.values():
        if (
            session["nas"] != row["old"]
            or not re.fullmatch(r"[0-9a-f]{32}", session["class"])
            or not re.fullmatch(r"[0-9a-fA-F]{1,32}", session["sid"])
            or type(session["mark"]) is not int
            or session["mark"] <= 0
        ):
            raise ValueError("invalid journal session identity")
    if any(not timestamp(item["observed"], now) for item in completed.values()):
        raise ValueError("invalid completion evidence timestamp")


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
