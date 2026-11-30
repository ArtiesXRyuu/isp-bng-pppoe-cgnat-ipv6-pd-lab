"""Private evidence storage and path-safe, bounded integrity verification."""

import hashlib
import json
import os
import re
import stat
from collections import Counter
from datetime import datetime, timedelta
from pathlib import PurePosixPath

from jsonschema import Draft202012Validator, FormatChecker, ValidationError

from automation.log_pipeline import atomic_bytes
from automation.nat_events import atomic_json
from automation.stage02 import ROOT

RUN = re.compile(r"[0-9a-f]{32}")
MAX_FILE = 16 * 1024 * 1024
OPERATIONAL = re.compile(
    r"(?:summary\.json|report\.md|commands\.jsonl|"
    r"(?:junit|blockers|performance|coverage|release)(?:-[a-z0-9-]+)?\.(?:json|xml))"
)


def validate_document(kind, value):
    schema = json.loads((ROOT / f"schemas/{kind}.schema.json").read_bytes())
    try:
        Draft202012Validator(schema, format_checker=FormatChecker()).validate(value)
    except ValidationError as exc:
        raise ValueError(
            f"{kind} schema rejected at {'/'.join(map(str, exc.absolute_path))}"
        ) from None


def directory(path):
    details = path.lstat()
    if (
        not stat.S_ISDIR(details.st_mode)
        or details.st_uid != os.geteuid()
        or stat.S_IMODE(details.st_mode) != 0o700
    ):
        raise ValueError("unsafe run directory")


def read_entry(root, relative):
    if not isinstance(relative, str) or "\\" in relative:
        raise ValueError("invalid artifact path")
    path = PurePosixPath(relative)
    if (
        path.is_absolute()
        or not path.parts
        or path.as_posix() != relative
        or any(part in {"..", "."} for part in path.parts)
    ):
        raise ValueError("artifact path traverses run boundary")
    directory(root)
    current = root
    for part in path.parts[:-1]:
        current /= part
        directory(current)
    fd = os.open(current / path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_nlink != 1
            or metadata.st_uid != os.geteuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size > MAX_FILE
        ):
            raise ValueError("unsafe artifact file")
        body = stream.read(MAX_FILE + 1)
        if len(body) != metadata.st_size or len(body) > MAX_FILE:
            raise ValueError("artifact changed during read")
    return body


def describe(root, name, classification):
    if classification == "operational" and not OPERATIONAL.fullmatch(name):
        raise ValueError("operational artifact is outside the shareable allow-list")
    if classification == "private" and not name.startswith("private/"):
        raise ValueError("private artifact is outside the private directory")
    data = read_entry(root, name)
    return {
        "path": name,
        "classification": classification,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def open_run(parent, run_id):
    if not RUN.fullmatch(run_id or ""):
        raise ValueError("invalid run ID")
    path = parent / run_id
    directory(path)
    return path


def verify(root):
    raw = read_entry(root, "manifest.json")
    if read_entry(root, "manifest.sha256").decode().strip() != hashlib.sha256(raw).hexdigest():
        raise ValueError("manifest digest mismatch")
    document = json.loads(raw)
    validate_document("evidence-manifest", document)
    started, finished = (datetime.fromisoformat(document[key]) for key in ("started", "finished"))
    if (
        started.utcoffset() != timedelta(0)
        or finished.utcoffset() != timedelta(0)
        or finished < started
    ):
        raise ValueError("invalid manifest UTC time range")
    if document["run_id"] != root.name or not document["complete"]:
        raise ValueError("unfinished or mismatched run")
    seen = set()
    for row in document["artifacts"]:
        name = row["path"]
        if name in seen or describe(root, name, row["classification"]) != row:
            raise ValueError("duplicate artifact or digest mismatch")
        seen.add(name)
    if not {"summary.json", "report.md", "commands.jsonl"} <= seen:
        raise ValueError("missing mandatory run artifacts")
    summary = json.loads(read_entry(root, "summary.json"))
    validate_document("validation-summary", summary)
    from automation.reporting.matrix import expected_ids

    if (
        summary["run_id"] != root.name
        or summary["status"] != document["status"]
        or summary["mode"] != document["mode"]
        or summary["profile"] != document["profile"]
        or set(summary["acceptance"]) != set(document["acceptance_ids"])
        or set(document["acceptance_ids"]) != expected_ids()
    ):
        raise ValueError("summary does not match manifest")
    commands = {}
    for item in read_entry(root, "commands.jsonl").splitlines():
        row = json.loads(item)
        if row["id"] in commands or row["exit"] is not None and type(row["exit"]) is not int:
            raise ValueError("invalid or duplicate command result")
        commands[row["id"]] = row["exit"]
    subjects = set()
    for suite in summary["suites"]:
        key = suite["id"]
        if key in subjects:
            raise ValueError("duplicate suite evidence")
        subjects.add(key)
        if suite["exit"] is not None and commands.get(key) != suite["exit"]:
            raise ValueError("suite exit does not match the command record")
        if suite["status"] == "PASS" and (suite["exit"] != 0 or suite["evidence"] != "PASS"):
            raise ValueError("passing suite lacks an executed command or evidence")
    from xml.etree import ElementTree

    observed = Counter()
    for name in seen:
        if name.startswith("junit-") and name.endswith(".xml"):
            raw = read_entry(root, name)
            if b"<!" in raw:
                raise ValueError("invalid report JUnit")
            try:
                cases = ElementTree.fromstring(raw).findall("testcase")
            except ElementTree.ParseError as exc:
                raise ValueError("invalid report JUnit") from exc
            for case in cases:
                status = (
                    case[0].attrib["type"].removeprefix("isp-").upper().replace("-", " ")
                    if len(case) == 1
                    else "PASS"
                )
                observed[status] += 1
    if observed != Counter(summary["test_counts"]):
        raise ValueError("reported test counts do not match retained JUnit")
    if (
        summary["executed_tests"]
        != sum(observed.values()) - observed["SKIPPED"] - observed["BLOCKED"]
    ):
        raise ValueError("executed test count does not match retained JUnit")
    return document, summary


def seal(root, document):
    validate_document("evidence-manifest", document)
    atomic_json(root / "manifest.json", document)
    digest = hashlib.sha256(read_entry(root, "manifest.json")).hexdigest()
    atomic_bytes(root / "manifest.sha256", (digest + "\n").encode())


def sanitized_summary(summary):
    if any(re.search(r"(?:^|-)sub-[0-9]{3}(?:$|-)", row["id"]) for row in summary["suites"]):
        raise ValueError("sensitive suite identity cannot be shared")
    return {
        **summary,
        "suites": [{k: v for k, v in row.items() if k != "reason"} for row in summary["suites"]],
    }


def shareable(root, destination):
    """Copy only schema-validated, structured output into an empty upload location."""
    document, summary = verify(root)
    sanitized = sanitized_summary(summary)
    if destination.exists():
        raise ValueError("upload destination must be new")
    # Never copy logs, raw XML, command arguments, manifest host paths, or private metadata.
    destination.mkdir(mode=0o700)
    atomic_json(destination / "summary.json", sanitized)
    atomic_json(
        destination / "hashes.json",
        {
            "run_id": root.name,
            "summary_sha256": hashlib.sha256(read_entry(root, "summary.json")).hexdigest(),
            "status": document["status"],
        },
    )
