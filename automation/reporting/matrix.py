"""Validate and render the central acceptance inventory."""

from pathlib import Path

import yaml

from automation.reporting.manifest import validate_document
from automation.reporting.results import BLOCKED, INCONCLUSIVE, NOT_RUN, PASS, SKIPPED, aggregate
from automation.stage02 import ROOT

EXPECTED = {"F": 4, **dict.fromkeys("CLPANVRSMT", 5)}


def matrix(path=ROOT / "tests/matrix.yml"):
    data = yaml.safe_load(Path(path).read_text())
    rows = data["acceptance"]
    if set(rows) != {
        f"{group}{i:02}" for group, count in EXPECTED.items() for i in range(1, count + 1)
    }:
        raise ValueError("missing or unexpected acceptance ID")
    validate_document("test-matrix", data)
    make_targets = {
        line.partition(":")[0]
        for line in (ROOT / "Makefile").read_text().splitlines()
        if ":" in line and line[0].isalpha() and " " not in line.partition(":")[0]
    }
    # Multi-target rule lines may contain several explicit entry points.
    make_targets.update(
        token
        for line in (ROOT / "Makefile").read_text().splitlines()
        if ":" in line and line[0].isalpha()
        for token in line.partition(":")[0].split()
    )
    for row in rows.values():
        relative = Path(row["implementation"]["path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("acceptance implementation escapes the checkout")
        target = ROOT / relative
        command = row["command"].split()
        if len(command) < 2 or command[0] != "make" or command[1] not in make_targets:
            raise ValueError("acceptance points to a nonexistent Make target")
        selector = row["implementation"]["selector"]
        if not target.exists() or (
            selector.startswith("test_")
            and target.is_file()
            and f"def {selector}(" not in target.read_text()
        ):
            raise ValueError("acceptance points to a nonexistent implementation")
    return rows


def evaluate(rows, receipts, profile):
    verdicts = {}
    for key, row in rows.items():
        if row["profile"] not in {"both", profile}:
            verdicts[key] = SKIPPED
            continue
        witnesses = [receipts.get(suite, NOT_RUN) for suite in row["suites"]]
        if key == "T04":
            witnesses = [PASS if receipts.get("preflight-observed-block") == PASS else NOT_RUN]
        if row["coverage"] == "PARTIAL COVERAGE" and all(state == PASS for state in witnesses):
            verdicts[key] = INCONCLUSIVE
        elif (
            row["environment"] in {"kernel", "build"}
            and all(value == NOT_RUN for value in witnesses)
            and receipts.get("preflight") == BLOCKED
        ):
            verdicts[key] = BLOCKED
        else:
            verdicts[key] = aggregate(witnesses)
    return verdicts


def markdown(rows):
    lines = [
        "# Acceptance matrix",
        "",
        "Validated against `tests/matrix.yml`.",
        "",
        "| ID | Profile | Environment | Witness | Coverage |",
        "| --- | --- | --- | --- | --- |",
    ]
    for key, row in rows.items():
        ref = row["implementation"]
        lines.append(
            f"| {key} | {row['profile']} | {row['environment']} | "
            f"`{ref['path']}::{ref['selector']}` | {row['coverage']} |"
        )
    return "\n".join(lines) + "\n"
