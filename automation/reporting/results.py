"""Strict JUnit interpretation and independent status aggregation."""

import math
import re
from collections import Counter
from xml.etree import ElementTree

PASS, FAIL, BLOCKED, SKIPPED, INCONCLUSIVE, NOT_RUN = (
    "PASS",
    "FAIL",
    "BLOCKED",
    "SKIPPED",
    "INCONCLUSIVE",
    "NOT RUN",
)
STATUSES = (PASS, FAIL, BLOCKED, SKIPPED, INCONCLUSIVE, NOT_RUN)
PRECEDENCE = (FAIL, BLOCKED, INCONCLUSIVE, NOT_RUN, SKIPPED, PASS)
EXIT_CODES = {PASS: 0, FAIL: 1, BLOCKED: 2, SKIPPED: 2, NOT_RUN: 2, INCONCLUSIVE: 3}
# Even a legitimate fixture can choose to emit an xfail. No such case is PASS.
NODE = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,190}\Z")
MAX_JUNIT = 4 * 1024 * 1024


def aggregate(states):
    choices = set(states)
    return next((status for status in PRECEDENCE if status in choices), NOT_RUN)


def parse_junit(raw):
    if not raw or len(raw) > MAX_JUNIT or b"<!" in raw:
        raise ValueError("missing, oversized, or unsupported JUnit document")
    try:
        document = ElementTree.fromstring(raw)
    except ElementTree.ParseError as exc:
        raise ValueError("malformed JUnit document") from exc
    groups = [document] if document.tag == "testsuite" else list(document)
    if not groups or any(suite.tag != "testsuite" for suite in groups):
        raise ValueError("unsupported JUnit suite")
    tests, seen = [], set()
    for suite in groups:
        counts = Counter()
        for case in suite.findall("testcase"):
            key = case.get("classname", ""), case.get("name", "")
            if not all(key) or key in seen:
                raise ValueError("missing or duplicate pytest identity")
            seen.add(key)
            duration = float(case.get("time", "nan"))
            if not math.isfinite(duration) or duration < 0:
                raise ValueError("invalid test duration")
            issues = [child for child in case if child.tag in {"failure", "error", "skipped"}]
            if len(issues) > 1:
                raise ValueError("conflicting JUnit outcomes")
            kind = issues[0].tag if issues else "passed"
            counts[kind] += 1
            reason = ""
            normalized = PASS
            if kind == "skipped":
                skipped = issues[0].get("message", "")
                if "INCONCLUSIVE" in skipped:
                    normalized, reason = INCONCLUSIVE, "fixture reported insufficient evidence"
                elif "xfail" in issues[0].get("type", "").lower():
                    normalized, reason = FAIL, "unexpected expected-failure result"
                else:
                    normalized, reason = BLOCKED, "selected fixture did not execute"
            elif kind != "passed":
                normalized, reason = FAIL, "test assertion or setup/teardown error"
            # Keep stable function names only. Arguments and properties may contain private data.
            safe = key[1].partition("[")[0]
            tests.append(
                {
                    "name": safe
                    if NODE.fullmatch(safe) and safe.startswith("test_")
                    else "pytest-case",
                    "status": normalized,
                    "reason": reason,
                    "seconds": duration,
                }
            )
        for field, count in {
            "tests": sum(counts.values()),
            "failures": counts["failure"],
            "errors": counts["error"],
            "skipped": counts["skipped"],
        }.items():
            try:
                declared = int(suite.attrib[field])
            except (KeyError, ValueError) as exc:
                raise ValueError("invalid JUnit totals") from exc
            if declared != count:
                raise ValueError("JUnit case count disagrees with totals")
    if not tests:
        raise ValueError("no tests executed")
    return tests


def junit_for_report(tests):
    root = ElementTree.Element(
        "testsuite",
        {
            "name": "isp-validation",
            "tests": str(len(tests)),
            "failures": str(sum(row["status"] == FAIL for row in tests)),
            "errors": "0",
            "skipped": str(sum(row["status"] not in {FAIL, PASS} for row in tests)),
        },
    )
    for index, row in enumerate(tests, 1):
        case = ElementTree.SubElement(
            root,
            "testcase",
            {
                "classname": "isp.validation",
                "name": f"{index}.{row['name']}",
                "time": str(row["seconds"]),
            },
        )
        if row["status"] != PASS:
            node = ElementTree.SubElement(case, "failure" if row["status"] == FAIL else "skipped")
            node.set("message", row["reason"] or row["status"])
            node.set("type", "isp-" + row["status"].replace(" ", "-").lower())
    return ElementTree.tostring(root, encoding="utf-8", xml_declaration=True)
