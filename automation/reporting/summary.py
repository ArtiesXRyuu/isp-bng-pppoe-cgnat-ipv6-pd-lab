"""Generate a bounded summary, Markdown view, and separate release decision."""

from collections import Counter

from automation.reporting.results import BLOCKED, FAIL, PASS, SKIPPED, aggregate


def document(run_id, mode, profile, status, rows, acceptance, elapsed):
    counts = Counter(case["status"] for row in rows for case in row.get("tests", []))
    return {
        "version": 1,
        "run_id": run_id,
        "mode": mode,
        "profile": profile,
        "status": status,
        "seconds": round(elapsed, 6),
        "test_counts": dict(counts),
        "executed_tests": sum(counts.values()) - counts[BLOCKED] - counts[SKIPPED],
        "suites": [{k: v for k, v in row.items() if k != "tests"} for row in rows],
        "acceptance": acceptance,
        "missing_acceptance": [
            key for key, state in acceptance.items() if state not in {PASS, SKIPPED}
        ],
    }


def markdown(summary, revision, dirty):
    lines = [
        "# ISP validation report",
        "",
        f"Run `{summary['run_id']}`",
        f"Mode `{summary['mode']}` on `{summary['profile']}`",
        f"Commit `{revision}` with a {'dirty' if dirty else 'clean'} tree",
        f"Outcome **{summary['status']}**",
        "",
        "| Suite | Status | Execution | Child exit | Evidence | Cleanup | Reason |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in summary["suites"]:
        lines.append(
            f"| {row['id']} | {row['status']} | {row['execution']} | {row['exit']} | "
            f"{row['evidence']} | {row['cleanup']} | {row['reason']} |"
        )
    lines += ["", "## Acceptance", ""]
    lines += [f"- {key} — {state}" for key, state in summary["acceptance"].items()]
    lines += [
        "",
        f"Rerun with `scripts/validate.sh --mode {summary['mode']} "
        f"--profile {summary['profile']}` and any required explicit apply option.",
        "",
    ]
    return "\n".join(lines)


def release_states(rows, receipts, quality, native_review):
    blockers = []
    if quality == FAIL:
        blockers.append("recorded codebase quality check failed")
    elif quality != PASS:
        blockers.append("clean, matching codebase quality evidence required")
    if not native_review:
        blockers.append("native GitHub dependency review is unverified")
    for profile, states in rows.items():
        for key, status in states.items():
            if status not in {PASS, SKIPPED}:
                blockers.append(f"{profile} {key} {status}")
    for required in ("target-images",):
        if receipts.get(required) != PASS:
            blockers.append("verified target images, Trivy, SBOM and provenance required")
    return blockers


def aggregate_acceptance(rows):
    """Z03 applies to the whole release and only depends on other IDs."""
    return aggregate(
        status
        for states in rows.values()
        for key, status in states.items()
        if key != "Z03" and status != SKIPPED
    )
