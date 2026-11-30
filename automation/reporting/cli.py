"""Read, verify and export run evidence without mutating a deployment."""

import argparse
import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from automation.reporting import manifest, matrix, results, summary
from automation.stage02 import ROOT


def current_native_review(commit):
    command = (
        "gh",
        "api",
        f"repos/ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab/commits/{commit}/check-runs",
    )
    try:
        data = subprocess.run(command, capture_output=True, check=True, timeout=15).stdout
        response = json.loads(data)
        matches = [
            row
            for row in response["check_runs"]
            if row["name"] == "dependency-review"
            and row["head_sha"] == commit
            and row["app"]["slug"] == "github-actions"
        ]
        return bool(
            matches and max(matches, key=lambda item: item["id"])["conclusion"] == "success"
        )
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        return False


def release(run_ids):
    from automation.validation import fingerprint

    if not run_ids or len(set(run_ids)) != len(run_ids):
        raise ValueError("release-check requires unique run IDs")
    current = fingerprint()
    per_profile = {"smoke": {}, "full": {}}
    quality = {}
    build_witness = None
    runtime_images = []
    for run_id in run_ids:
        root = manifest.open_run(ROOT / "artifacts", run_id)
        info, report = manifest.verify(root)
        if (
            current["dirty"]
            or info["dirty"]
            or info["commit"] != current["commit"]
            or info["configuration_hash"] != current["configuration_hash"]
            or info["dependency_lock_hash"] != current["dependency_lock_hash"]
        ):
            print(
                json.dumps({"status": results.BLOCKED, "reason": "dirty or stale release evidence"})
            )
            return 2
        age = (datetime.now(UTC) - datetime.fromisoformat(info["finished"])).total_seconds()
        if not 0 <= age <= 86400:
            print(json.dumps({"status": results.BLOCKED, "reason": "expired release evidence"}))
            return 2
        record = per_profile[info["profile"]]
        for row in report["suites"]:
            key, status = row["id"], row["status"]
            if key == "preflight" and status == results.BLOCKED:
                record["preflight"] = status
                if report["acceptance"]["T04"] == results.PASS and row["exit"] == 1:
                    record["preflight-observed-block"] = results.PASS
                continue
            if key not in {"preflight", "namespace-probe", "runtime-prerequisites"}:
                if status == results.NOT_RUN:
                    continue
                if key in record:
                    raise ValueError("duplicate or conflicting suite evidence")
                record[key] = status
        mode = info["mode"]
        previous = quality.get(mode)
        quality[mode] = results.aggregate((previous, report["status"]))
        if info["mode"] == "build" and report["status"] == results.PASS:
            build_witness = json.loads(manifest.read_entry(root, "private/target-release.json"))
        elif info["images"]:
            runtime_images.append(info["images"])
    static_keys = {
        "unit",
        "determinism",
        "secrets",
        "matrix",
        "target-images",
        "preflight-observed-block",
    }
    explicit = {
        key: state
        for receipts in per_profile.values()
        for key, state in receipts.items()
        if key in static_keys or key.startswith("scale-")
    }
    build = explicit.get("target-images") == results.PASS
    if build:
        from automation.security_gate import release as validate_release

        try:
            found = validate_release(write=False)
            properties = ("fingerprint", "source_pins", "package_plans", "images", "unique_scans")
            if not build_witness or any(build_witness[key] != found[key] for key in properties):
                raise ValueError("release images changed since the build evidence")
            for run_images in runtime_images:
                if any(
                    item["id"] != found["images"][tag]["id"] for tag, item in run_images.items()
                ):
                    raise ValueError("runtime evidence image differs from the validated target")
        except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
            explicit["target-images"] = results.BLOCKED
    catalogue = matrix.matrix()
    verdicts = {
        profile: matrix.evaluate(catalogue, {**receipts, **explicit}, profile)
        for profile, receipts in per_profile.items()
    }
    if explicit.get("target-images") != results.PASS:
        for states in verdicts.values():
            for key, state in states.items():
                if state == results.PASS and catalogue[key]["environment"] == "kernel":
                    states[key] = results.BLOCKED
    quality_inputs = {quality.get(name) for name in ("validate", "static", "userspace", "unit")}
    if results.FAIL in quality_inputs:
        core = results.FAIL
    elif quality.get("userspace") == results.PASS and any(
        quality.get(name) == results.PASS for name in ("validate", "static")
    ):
        core = results.PASS
    else:
        core = results.BLOCKED
    blockers = summary.release_states(
        verdicts, explicit, core, current_native_review(current["commit"])
    )
    if (
        core == results.FAIL
        or explicit.get("target-images") == results.FAIL
        or any(results.FAIL in states.values() for states in verdicts.values())
    ):
        status = results.FAIL
    else:
        status = results.BLOCKED if blockers else results.PASS
    data = {
        "status": status,
        "quality": core,
        "acceptance": verdicts,
        "blockers": blockers,
    }
    print(json.dumps(data, indent=2))
    return results.EXIT_CODES[status]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action", choices=("matrix", "evidence", "report", "share", "release-check")
    )
    parser.add_argument("--run-id", action="append", default=[])
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        if args.action == "matrix":
            text = matrix.markdown(matrix.matrix())
            if args.output:
                args.output.write_text(text)
            else:
                print(text, end="")
            return 0
        if args.action == "release-check":
            return release(args.run_id)
        if len(args.run_id) != 1:
            parser.error("one run ID is required")
        root = manifest.open_run(ROOT / "artifacts", args.run_id[0])
        if args.action == "share":
            if args.output is None:
                parser.error("share requires an output directory")
            manifest.shareable(root, args.output)
        else:
            manifest.verify(root)
            if args.action == "report":
                print(manifest.read_entry(root, "report.md").decode(), end="")
            else:
                print(f"Verified local integrity for run {root.name}")
        return 0
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        print(f"evidence unavailable: {exc}", file=sys.stderr)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
