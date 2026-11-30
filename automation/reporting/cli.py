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


def verify_build(witness, evidence):
    from automation.images import RELEASE_FAMILIES
    from automation.security_gate import release as validate_release
    from automation.stage02 import image_name

    found = validate_release(write=False)
    properties = ("fingerprint", "source_pins", "package_plans", "images", "unique_scans")
    if any(witness[key] != found[key] for key in properties):
        raise ValueError("release images changed since the build evidence")
    if set(found["images"]) != {image_name(name) for name in RELEASE_FAMILIES}:
        raise ValueError("release image set is incomplete")
    for expected, run_images in evidence:
        if set(run_images) != expected or any(
            item["id"] != found["images"][tag]["id"] for tag, item in run_images.items()
        ):
            raise ValueError("runtime image set differs from the validated target")


def release(run_ids, output=None):
    from automation.validation import RUNTIME_MODES, fingerprint, runtime_image_tags

    if not run_ids or len(set(run_ids)) != len(run_ids):
        raise ValueError("release-check requires unique run IDs")
    current = fingerprint()
    per_profile = {"smoke": {}, "full": {}}
    quality = {}
    build_witness = None
    build_finished = None
    chain_starts = {}
    runtime_images = []
    proofs = []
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
        mode, profile = info["mode"], info["profile"]
        record = per_profile[profile]
        manifest.sanitized_summary(report)
        ran_runtime = False
        for row in report["suites"]:
            key, status = row["id"], row["status"]
            if key == "preflight":
                if status == results.BLOCKED:
                    record.setdefault("preflight", status)
                    if report["acceptance"]["T04"] == results.PASS and row["exit"] == 1:
                        record["preflight-observed-block"] = results.PASS
                elif status == results.PASS:
                    record["preflight"] = status
                continue
            if key == "namespace-probe":
                if status != results.PASS:
                    record["runtime-prerequisites"] = results.BLOCKED
                continue
            if key == "build-prerequisites" and status == results.BLOCKED and mode == "build":
                record["target-images"] = results.aggregate((record.get("target-images"), status))
            if status == results.NOT_RUN:
                continue
            if mode in RUNTIME_MODES and row.get("cleanup") == results.PASS:
                ran_runtime = True
            if (
                mode in RUNTIME_MODES
                and status == results.PASS
                and row.get("cleanup") != results.PASS
            ):
                status = results.INCONCLUSIVE
            record[key] = results.aggregate((record.get(key), status))
            if key == "release-chain" and status == results.PASS:
                chain_starts[profile] = max(info["started"], chain_starts.get(profile, ""))
        quality[mode] = results.aggregate((quality.get(mode), report["status"]))
        if mode == "build" and report["status"] == results.PASS:
            build_witness = json.loads(manifest.read_entry(root, "private/target-release.json"))
            build_finished = info["finished"]
        if ran_runtime:
            runtime_images.append((runtime_image_tags(profile, mode), info["images"]))
        if output:
            proofs.append(
                {
                    "run_id": run_id,
                    "mode": mode,
                    "profile": profile,
                    "status": report["status"],
                    "finished": info["finished"],
                    "host": info["host"],
                    "manifest_sha256": manifest.read_entry(root, "manifest.sha256")
                    .decode()
                    .strip(),
                    "test_counts": report["test_counts"],
                }
            )
    static_keys = {
        "lint",
        "unit",
        "determinism",
        "secrets",
        "matrix",
        "candidate",
        "target-images",
        "preflight-observed-block",
    }
    explicit = {
        key: results.aggregate([receipts.get(key) for receipts in per_profile.values()])
        for key in static_keys
    }
    if explicit["target-images"] == results.PASS:
        try:
            verify_build(build_witness, runtime_images)
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            explicit["target-images"] = results.BLOCKED
    quality_inputs = {quality.get(name) for name in ("validate", "static", "userspace", "unit")}
    if results.FAIL in quality_inputs:
        core = results.FAIL
    elif (
        quality.get("userspace") == results.PASS
        and explicit["candidate"] == results.PASS
        and any(quality.get(name) == results.PASS for name in ("validate", "static"))
    ):
        core = results.PASS
    else:
        core = results.BLOCKED
    explicit.update({"release-quality": core, "sanitized-evidence": results.PASS})
    for profile, start in chain_starts.items():
        if per_profile[profile]["release-chain"] == results.PASS and (
            not build_finished
            or datetime.fromisoformat(start) < datetime.fromisoformat(build_finished)
        ):
            per_profile[profile]["release-chain"] = results.INCONCLUSIVE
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
    overall = summary.aggregate_acceptance(verdicts)
    for states in verdicts.values():
        states["Z03"] = overall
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
    if output:
        from automation.release_candidate import CANDIDATE, MANIFEST, sha256

        document = {
            "version": 1,
            "candidate": CANDIDATE,
            "commit": current["commit"],
            "source_manifest_sha256": sha256((ROOT / MANIFEST).read_bytes()),
            "configuration_sha256": current["configuration_hash"],
            "dependency_lock_sha256": current["dependency_lock_hash"],
            "evaluated": datetime.now(UTC).isoformat(),
            "reports": proofs,
            "target_image_security": explicit["target-images"],
            "target_images": {
                tag: {"id": row["id"], "platform": row["platform"]}
                for tag, row in build_witness["images"].items()
            }
            if explicit["target-images"] == results.PASS
            else {},
            **data,
        }
        with output.open("x", encoding="utf-8") as stream:
            stream.write(json.dumps(document, indent=2) + "\n")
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
            return release(args.run_id, args.output)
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
