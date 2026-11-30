"""Verify a dated Ubuntu snapshot and simulate its package dependency plans."""

import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory

from automation.runtime import SUITES, LabError, gate, pinned_packages, run
from automation.stage02 import ROOT

ORIGIN = "https://snapshot.ubuntu.com/ubuntu/"
KEYRING = Path("/usr/share/keyrings/ubuntu-archive-keyring.gpg")
COMPONENTS = ("main", "universe")
IMAGE_PLANS = {
    "base": ("common",),
    "accel-builder": ("build", "accel_build"),
    "odhcp-builder": ("build",),
    "bng": ("common", "accel_runtime"),
    "cpe": ("common", "cpe"),
    "router": ("common", "router"),
    "cgnat": ("common", "cgnat"),
    "endpoint": ("common", "endpoint"),
    "monitoring": ("common", "monitoring"),
}
RESOLVED_SECTIONS = ("apt_snapshot", "host_packages", "image_packages")


def atomic_write(path, content):
    """Write beside the destination so replacement stays on the same filesystem."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(content.encode())
            stream.flush()
            os.fsync(stream.fileno())
            os.chmod(temporary, path.stat().st_mode & 0o777 if path.exists() else 0o644)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def verified_release(path, suite, work):
    output = work / f"{suite}.release"
    try:
        if shutil.which("gpgv"):
            run("gpgv", "--keyring", KEYRING, "--output", output, path)
        else:
            home = work / "verification-keyring"
            home.mkdir(mode=0o700, exist_ok=True)
            run(
                "gpg",
                "--homedir",
                home,
                "--batch",
                "--no-options",
                "--no-default-keyring",
                "--keyring",
                KEYRING,
                "--no-auto-key-retrieve",
                "--output",
                output,
                "--decrypt",
                path,
            )
    except (LabError, OSError) as exc:
        raise LabError(f"{suite}: Ubuntu archive signature could not be verified: {exc}") from exc
    payload = output.read_text()
    for field, value in (("Origin", "Ubuntu"), ("Suite", suite), ("Codename", "noble")):
        if not re.search(rf"^{field}: {value}$", payload, re.M):
            raise LabError(f"{suite}: signed metadata has unexpected {field}")
    arch = re.search(r"^Architectures: (.*)$", payload, re.M)
    if arch is None or "amd64" not in arch[1].split():
        raise LabError(f"{suite}: signed metadata does not support amd64")
    sha_section = re.search(r"^SHA256:\n((?:[ \t]+[^\n]+\n)+)", payload, re.M)
    if sha_section is None:
        raise LabError(f"{suite}: signed SHA256 package indexes missing")
    indexes = {}
    for digest, size, name in (line.split() for line in sha_section[1].splitlines()):
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            indexes[name] = (digest, int(size))
    required = {f"{component}/binary-amd64/Packages" for component in COMPONENTS}
    if not required <= indexes.keys():
        raise LabError(f"{suite}: signed indexes missing {sorted(required - indexes.keys())}")
    return hashlib.sha256(path.read_bytes()).hexdigest(), {name: indexes[name] for name in required}


def check_index(index, expected):
    # apt-helper decodes the exact index retained by APT, including its lz4 cache format.
    process = subprocess.Popen(
        ["/usr/lib/apt/apt-helper", "cat-file", index], stdout=subprocess.PIPE
    )
    digest = hashlib.sha256()
    size = 0
    with process.stdout:
        for chunk in iter(lambda: process.stdout.read(1024 * 1024), b""):
            size += len(chunk)
            digest.update(chunk)
    if process.wait() != 0 or (digest.hexdigest(), size) != expected:
        raise LabError(f"checksum or size mismatch for authenticated package index {index.name}")


def package_plan(output, requested):
    resolved = {}
    for line in output.splitlines():
        if not line.startswith("Inst "):
            continue
        match = re.fullmatch(r"Inst (\S+) \((\S+) .*\[(\w+)\]\)(?: \[[^\]]*\])?", line)
        if not match:
            raise LabError(f"unrecognized APT install record: {line}")
        name, version, arch = match.groups()
        if arch not in {"amd64", "all"}:
            raise LabError(f"unsupported package architecture for {name}: {arch}")
        resolved[name.removesuffix(":amd64")] = f"{name.split(':')[0]}:{arch}={version}"
    missing = set(requested) - resolved.keys()
    if missing:
        raise LabError(f"APT plan missing required packages: {', '.join(sorted(missing))}")
    return sorted(resolved.values())


def verify(stage, work, evidence):
    timestamp = stage["apt_snapshot"]["timestamp"]
    if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", timestamp):
        raise LabError("invalid Ubuntu snapshot timestamp")
    if (
        tuple(stage["apt_snapshot"]["suites"]) != SUITES
        or tuple(stage["apt_snapshot"]["components"]) != COMPONENTS
    ):
        raise LabError("unexpected Ubuntu snapshot suites or components")
    if stage["apt_snapshot"]["source"] != ORIGIN:
        raise LabError("the resolver requires the official dated Ubuntu Snapshot origin")
    if platform.machine() != "x86_64":
        raise LabError(f"unsupported resolver architecture: {platform.machine()} (needs x86_64)")
    if not KEYRING.is_file():
        raise LabError(f"official Ubuntu archive keyring missing at {KEYRING}")

    lists = work / "lists"
    lists.mkdir()
    status = work / "status"
    status.touch()
    sources = work / "snapshot.sources"
    sources.write_text(
        f"Types: deb\nURIs: {ORIGIN}{timestamp}/\nSuites: {' '.join(SUITES)}\n"
        f"Components: {' '.join(COMPONENTS)}\nArchitectures: amd64\n"
        f"Signed-By: {KEYRING}\nCheck-Valid-Until: no\n"
    )
    empty = work / "empty"
    empty.mkdir()
    config = work / "apt.conf"
    config.write_text(
        f'Dir::Etc::parts "{empty}";\nDir::Etc::main "/dev/null";\n'
        f'Dir::Etc::sourcelist "{sources}";\nDir::Etc::sourceparts "{empty}";\n'
        f'Dir::State::lists "{lists}";\nDir::State::status "{status}";\n'
        f'Dir::Cache "{work}";\nDir::Etc::preferences "/dev/null";\n'
        f'Dir::Etc::preferencesparts "{empty}";\n'
        'APT::Architecture "amd64";\nAPT::Architectures { "amd64"; };\n'
        'APT::Update::Error-Mode "any";\nAcquire::Languages "none";\n'
        'Acquire::PDiffs "false";\nAcquire::https::Timeout "30";\nAcquire::Retries "0";\n'
    )
    env = {**os.environ, "APT_CONFIG": str(config), "LC_ALL": "C"}
    # Authenticated downloads only. APT also checks the signed index hashes during update.
    try:
        run("/usr/bin/apt-get", "update", timeout=900, env=env)
    except (LabError, OSError) as exc:
        raise LabError(
            f"could not download or authenticate Ubuntu Snapshot metadata: {exc}"
        ) from exc
    hashes = {}
    for suite in SUITES:
        release_paths = list(lists.glob(f"*_dists_{suite}_InRelease"))
        if len(release_paths) != 1:
            raise LabError(f"{suite}: expected exactly one authenticated InRelease")
        digest, indexes = verified_release(release_paths[0], suite, work)
        for name, expected in sorted(indexes.items()):
            paths = list(lists.glob(f"*_dists_{suite}_{name.replace('/', '_')}*"))
            if len(paths) != 1:
                raise LabError(f"{suite}: missing or ambiguous package index {name}")
            check_index(paths[0], expected)
        hashes[suite] = digest
        evidence["suites"][suite] = {
            "inrelease_sha256": digest,
            "indexes": {
                name: {"sha256": expected[0], "size": expected[1]}
                for name, expected in sorted(indexes.items())
            },
        }

    def simulate(packages):
        if not packages or not all(re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", p) for p in packages):
            raise LabError("invalid or empty package selection")
        result = run(
            "/usr/bin/apt-get",
            "--simulate",
            "--no-install-recommends",
            "install",
            *packages,
            env=env,
            timeout=180,
        )
        return package_plan(result.stdout, packages)

    host = simulate(stage["host_packages"]["packages"])
    evidence["package_plans"]["host"] = host
    images = {}
    for plan, groups in IMAGE_PLANS.items():
        names = sorted({name for group in groups for name in stage["image_packages"][group]})
        images[plan] = simulate(names)
        evidence["package_plans"][plan] = images[plan]
    if record := stage.get("stage05_packages"):
        stage05 = {}
        for role in ("aaa", "database", "nas"):
            inherited = stage["image_packages"]["common"]
            if role == "nas":
                inherited = [*inherited, *stage["image_packages"]["accel_runtime"]]
            stage05[role] = simulate(sorted(set(inherited + record[role])))
        radius = pinned_packages(stage05["aaa"], ["freeradius"])[0].split("=", 1)[1]
        if (
            not radius.startswith("3.2.")
            or run(
                "dpkg",
                "--compare-versions",
                radius,
                "ge",
                record["freeradius_minimum"],
                check=False,
            ).returncode
        ):
            raise LabError("FreeRADIUS snapshot candidate lacks the required 3.2 security options")
        evidence["package_plans"].update({f"stage05-{key}": val for key, val in stage05.items()})
        images["stage05"] = stage05
    return hashes, host, images


def candidate_lock(original, hashes, host, images, timestamp):
    aaa = images.get("stage05")
    images = {name: plan for name, plan in images.items() if name != "stage05"}
    values = {
        "apt_snapshot": {"status": "VERIFIED", "inrelease_sha256": hashes, "timestamp": timestamp},
        "host_packages": {"status": "VERIFIED", "resolved": host},
        "image_packages": {"status": "VERIFIED", "resolved": images},
    }
    remove = {"status", "reason", "inrelease_sha256", "resolved", "timestamp"}
    sections = re.split(r"(?=^\[)", original, flags=re.M)
    for index, section in enumerate(sections):
        match = re.match(r"\[stage02\.([a-z_]+)\]\n", section)
        if not match or match[1] not in values:
            continue
        block = values[match[1]]
        lines = [
            line
            for line in section[match.end() :].splitlines()
            if line.split("=", 1)[0].strip() not in remove
        ]
        for key, value in block.items():
            rendered = json.dumps(value)
            if isinstance(value, dict):
                rendered = (
                    "{ "
                    + ", ".join(
                        f"{json.dumps(k)} = {json.dumps(v)}" for k, v in sorted(value.items())
                    )
                    + " }"
                )
            lines.append(f"{key} = {rendered}")
        sections[index] = match[0] + "\n".join(lines).strip("\n") + "\n\n"
    if aaa is not None:
        for index, section in enumerate(sections):
            if not section.startswith("[stage05.packages]\n"):
                continue
            lines = [
                line
                for line in section.splitlines()
                if line.split("=", 1)[0].strip() not in {"status", "reason", "resolved"}
            ]
            inline = ", ".join(f"{key} = {json.dumps(val)}" for key, val in aaa.items())
            sections[index] = (
                "\n".join([*lines, 'status = "VERIFIED"', f"resolved = {{ {inline} }}"]) + "\n\n"
            )
    candidate = "".join(sections)
    parsed = tomllib.loads(candidate)
    for key, block in values.items():
        if any(parsed["stage02"][key].get(field) != value for field, value in block.items()):
            raise LabError(f"candidate lock failed validation for {key}")
    gate(parsed, "images")
    gate(parsed, "host")
    if aaa is not None:
        gate(parsed, "aaa")
    return candidate


def resolve(lock_path, generated, apply=False, timestamp=None):
    generated.mkdir(parents=True, exist_ok=True)
    with (generated / ".dependency-resolution.lock").open("a") as mutex:
        try:
            fcntl.flock(mutex, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LabError("another dependency resolution is in progress") from exc
        resolve_locked(lock_path, generated, apply, timestamp)


def resolve_locked(lock_path, generated, apply, timestamp):
    candidate_path = generated / "versions.candidate.lock"
    report_path = generated / "dependency-verification.json"
    evidence = {
        "package_verification": "BLOCKED",
        "image_builds": "NOT RUN",
        "suites": {},
        "package_plans": {},
        "lock_applied": False,
    }
    candidate_path.unlink(missing_ok=True)
    try:
        original = lock_path.read_text()
        locked = tomllib.loads(original)
        stage = locked["stage02"]
        if "stage05" in locked:
            stage["stage05_packages"] = locked["stage05"]["packages"]
        if timestamp is not None:
            stage["apt_snapshot"]["timestamp"] = timestamp
        timestamp = stage["apt_snapshot"]["timestamp"]
        evidence["snapshot_timestamp"] = timestamp
        with TemporaryDirectory() as directory:
            hashes, host, images = verify(stage, Path(directory), evidence)
        candidate = candidate_lock(original, hashes, host, images, timestamp)
        atomic_write(candidate_path, candidate)
        evidence["package_verification"] = "PASS"
        if apply:
            if lock_path.read_text() != original:
                raise LabError("versions.lock changed during resolution; rerun verification")
            atomic_write(lock_path, candidate)
            evidence["lock_applied"] = True
    except (LabError, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        evidence["error"] = str(exc)
        raise LabError(str(exc)) from exc
    finally:
        atomic_write(report_path, json.dumps(evidence, indent=2) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--snapshot", metavar="YYYYMMDDTHHMMSSZ")
    args = parser.parse_args()
    output = ROOT / "generated"
    try:
        resolve(ROOT / "versions.lock", output, args.apply, args.snapshot)
    except (LabError, OSError) as exc:
        print(
            f"Dependency resolution blocked: {exc}\n"
            f"Report: {output / 'dependency-verification.json'}",
            file=sys.stderr,
        )
        return 1
    print(f"Verified package plans and candidate lock: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
