"""Run the existing ISP fixtures under a single explicit evidence contract."""

import argparse
import fcntl
import hashlib
import json
import os
import platform
import re
import selectors
import shutil
import signal
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from jsonschema import ValidationError

from automation.ipam.validate import DEFAULT_INVENTORY, load_inventory
from automation.log_pipeline import atomic_bytes
from automation.nat_allocator.allocator import allocate
from automation.nat_events import atomic_json
from automation.reporting import manifest, matrix, results, summary
from automation.runtime import LabError
from automation.stage02 import ROOT

STATE = Path("/var/lib/isp-bng-lab")
ARTIFACTS = ROOT / "artifacts"
TEST_PY = (sys.executable, "-m", "pytest")
LIFECYCLE = (sys.executable, "-m", "automation.lifecycle")
MAX_LOG = 1024 * 1024
RUNTIME_MODES = {"smoke", "full", "resilience", "security", "performance", "scale"}
CHECKS = (
    "check-topology",
    "check-access",
    "check-pppoe",
    "check-aaa",
    "check-cgnat",
    "check-ipv4-routes",
    "check-ipv6",
    "check-ipv6-routes",
    "check-bgp",
    "check-routing-policy",
    "check-qos",
    "check-security",
    "check-session-policy",
    "check-resilience",
    "check-supply-chain",
    "check-monitoring",
    "check-metrics",
    "check-dashboards",
    "check-logging",
)
REFS = (
    ("postgresql", ("test_database_userspace.py",), ("ISP_AAA_TEST_PG_BIN",)),
    (
        "freeradius",
        ("test_radius_userspace.py",),
        ("ISP_AAA_TEST_PG_BIN", "ISP_AAA_TEST_FREERADIUS", "ISP_AAA_TEST_RADCLIENT"),
    ),
    ("accel-source", ("test_accel_patch_userspace.py",), ("ISP_AAA_TEST_ACCEL_ARCHIVE",)),
    ("frr-iperf", ("test_stage08_reference.py",), ("ISP_STAGE08_REFERENCE",)),
    (
        "monitoring-userspace",
        ("test_monitoring.py", "-m", "userspace"),
        ("ISP_MONITORING_REFERENCE",),
    ),
)


@dataclass(frozen=True)
class Suite:
    id: str
    argv: tuple
    requirements: tuple = ()
    env: tuple = ()
    timeout: int = 240
    pytest: bool = False
    runtime: bool = False
    optional: bool = False


def pytest_suite(name, path, *, env=(), requires=(), runtime=False, timeout=1200, options=()):
    return Suite(name, (*TEST_PY, *path, *options), requires, tuple(env), timeout, True, runtime)


def mk(name, *targets):
    return Suite(name, ("make", f"PYTHON={sys.executable}", *targets), timeout=360)


def runtime_suites(profile, subscribers):
    def run(name, path, flag, value=None, *, options=(), extra=(), timeout=1500):
        return pytest_suite(
            name,
            (f"tests/{path}",),
            env=((flag, value or profile), *extra),
            runtime=True,
            timeout=timeout,
            options=options,
        )

    full = profile == "full"
    main = [
        run(
            "full-lifecycle" if full else "lifecycle",
            "integration/test_lifecycle.py",
            "ISP_LAB_INTEGRATION",
            "1",
            extra=(("ISP_VALIDATION_LIFECYCLE_PROFILE", profile),),
            options=("-k", "test_smoke_lifecycle"),
        ),
        run(
            "release-chain",
            "integration/test_lifecycle.py",
            "ISP_LAB_INTEGRATION",
            "1",
            extra=(("ISP_VALIDATION_LIFECYCLE_PROFILE", profile),),
            options=("-k", "test_release_chain"),
        ),
        run("l2", "integration/test_vlan.py", "ISP_LAB_L2_PROFILE"),
        run(
            "pppoe",
            "integration/test_pppoe.py",
            "ISP_PPP_PROFILE",
            extra=(("ISP_PPP_FULL", "1" if full else "0"),),
        ),
        *[
            run(name, f"integration/test_{name}.py", "ISP_AAA_PROFILE")
            for name in ("radius", "accounting", "coa")
        ],
        run(
            "cgnat",
            "integration/test_cgnat.py",
            "ISP_CGNAT_PROFILE",
            options=("-k", "not conntrack_table_limit"),
        ),
        run(
            "exhaustion",
            "integration/test_cgnat.py",
            "ISP_CGNAT_PROFILE",
            options=("-k", "conntrack_table_limit"),
            extra=(("ISP_CGNAT_EXHAUSTION", "1"),),
        ),
        run("pd", "integration/test_ipv6_pd.py", "ISP_IPV6_PROFILE"),
        run(
            "dual-stack",
            "integration/test_dual_stack.py",
            "ISP_IPV6_PROFILE",
            options=() if full else ("-k", "not edge_rejects"),
        ),
        run("bgp", "integration/test_bgp.py", "ISP_BGP_PROFILE"),
    ]
    main = [
        Suite("aaa", item.argv, item.requirements, item.env, item.timeout, True, True)
        if item.id == "radius"
        else item
        for item in main
    ]
    security = run("security", "security/test_security_runtime.py", "ISP_STAGE09_SECURITY")
    resilience = run("resilience", "resilience/test_bng_reconnect.py", "ISP_STAGE09_RESILIENCE")
    performance = run(
        "performance",
        "performance/test_qos.py",
        "ISP_QOS_PROFILE",
        timeout=3600,
        extra=(("ISP_QOS_SUBSCRIBER_CAPACITY", "1"),),
    )
    monitoring = run(
        "monitoring",
        "integration/test_monitoring.py",
        "ISP_MONITORING_FULL",
        "1",
        options=("-k", "owned_full_exercise"),
        extra=(("ISP_MONITORING_EXERCISE", "1"),),
        timeout=2400,
    )
    scale = [
        run(
            f"scale-{size}",
            "performance/test_scale.py",
            "ISP_SCALE_SUBSCRIBERS",
            str(size),
            timeout=1500,
        )
        for size in (10, 25, 50, 100)
        if size <= subscribers
    ]
    return {
        "smoke": [*main, security],
        "full": [*main, security, resilience, monitoring],
        "security": [security],
        "resilience": [resilience],
        "performance": [performance],
        "scale": [
            run(
                "scale-six",
                "integration/test_cgnat.py",
                "ISP_CGNAT_PROFILE",
                options=("-k", "test_n01_n02_n03"),
                extra=(("ISP_CGNAT_CAPACITY", "1"),),
            ),
            *scale,
        ],
    }


def plan(mode, profile, subscribers=10):
    static = [
        mk("lint", "lint"),
        mk("determinism", "check-config"),
        mk("static-config", *CHECKS),
        Suite("tooling", (sys.executable, "-m", "automation.static_checks"), timeout=240),
        Suite(
            "secrets",
            (
                sys.executable,
                "-m",
                "automation.reporting.secrets",
                os.environ.get("GITLEAKS", "gitleaks"),
            ),
            ("tool:gitleaks",),
        ),
        Suite(
            "alerts",
            ("make", f"PYTHON={sys.executable}", "check-alerts"),
            ("tool:promtool",),
        ),
        Suite("matrix", (sys.executable, "-m", "automation.reporting.cli", "matrix")),
        mk("candidate", "check-release"),
        pytest_suite("unit", ("tests/unit",), timeout=300),
    ]
    if mode in RUNTIME_MODES:
        return runtime_suites(profile, subscribers)[mode]
    if mode in {"static", "validate"}:
        return static
    if mode == "unit":
        return [static[-1]]
    if mode == "userspace":
        return [
            pytest_suite(
                name,
                tuple(f"tests/integration/{p}" if p.endswith(".py") else p for p in parts),
                requires=req,
            )
            for name, parts, req in REFS
        ]
    if mode == "service-config":
        return [mk("service-config", *CHECKS)]
    if mode == "build":
        return [mk("target-images", "security-scan")]
    raise ValueError("invalid validation mode")


def terminate_group(child):
    try:
        os.killpg(child.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        child.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    # An exited launcher may still have children holding the output pipe.
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait(timeout=5)


def execute(argv, env, timeout, *, cwd=ROOT):
    start = time.monotonic()
    output = bytearray()
    with (
        subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        ) as child,
        selectors.DefaultSelector() as selector,
    ):
        selector.register(child.stdout, selectors.EVENT_READ)
        try:
            while selector.get_map():
                left = timeout - (time.monotonic() - start)
                if left <= 0 or not selector.select(left):
                    raise subprocess.TimeoutExpired(argv[0], timeout)
                chunk = os.read(child.stdout.fileno(), 65536)
                if not chunk:
                    selector.unregister(child.stdout)
                output.extend(chunk[: max(0, MAX_LOG - len(output))])
            code = child.wait(timeout=max(0.001, timeout - (time.monotonic() - start)))
        except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
            terminate_group(child)
            return (
                child.returncode,
                bytes(output),
                "interrupted" if isinstance(exc, KeyboardInterrupt) else "timeout",
            )
    return code, bytes(output), ""


def fingerprint():
    lock = (ROOT / "versions.lock").read_bytes()
    inventory = DEFAULT_INVENTORY.read_bytes()

    def git(*argv):
        return subprocess.check_output(("git", *argv), cwd=ROOT, timeout=12).decode().strip()

    return {
        "commit": git("rev-parse", "HEAD"),
        "dirty": bool(git("status", "--porcelain")),
        "inventory_hash": hashlib.sha256(inventory).hexdigest(),
        "configuration_hash": hashlib.sha256(
            inventory + lock + (ROOT / "tests/matrix.yml").read_bytes()
        ).hexdigest(),
        "dependency_lock_hash": hashlib.sha256(lock).hexdigest(),
        "mapping_digests": {p: allocate(load_inventory(), p).digest for p in ("smoke", "full")},
    }


def outcome(
    name,
    status,
    *,
    code=None,
    reason="",
    evidence=results.NOT_RUN,
    execution=None,
    cleanup=results.NOT_RUN,
    seconds=0,
    tests=(),
):
    return {
        "id": name,
        "status": status,
        "exit": code,
        "reason": reason,
        "evidence": evidence,
        "execution": execution or status,
        "cleanup": cleanup,
        "seconds": round(seconds, 6),
        "tests": list(tests),
    }


def child_environment():
    return {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("ISP_")
        or key
        in {dependency for _, _, requirements in REFS for dependency in requirements}
        | {"ISP_AAA_TEST_RADIUS_LIBDIR", "ISP_AAA_TEST_RADIUS_DICTIONARY"}
    }


def runtime_scope(path, run_id):
    """Read only the session marker placed by the existing lifecycle."""
    try:
        row = json.loads((path / "instance.json").read_text())
        return (
            row
            if row.get("validation_run") == run_id
            and re.fullmatch(r"[a-f0-9]{32}", row.get("instance", ""))
            and row.get("profile") == path.name
            else None
        )
    except (OSError, ValueError):
        return None


@contextmanager
def exclusive():
    from automation.lifecycle import lab_lock

    # Reuse the existing protected state directory. The lifecycle lock itself
    # remains available to protocol reconcilers and fixture child processes.
    with lab_lock(wait=2):
        fd = os.open(STATE / "validation.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise LabError("another validation run owns the lab reservation") from exc
        yield


def cleanup(profile, run_id, retain):
    path = STATE / profile
    if not path.exists():
        return results.PASS, None
    owner = runtime_scope(path, run_id)
    if not owner:
        return results.BLOCKED, None
    if retain:
        return results.SKIPPED, None
    code, _, issue = execute(
        (*LIFECYCLE, "destroy", "--apply", "--profile", profile, "--instance", owner["instance"]),
        {**child_environment(), "ISP_VALIDATION_RUN": run_id},
        180,
    )
    return (results.PASS if code == 0 and not issue and not path.exists() else results.FAIL), code


def run_suite(suite, root, profile, run_id, retain, env):
    id_ = suite.id
    for prerequisite in suite.requirements:
        if prerequisite.startswith("tool:"):
            tool = prerequisite.removeprefix("tool:")
            unavailable = not shutil.which(env.get(tool.upper(), tool))
        else:
            location = env.get(prerequisite)
            unavailable = not location or not Path(location).exists()
        if unavailable:
            return outcome(id_, results.BLOCKED, reason=f"missing {prerequisite}"), [], []
    argv = list(suite.argv)
    env = {**env, **dict(suite.env)}
    commands = []
    raw_junit = root / "private" / f"raw-{id_}.xml"
    if suite.pytest:
        argv += [f"--junitxml={raw_junit}", "-o", "junit_logging=no", "-o", "xfail_strict=true"]
    if suite.runtime:
        if any((STATE / p).exists() for p in ("smoke", "full")):
            return outcome(id_, results.BLOCKED, reason="preexisting lab preserved"), [], []
        argv += ["-x", f"--basetemp={root / 'private' / ('pytest-' + id_)}"]
        env.update(
            {
                "ISP_VALIDATION_RUN": run_id,
                "ISP_VALIDATION_RETAIN": "1" if retain else "0",
                "ISP_VALIDATION_TEST_TIMEOUT": str(min(suite.timeout - 20, 850)),
                "ISP_VALIDATION_ARTIFACT_DIR": str(root / "private"),
            }
        )
    started = time.monotonic()
    try:
        code, output, issue = execute(argv, env, suite.timeout)
    except OSError:
        code, output, issue = None, b"", "command unavailable"
    commands.append(
        {"id": id_, "program": Path(argv[0]).name, "exit": code, "arguments": list(suite.argv[1:])}
    )
    name = f"private/{id_}.log"
    atomic_bytes(root / name, output)
    artifacts = [name]
    status = results.PASS if code == 0 and not issue else results.FAIL
    if code is None:
        status = results.BLOCKED
    cases, evidence = [], results.PASS
    if suite.pytest:
        try:
            os.chmod(raw_junit, 0o600, follow_symlinks=False)
            cases = results.parse_junit(manifest.read_entry(root, f"private/{raw_junit.name}"))
            case_state = results.aggregate(row["status"] for row in cases)
            if status == results.PASS:
                status = case_state
            junit = f"junit-{id_}.xml"
            atomic_bytes(root / junit, results.junit_for_report(cases))
            artifacts.append(junit)
        except (OSError, ValueError):
            evidence = results.INCONCLUSIVE
            if status == results.PASS:
                status = results.INCONCLUSIVE
        finally:
            raw_junit.unlink(missing_ok=True)
    execution = status
    teardown = results.NOT_RUN
    if id_.startswith("scale-") and id_ != "scale-six":
        measurement = f"private/{id_}.json"
        if (root / measurement).exists():
            artifacts.append(measurement)
        if status == results.PASS:
            status, issue = (
                results.INCONCLUSIVE,
                "access verified; end-to-end scale evidence missing",
            )
    if suite.runtime:
        evidence_root = root / "private" / ("pytest-" + id_)
        items = [
            file.relative_to(root).as_posix()
            for file in sorted(evidence_root.rglob("*"))
            if file.suffix in {".json", ".jsonl", ".log", ".pcap", ".pcapng"}
        ]
        if len(items) > 768:
            evidence = results.INCONCLUSIVE
        for item in items[:768]:
            try:
                manifest.describe(root, item, "private")
            except (ValueError, OSError):
                evidence = results.INCONCLUSIVE
            else:
                artifacts.append(item)
        if status == results.PASS and evidence != results.PASS:
            status = results.INCONCLUSIVE
        teardown, cleanup_exit = cleanup(profile, run_id, retain and status != results.PASS)
        commands.append({"id": f"cleanup-{id_}", "program": "lifecycle", "exit": cleanup_exit})
        status = results.aggregate((status, teardown))
    return (
        outcome(
            id_,
            status,
            code=code,
            reason=issue,
            evidence=evidence,
            execution=execution,
            cleanup=teardown,
            seconds=time.monotonic() - started,
            tests=cases,
        ),
        artifacts,
        commands,
    )


def preflight(profile, env, root, *, probe=False):
    ident = "namespace-probe" if probe else "preflight"
    start = time.monotonic()
    args = (
        *LIFECYCLE,
        "preflight",
        "--profile",
        profile,
        "--bgp",
        *(("--probe",) if probe else ()),
    )
    code, output, issue = execute(args, env, 115)
    name = f"private/{ident}.log"
    atomic_bytes(root / name, output)
    blocked = [
        line.partition(":")[0][8:]
        for line in output.decode(errors="replace").splitlines()
        if re.fullmatch(r"BLOCKED [A-Za-z0-9_. /-]+:.*", line)
    ]
    state = (
        results.PASS if code == 0 and not issue else results.BLOCKED if blocked else results.FAIL
    )
    # Only fixed-format prerequisite labels enter the operational summary.
    return (
        outcome(
            ident,
            state,
            code=code,
            reason=", ".join(blocked)[:512] or issue,
            evidence=results.PASS if blocked or code == 0 else results.INCONCLUSIVE,
            seconds=time.monotonic() - start,
        ),
        name,
    )


def image_plan(profile, mode):
    from automation.topology import make_plan

    selected = make_plan(profile, load_inventory())
    selected.update(cgnat=True, bgp=True, monitoring=mode in {"full", "build"})
    return selected


def runtime_image_tags(profile, mode):
    from automation.stage02 import image_family, image_name

    plan = image_plan(profile, mode)
    return {image_name(image_family(plan, row["role"])) for row in plan["nodes"].values()}


def ensure_images(profile, mode):
    from automation.images import verify_images

    controllers = Path("/sys/fs/cgroup/cgroup.controllers")
    if not controllers.is_file() or not {"cpu", "memory", "pids"} <= set(
        controllers.read_text().split()
    ):
        raise LabError("required cgroup v2 controllers unavailable")
    verified = verify_images(image_plan(profile, mode))
    from automation.runtime import docker

    evidence = {}
    for image, image_id in verified.items():
        row = json.loads(docker("image", "inspect", image_id, timeout=5).stdout)[0]
        digests = [value.rsplit("@", 1)[-1] for value in row.get("RepoDigests", [])]
        evidence[image] = {"id": image_id, "digest": digests[0] if digests else None}
    return evidence


def iso():
    return datetime.now(UTC).isoformat()


def operational_files(root, artifact_names):
    return [
        manifest.describe(root, name, "private" if name.startswith("private/") else "operational")
        for name in sorted(set(artifact_names))
    ]


def save(root, args, initial, started, clock, states, paths, commands, images, receipts):
    final = fingerprint()
    if final != initial:
        initial = {**initial, "dirty": True}
        states.append(
            outcome(
                "checkout-witness",
                results.INCONCLUSIVE,
                reason="checkout changed during validation",
            )
        )
    rows = matrix.matrix()
    status = results.aggregate(row["status"] for row in states)
    ended = time.monotonic()
    value = summary.document(
        root.name,
        args.mode,
        args.profile,
        status,
        states,
        matrix.evaluate(rows, receipts, args.profile),
        ended - clock,
    )
    manifest.validate_document("validation-summary", value)
    atomic_json(root / "summary.json", value)
    atomic_json(root / "coverage.json", value["acceptance"])
    atomic_json(
        root / "blockers.json",
        {row["id"]: row["reason"] for row in states if row["status"] == results.BLOCKED},
    )
    atomic_bytes(
        root / "report.md", summary.markdown(value, initial["commit"], initial["dirty"]).encode()
    )
    atomic_bytes(
        root / "commands.jsonl", "".join(json.dumps(row) + "\n" for row in commands).encode()
    )
    if args.mode in {"performance", "scale"}:
        atomic_json(
            root / "performance.json",
            {
                "mode": args.mode,
                "status": status,
                "measurement_artifacts": [p for p in paths if p.endswith(".json")],
                "suites": {row["id"]: row["status"] for row in states},
            },
        )
        paths.append("performance.json")
    identities = {
        "python": platform.python_version(),
        "pytest": __import__("pytest").__version__,
    }
    for tool in ("promtool", "gitleaks"):
        tool_path = shutil.which(os.environ.get(tool.upper(), tool))
        if tool_path:
            try:
                code, data, _ = execute(
                    (tool_path, "--version" if tool == "promtool" else "version"),
                    child_environment(),
                    4,
                )
                if code == 0 and data:
                    identities[tool] = data.decode(errors="replace").splitlines()[0][:180]
            except OSError:
                pass
    document = {
        "version": 1,
        "run_id": root.name,
        "repository": "ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab",
        **initial,
        "profile": args.profile,
        "mode": args.mode,
        "started": started,
        "finished": iso(),
        "seconds": ended - clock,
        "complete": True,
        "status": status,
        "images": images,
        "host": {
            "system": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
            "distribution": platform.freedesktop_os_release().get("PRETTY_NAME", "unknown"),
        },
        "tools": identities,
        "commands": "commands.jsonl",
        "acceptance_ids": list(rows),
        "artifacts": operational_files(
            root,
            [
                *paths,
                "summary.json",
                "report.md",
                "commands.jsonl",
                "coverage.json",
                "blockers.json",
            ],
        ),
    }
    manifest.seal(root, document)
    manifest.verify(root)
    print(f"{status} run {root.name} {root / 'report.md'}")
    return results.EXIT_CODES[status]


def install_signal_handler():
    def interrupt(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--mode",
        choices=sorted(
            {
                "validate",
                "unit",
                "static",
                "userspace",
                "build",
                "service-config",
                *RUNTIME_MODES,
            }
        ),
        default="static",
    )
    parser.add_argument("--profile", choices=("smoke", "full"), default="smoke")
    parser.add_argument("--subscribers", type=int, choices=(10, 25, 50, 100), default=10)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--plan", action="store_true")
    parser.add_argument("--retain-on-failure", action="store_true")
    parser.add_argument("--run-id", default=None)
    args = parser.parse_args()
    if (
        args.mode in {"full", "resilience", "performance", "scale"}
        and args.profile != "full"
        or args.mode == "smoke"
        and args.profile != "smoke"
    ):
        parser.error("mode and profile disagree")
    suites = plan(args.mode, args.profile, args.subscribers)
    if args.plan:
        if args.mode in RUNTIME_MODES:
            print(
                "Prerequisites: explicit apply, observational and active preflight, "
                "verified images, empty profiles"
            )
        elif args.mode == "build":
            print("Prerequisites: explicit apply, signed target dependencies, local Docker")
        else:
            print("Unprivileged validation scope")
        for suite in suites:
            requirements = f" needs={','.join(suite.requirements)}" if suite.requirements else ""
            print(f"{suite.id} {' '.join(suite.argv)} ({suite.timeout}s){requirements}")
        return 0
    run_id = args.run_id or uuid.uuid4().hex
    if not manifest.RUN.fullmatch(run_id):
        parser.error("run ID must be 32 lowercase hexadecimal digits")
    install_signal_handler()
    rows, paths, commands, images = [], [], [], {}
    receipts = {}
    root = ARTIFACTS / run_id
    started, clock = iso(), time.monotonic()
    try:
        ARTIFACTS.mkdir(exist_ok=True)
        if ARTIFACTS.is_symlink():
            raise ValueError("unsafe artifacts root")
        root.mkdir(mode=0o700)
        (root / "private").mkdir(mode=0o700)
        initial = fingerprint()
        env = child_environment()
        mutating = args.mode in {*RUNTIME_MODES, "build"}
        if mutating and not args.apply:
            rows.append(outcome("authorization", results.BLOCKED, reason="explicit apply required"))
        elif args.mode in RUNTIME_MODES:
            observable, name = preflight(args.profile, env, root)
            rows.append(observable)
            paths.append(name)
            commands.append({"id": "preflight", "program": "lifecycle", "exit": observable["exit"]})
            receipts["preflight"] = observable["status"]
            if observable["status"] == results.BLOCKED and observable["exit"] == 1:
                receipts["preflight-observed-block"] = results.PASS
            if observable["status"] == results.PASS:
                probed, name = preflight(args.profile, env, root, probe=True)
                rows.append(probed)
                paths.append(name)
                commands.append(
                    {"id": probed["id"], "program": "lifecycle", "exit": probed["exit"]}
                )
                if probed["status"] == results.PASS:
                    try:
                        images = ensure_images(args.profile, args.mode)
                        with exclusive():
                            for suite in suites:
                                row, added, called = run_suite(
                                    suite, root, args.profile, run_id, args.retain_on_failure, env
                                )
                                rows.append(row)
                                paths.extend(added)
                                commands.extend(called)
                                receipts[suite.id] = row["status"]
                                if (
                                    row["reason"] == "interrupted"
                                    or row["cleanup"] == results.FAIL
                                    or (
                                        args.mode == "scale"
                                        and row["status"] != results.PASS
                                        and row["reason"]
                                        != "access verified; end-to-end scale evidence missing"
                                    )
                                ):
                                    break
                    except (LabError, OSError, subprocess.SubprocessError):
                        rows.append(
                            outcome(
                                "runtime-prerequisites",
                                results.BLOCKED,
                                reason="owned scope or verified image metadata unavailable",
                            )
                        )
        else:
            allowed = True
            if args.mode == "build":
                from automation.runtime import gate
                from automation.stage02 import load_lock

                try:
                    gate(load_lock(), "images")
                    gate(load_lock(), "aaa")
                except LabError as exc:
                    rows.append(outcome("build-prerequisites", results.BLOCKED, reason=str(exc)))
                    receipts["target-images"] = results.BLOCKED
                    allowed = False
            if allowed:
                for suite in suites:
                    row, added, called = run_suite(suite, root, args.profile, run_id, False, env)
                    rows.append(row)
                    paths.extend(added)
                    commands.extend(called)
                    receipts[suite.id] = row["status"]
                    if row["reason"] == "interrupted":
                        break
                if args.mode == "build" and receipts.get("target-images") == results.PASS:
                    try:
                        from automation.security_gate import release as validate_release

                        images = ensure_images("full", "build")
                        verified = validate_release(write=False)
                        atomic_json(root / "private/target-release.json", verified)
                        paths.append("private/target-release.json")
                    except (LabError, OSError, ValueError, subprocess.SubprocessError):
                        receipts["target-images"] = results.BLOCKED
                        rows[-1].update(
                            status=results.BLOCKED,
                            evidence=results.INCONCLUSIVE,
                            reason="target image evidence could not be retained",
                        )
        for suite in suites:
            if suite.id not in {row["id"] for row in rows}:
                rows.append(
                    outcome(
                        suite.id,
                        results.NOT_RUN,
                        reason="prerequisite or earlier suite stopped the plan",
                    )
                )
        return save(root, args, initial, started, clock, rows, paths, commands, images, receipts)
    except (ValueError, OSError, KeyError, ValidationError, subprocess.SubprocessError) as exc:
        print(f"validation harness error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        print("validation interrupted; unfinished evidence cannot qualify", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
