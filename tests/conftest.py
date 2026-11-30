"""Apply validation taxonomy without changing legacy fixture activation."""

import os
from pathlib import Path

import pytest

USERSPACE = {
    "test_database_userspace.py",
    "test_radius_userspace.py",
    "test_accel_patch_userspace.py",
    "test_stage08_reference.py",
}
MONITORING_RUNTIME = {
    "test_owned_full_monitoring_readback",
    "test_owned_full_exercise_session_and_alert",
    "test_owned_full_exercise_nat_pd_and_operational_evidence",
}


def pytest_collection_modifyitems(items):
    for item in items:
        path = Path(item.path)
        directory = path.parent.name
        if directory == "unit":
            item.add_marker(pytest.mark.unit)
            continue
        item.add_marker(pytest.mark.integration)
        if path.name in USERSPACE or (
            path.name == "test_monitoring.py" and item.originalname not in MONITORING_RUNTIME
        ):
            item.add_marker(pytest.mark.userspace)
            continue
        item.add_marker(pytest.mark.requires_kernel)
        if directory in {"security", "resilience", "performance"}:
            item.add_marker(getattr(pytest.mark, directory))
        item.add_marker(pytest.mark.full)
        if directory != "resilience" and path.name not in {"test_monitoring.py", "test_scale.py"}:
            item.add_marker(pytest.mark.smoke)
        if path.name == "test_scale.py":
            item.add_marker(pytest.mark.scale)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    report = outcome.get_result()
    if report.failed and os.environ.get("ISP_VALIDATION_RETAIN") == "1":
        # The child lifecycle validates the run marker before preserving a lab.
        os.environ["ISP_VALIDATION_FAILED"] = "1"


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item):
    import signal

    limit = os.environ.get("ISP_VALIDATION_TEST_TIMEOUT")
    if not limit or item.get_closest_marker("requires_kernel") is None:
        yield
        return

    def timed_out(_signum, _frame):
        raise TimeoutError("owned validation test deadline exceeded")

    previous = signal.signal(signal.SIGALRM, timed_out)
    signal.alarm(int(limit))
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
