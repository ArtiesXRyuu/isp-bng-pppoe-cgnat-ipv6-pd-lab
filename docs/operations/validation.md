# Central validation

`pyproject.toml` is the sole pytest configuration. Its default selection is
`tests/unit`, and strict markers describe integration, userspace, kernel,
security, resilience, performance, scale, smoke and full applicability. Existing
test modules retain their explicit execution variables. The central harness
assigns them solely for individually scheduled suites. Shell commands execute
from the checkout root under the locked Python environment.

```sh
make validate
make validate-userspace
make check-test-matrix
make check-ci
scripts/validate.sh --mode full --profile full --plan
make validate-smoke PROFILE=smoke APPLY=1
make validate-full PROFILE=full APPLY=1
make validate-security PROFILE=full APPLY=1
make validate-resilience PROFILE=full APPLY=1
make validate-performance PROFILE=full APPLY=1
```

Run the static scope with a checksum-verified `GITLEAKS` and `PROMTOOL`.
The command reports missing tools as blockers. Existing `check-*` Make
targets still run independently. Userspace references use
`ISP_AAA_TEST_PG_BIN`, `ISP_AAA_TEST_FREERADIUS`,
`ISP_AAA_TEST_RADCLIENT`, `ISP_AAA_TEST_ACCEL_ARCHIVE`,
`ISP_STAGE08_REFERENCE`, and `ISP_MONITORING_REFERENCE`. When using
extracted distro packages, also set the existing library and dictionary
fixture variables as required by their reference layout.

## Owned execution

The harness starts with observational preflight. It runs a disposable
namespace probe only after the host passes observational checks and explicit
apply is set. Required controllers and warm image metadata are verified.
A validation reservation serializes smoke and full runs. Separate pytest
processes give each protocol fixture its own startup, state, readiness and
teardown. A run ID in lifecycle metadata binds cleanup to deployments created
by that run. Existing protocol timers retain their normal mutation lock.

No existing deployment is taken over. A missing, foreign, or changed ownership
witness stops cleanup and leaves resources for investigation. Child deadlines
include bounded termination. Ordinary failures trigger cleanup. Use
`RETAIN_ON_FAILURE=1` on the privileged Make targets when investigating.
Reconcile any existing Stage 08 or 09 journal before retrying destruction with
the recorded instance UUID. Never remove a foreign container, namespace, or
unrelated network while recovering a validation run.

## Status semantics

Harness exit 0 means all selected mandatory work ran and passed. Exit 1
indicates a failed command or assertion. Exit 2 records blocked work and exit
3 records insufficient evidence. Invalid harness input is separate from
test failure, and retained or interrupted work does not qualify for a
release. The wrapper report preserves subprocess exit codes and independent
evidence and cleanup status. Unexpected skips and xfail/xpass cannot pass a
mandatory suite.

Use the [test matrix](../test-matrix.md) to inspect applicability and partial
coverage. Use the [evidence guide](evidence-collection.md) to inspect a run.
