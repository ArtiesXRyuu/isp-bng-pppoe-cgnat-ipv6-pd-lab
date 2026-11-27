# Test plan

Stage 01 runs offline checks on an ordinary Python 3.12 environment.
Temporary fixtures use copies of the real inventory. Runtime checks in
later stages need an isolated, authorized Linux environment.

| ID | Check | Evidence |
| --- | --- | --- |
| F01 | Load the inventory and render twice in separate processes and directories | `make check-config` exits zero, compares bytes, and prints identical SHA-256 digests |
| F02 | Reject invalid IPs, prefixes, duplicate nodes/interfaces/links/VLANs, wrong mappings, invalid pools and assignments, capacity failures, and missing dependencies | `make unit` exercises negative cases, CLI exit status, and pre-existing output preservation |
| F03 | Inspect the source diff and combined tracked/unignored candidate set for secrets and runtime files | Gitleaks with redacted output, Git ignore and tracked-path checks, and manual review |
| F04 | Run lint and unit targets | Record command exit codes and the executed test count |

Use **PASS** for checks executed successfully, **FAIL** for checks that
executed and failed, **BLOCKED** when a prerequisite prevents execution,
and **NOT RUN** when a check was not executed.

Future evidence includes PPPoE discovery and session negotiation captures,
AAA accept/reject and accounting records, IPv4 port-block and return tests,
IPv6 delegation and routed LAN verification, eBGP route policy and isolation,
QoS throughput, and telemetry. Smoke uses two subscriber pairs and one
BNG. Full covers all 24 logical components. Scale reserves 10, 25, 50,
and 100 sessions in design only. It must be explicitly selected once it
has a runtime implementation.

## Stage 02 acceptance

| Check | Passing evidence |
| --- | --- |
| C01 | Pinned images built and image IDs plus source digests recorded |
| C02 | Containerlab inspect matches the chosen profile and all veth endpoints are UP |
| C03 | Actual preflight detects and explains unavailable device, kernel features and capabilities. Report simulated test results separately. |
| C04 | Opt-in deployment, destruction and redeployment preserve an unrelated sentinel resource |
| C05 | Direct IPv4 and IPv6 routes and management drop counters provide separate isolation evidence |

Default tests simulate ownership, kernel and dependency failure cases without
deploying containers. Verify the live checks on an authorized Ubuntu VM via
the [lifecycle guide](deployment/lifecycle.md).

## Stage 02 dependency hardening

Resolver tests exercise valid and tampered OpenPGP-signed metadata, package
index digest and size checks, simulated transitive package cases, unsupported
architectures, network failure, and partial verification. Default operation
preserves the source lock. Explicit apply is tested against an isolated
temporary lock. A scanner failure test verifies that a failed critical
gate is recorded as FAIL.

Treat signed archive and package verification, build success, live lifecycle,
and image vulnerability scanning as distinct outcomes. Verifying the live
archive cannot clear the selected dated-snapshot gate.
