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

## Stage 03 acceptance

| Check | Required live evidence |
| --- | --- |
| L01 | JSON inspection of bridge protocol, ports, PVID, tagging, VLAN parents, ingress filters, management separation and MTUs for both profiles |
| L02 | Each selected ASW-01 subscriber has a forward PADI and reverse PADO capture with MAC and Host-Uniq checks. Full tests the home and standby terminals separately. |
| L03 | Full-only S2002/C104–106 forward and reverse captures, each with home and standby cases. Smoke marks L03 NOT RUN. |
| L04 | Each CPE has cross-subscriber broadcast and unicast checks. Every customer and trunk ingress has unique markers, source and guarded-port captures, drop deltas, and absent forbidden egress. Full includes valid S/C pairs on the wrong access trunk. |
| L05 | Per-circuit 1500-byte session-format payload in both directions, including both full-profile BNG roles, and 1501-byte AF_PACKET rejection at the untagged source interface. |

Run the smoke and full opt-in targets separately on an authorized runtime.
Smoke records L03 as NOT RUN. A timeout without packet control and drop
evidence does not satisfy isolation. The fixtures generate synthetic frames
without opening PPP sessions or negotiating MTU/MRU.

Reverse cases distinguish learned unicast from unknown-unicast flooding
using the ASW and AGG FDB state. A capture with a startup timeout, early
exit, packet limit, reported kernel drops, or invalid pcap cannot count as
evidence. Results record the profile, acceptance ID, and per-circuit path.

## Stage 04 acceptance

| ID | Required live evidence |
| --- | --- |
| P01 | Real PADI/PADO/PADR/PADS sequence, correct AC, service name and VLAN, scoped session ID, and no standby response |
| P02 | LCP and CHAP, IPCP success, peer connectivity and matching CLI/interface/address records |
| P03 | Wrong password, unknown user, invalid service, and suspended subscriber in the normal full fixture; no PPP routes or active NAT sets after failure |
| P04 | Controlled disconnect or PADT, reconnect, LCP echo timeout, SIGKILL cleanup, and duplicate username rejection |
| P05 | Two concurrent smoke sessions or six in the separately authorized capacity fixture, with unique IPs, MTU/MRU, DF ping boundary, MSS and CPE NAT evidence |

Normal full policy is evaluated separately with five eligible subscribers.
Opt-in smoke variants `POOL_TEST=1` and `PAP_TEST=1` exercise the one-address
pool and isolated PAP fixture. These variants preserve the acceptance status
of unexecuted tests. Default unit/CI checks do not deploy the lab.
