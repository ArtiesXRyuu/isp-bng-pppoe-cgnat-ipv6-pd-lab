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
| P01 | Actual PADI/PADO/PADR/PADS across both directions of the subscriber path, exact circuit tags and session context, and standby PADI without a reply |
| P02 | Matching LCP and IPCP requests and ACKs in both directions, CHAP identifiers and directions, and wire allocation matching the CLI and both interfaces |
| P03 | CHAP denial for wrong password, unknown user and normal-policy suspension, invalid Service-Name discovery, and a separate wrong-circuit admission observation with valid credentials and no duplicate session |
| P04 | Duplicate identity denial, graceful shutdown, LCP echo timeout, CPE and BNG daemon failure, reconnect and scoped TCP/UDP/ICMP NAT cleanup |
| P05 | Unique concurrent allocations, IPv4 DF boundary, both MSS directions, unchanged smaller MSS, peer-only NAT and cross-subscriber isolation |

The acceptance suite checks HOST and CPE isolation while active, after
authentication failure, after graceful disconnect, after CPE SIGKILL,
after BNG daemon loss, after reconnect, and with suspension. It uses
captured HOST LAN ingress, absent unauthorized egress, scoped counters,
and verified routes. The other LAN receives a temporary unique test
address because subscriber LAN prefixes overlap. IPv4 and IPv6 management
canaries require counter increments, and IPv6 route restrictions remain
part of the lifecycle check.

Smoke, normal full policy with five eligible accounts, and the exceptional
six-session capacity run label their results separately. Opt-in smoke
variants `POOL_TEST=1` and `PAP_TEST=1` exercise the one-address pool and the
PAP fixture. Default unit checks exercise packet and failure fixtures
without deploying the lab.

## Stage 05 acceptance

| Case | Required live evidence |
| --- | --- |
| A01 | Signed radclient smoke response and actual PPPoE, CHAP, SQL profile and circuit, IPCP and Accounting-Start correlation |
| A02 | Real reject/discard evidence for incorrect credentials, account, circuit, NAS or secret, and verified absence of PPP admission during dependency loss |
| A03 | Real Start, Interim-Update and Stop with UTC session identity and bidirectional counters |
| A04 | Database and FreeRADIUS restart, preserved session and provisioned records, idempotent migrations and seed, and blocked SQL access |
| A05 | CoA and Disconnect outcomes, NAS shaper checks, post-CoA traffic, CPE cleanup and Accounting-Stop |

The opt-in targets are integration-radius, integration-accounting and
integration-coa. Use a disposable profile and explicit APPLY=1. SQL
and FreeRADIUS userspace checks exercise their subsystems separately and
do not establish PPPoE results.

The userspace PostgreSQL test uses ISP_AAA_TEST_PG_BIN and an unprivileged
temporary cluster with only a Unix socket. It checks migrations, rollback,
seed preservation, grants, circuit policy and accounting event ordering
without a Containerlab deployment.

The final Stage 05 suites read policies from SQL, create a separate evidence
directory per run, and exercise both smoke accounts or the active full
profile across both BNGs. The normal full profile also tests suspension
and the expiring SUB-007 and SUB-008 test bindings. Kernel rate checks and
Class-bound Disconnect must pass before claiming the associated live case.

Opt-in userspace runs use temporary PostgreSQL 16 and FreeRADIUS 3.x
processes. The FreeRADIUS suite uses ISP_AAA_TEST_PG_BIN,
ISP_AAA_TEST_FREERADIUS, and ISP_AAA_TEST_RADCLIENT. The CI job prints
its exact signed Noble package versions. The offline Accel-PPP harness
uses ISP_AAA_TEST_ACCEL_ARCHIVE and exercises validators in memory after
verifying and applying the pinned patch. These suites do not complete
A01–A05.

## Stage 06 acceptance

| ID | Evidence needed | Managed cloud status |
| --- | --- | --- |
| N01 | LAN and PPP captures correlate actual IPCP translation and the return path | BLOCKED |
| N02 | Both smoke circuits, and both BNG paths in full, agree across TCP/UDP echo, port map, conntrack and captures | BLOCKED |
| N03 | End-to-end TCP/UDP/ICMP, return routing and DF 1464/1465 boundary | BLOCKED |
| N04 | Measured deny counters and packet captures, exhaustion and cleanup/reuse fault cases | BLOCKED |
| N05 | Actual flow events, Accounting-Start and Stop, and a Class-matched read-only trace | BLOCKED |

Default CI uses the allocator, route and policy renderer tests, local socket
services and PostgreSQL/FreeRADIUS userspace tests. Live runs and the separate
bounded port allocation workload explicitly opt in on an authorized host.
The N04 workload covers only the implemented denial and block-capacity cases.
Full resource-limit, failure/reassignment and packet-injection coverage is
tracked in the [CGNAT operational procedure](operations/cgnat.md).

### Stage 06 hardening checks

Unit models inject write failures immediately before and after firewall
transactions, exercise journal mismatch recovery, and step through lease
expiry and IP quarantine on a controlled clock. Evidence tests damage
sealed segments, exercise snapshot races, and assert that trace requires
interval containment. The opt-in runtime suite adds collector restart,
lease expiry with egress capture, TCP/UDP reuse observation, and a separate
disposable namespace table-limit probe. The latter uses a pre-existing limit
of at most 128 entries or skips saturation. The SNAT fault fixture injects one unassigned-port translation and checks
the postrouting counter and egress capture. Reassignment races and expiry
with established traffic in both directions require further packet evidence
before a complete N04 pass.

## Stage 07 live acceptance

| ID | Required evidence |
| --- | --- |
| V01 | Both directions of IPv6CP plus actual IA_PD Solicit/Advertise/Request/Reply |
| V02 | Unique /56s, correct LAN /64, HOST DAD/SLAAC, and installed RA default |
| V03 | Native HOST TCP/UDP/ICMP, RDNSS/AAAA, unchanged source, and PMTU |
| V04 | Observed Renew and Rebind, deprecation, reconnection and route cleanup |
| V05 | Concurrent IPv4 NAT444 and native IPv6, scoped policy counters and forbidden-egress captures |

Use the opt-in smoke and full integration targets. Six active leases
require the explicitly authorized SQL capacity fixture. Static and
localhost tests do not satisfy the capture requirements.

## Stage 08 routing and QoS

| ID | Required live evidence |
| --- | --- |
| R01 | Dual eBGP transport sessions, exact policy, Zebra and kernel paths, IPv4 NAT444 and source-preserving IPv6 |
| R02 | Locally originated forbidden routes, export suppression, received BGP UPDATE and absent forbidden RIB/FIB routes |
| R03 | Owned transit down/up, withdrawal, no static fallback, isolation, restored service and measured elapsed convergence |
| R04 | Three repetitions per benchmark scenario, correct tc, capacity baseline, all plans and dual-stack aggregate rate |
| R05 | Authenticated upgrade and downgrade, verified SQL/NAS/tc state, measured rates and original-plan restoration |

Userspace parser or loopback results are separate from R01–R05. The
integration and performance commands require explicit opt-in.

## Stage 09 security and resilience

The static suites cover firewall tuples, existing source and return selectors,
grant and ownership state, least privilege readback parsing, and the release
gate. Opt-in PostgreSQL and FreeRADIUS suites validate ownership races and
authenticated NAS authorization. These are separate from S01–S05 live evidence.

| Case | Acceptance evidence |
| --- | --- |
| S01 | Owned subscriber isolation and service drop counters, together with wire evidence of forbidden delivery |
| S02 | Positive dual-stack traffic, scope-bound accounting and tc, IPv6 ND, SLAAC, PD and PMTU |
| S03 | Verified BNG-01 worker closure, BNG-02 reconnect, new Class/pools and correlated HTTP timing |
| S04 | Explicit failback, exclusive ownership, retired-state cleanup and suspended-subscriber exclusion |
| S05 | Per-image Trivy and SBOM, provenance, secret scanning, pinned workflows and actual runtime privileges |

Use `make integration-security PROFILE=smoke APPLY=1`, the full equivalent,
and `make integration-resilience PROFILE=full APPLY=1` on the isolated runtime.
An individual fixture exercises its specified scenario. The full acceptance
checklist also needs evidence across the documented threat boundaries.

## Stage 10 observability evidence

Default CI checks exporter parsers, freshness, labels, Grafana JSON and JSONL,
and runs checksum-pinned promtool configuration and alert tests. PostgreSQL
userspace tests verify aggregate accuracy, restricted SQL privileges and Stop
semantics. A separate opt-in userspace test starts the actual pinned Prometheus
and Grafana binaries with a synthetic snapshot and verifies API provisioning and
absence handling. This demonstrates the monitoring chain rather than ISP event
attribution. The owned full-profile target requires `PROFILE=full APPLY=1`.
Record M01 through M05 individually with actual live source evidence.

## Stage 11 evidence-based validation

The [central matrix](test-matrix.md) covers F01–T05, including profile
applicability, prerequisite blocks and partial witnesses. The central
harness schedules the existing kernel suites serially and keeps setup,
execution, evidence and cleanup outcomes independent. The new tests cover
reporting integrity, privacy, timeout/ownership handling, scale inventory
and subscriber capacity correlation.

## Stage 12 release acceptance

Use the [final Linux checklist](deployment/final-validation-checklist.md)
and [acceptance criteria](acceptance.md). The [59-ID matrix](test-matrix.md)
includes Z01–Z05 and preserves earlier coverage.
