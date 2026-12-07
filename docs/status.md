# Stage status

Stage 01 provides the repository, architecture, inventory, IPAM validator,
canonical renderer, and static CI workflow. The runtime remains unimplemented.
The data plane in the inventory has 24 logical nodes, six subscribers, and
23 links. The 13-node smoke profile includes the two subscriber pairs,
one access switch, one aggregation switch, one BNG, CGN, edge, upstream,
internet, AAA, and the AAA database dependency.

| Check | Status | Evidence |
| --- | --- | --- |
| F01 Valid inventory and deterministic render | PASS | `make check-config` and independent-process render test |
| F02 Invalid fixtures rejected | PASS | `make unit` passed all 47 positive and negative fixtures |
| F03 Secret and generated artifact review | PASS | Local Gitleaks scan, Git ignore and diff checks |
| F04 Lint and unit execution | PASS | `make lint` and `make unit` |
| Workflow static validation | PASS | `actionlint` and local lock/permission checks |
| Hosted GitHub Actions run | NOT RUN | Workflow provided for push and pull requests |
| Docker/Containerlab deployment and protocol validation | NOT RUN | Stage 01 uses offline checks |
| Runtime release gate | BLOCKED | Required runtime pins remain unresolved in `versions.lock` |

Stage 02 requires the prerequisites in the [roadmap](roadmap.md). Future
runtime validation must verify namespace and kernel capabilities before
deploying a topology.

## Stage 02

The codebase includes profile generation, seven image targets, a host
bootstrap plan, preflight, lifecycle automation and an opt-in integration
test. Smoke renders 13 nodes and 11 links. Full renders 24 nodes and 23 links.
Both passed validation against the pinned Containerlab 0.83.0 schema.
All 77 unit tests passed, including 47 from Stage 01 and 30 new tests.
Accel-PPP and odhcp6c source compilation passed on the Debian executor.
That exercise did not build the Ubuntu images.

| Acceptance | Status | Evidence |
| --- | --- | --- |
| C01 Image builds and metadata | BLOCKED | Signed Ubuntu snapshot and package verification are unresolved |
| C02 Live inspect and veth state | BLOCKED | Rootful Ubuntu host and namespace permissions unavailable |
| C03 Explanatory preflight failure | PASS | Actual cloud checks reported missing PPP support, `/dev/ppp`, and capabilities. Static simulation also passed. The namespace probe was blocked before execution. |
| C04 Deploy/destroy/redeploy | BLOCKED | Live lifecycle prerequisites unavailable |
| C05 IPv4 and IPv6 live isolation | BLOCKED | Requires deployed nodes to exercise routes and drop counters |

Container image vulnerability scanning is **NOT RUN**. No deployment,
protocol traffic, or live integration acceptance was verified in this cloud.
Stage 03 requires verified Stage 02 images and a functioning, isolated smoke
topology with the bridge, VLAN and QinQ capabilities observed on its target host.

### Stage 02 hardening

Dependency resolution and optional pinned Trivy usage are automated.
The Ubuntu keyring from the pinned official image verified all three live
Ubuntu archive InRelease signatures and six amd64 indexes. A diagnostic
simulation resolved 118 host candidates including dependencies, plus eight
image package plans, using the live archive. Requests to all three dated snapshot
suites returned HTTP 403 through the cloud proxy. The dated snapshot,
host packages, and image packages remain unresolved and the lock was
preserved. The Trivy archive and reported binary version were verified.
Stage 02 image vulnerability scanning remains **NOT RUN**.

The lifecycle now checks effective CAP_NET_ADMIN inside the controlled
UID 0 exec before firewall and link setup. Non-root node entrypoints and
instance ownership guards remain in place. Future bridge and QinQ setup
can use the same scoped post-deploy path. Stage 03 will need to validate
bridge-netfilter interactions with the existing forward-drop policy before
changing it.

## Stage 03

Stage 03 code implements access plans, Linux Bridge and QinQ configuration,
instance-scoped lifecycle integration, ingress isolation, and opt-in pcap
and MTU validation. Smoke and full access plans passed static verification.
All 118 unit tests passed, including the existing 91 and 27 new Stage 03 tests.

| Acceptance | Status | Blocker |
| --- | --- | --- |
| L01 Bridge and VLAN membership | BLOCKED | Live namespace and bridge inspection required |
| L02 SUB-001 QinQ forwarding | BLOCKED | Live access fabric and captures required |
| L03 SUB-004 QinQ forwarding | BLOCKED | Live full profile and captures required |
| L04 Negative isolation | BLOCKED | Live ingress counters and egress captures required |
| L05 MTU boundary | BLOCKED | Live veth, VLAN and raw-send evidence required |

Bidirectional hardening adds separate home and standby return-path
fixtures, learned and unknown unicast tests, scoped ingress negatives on
all selected ports, and both-direction MTU evidence. No live captures were
collected in this cloud. All 141 unit tests passed, including the 118
previous tests and 23 hardening tests.

The dated Ubuntu Snapshot pins and target VM capabilities remain unresolved
in the cloud environment. Stage 02 runtime status remains unchanged.
PPP sessions and MTU/MRU negotiation are NOT RUN. Stage 04 requires a
verified Stage 02 build and runtime, Stage 03 smoke and full L2 evidence,
and the home-only Accel-PPP binding contract.

## Stage 04

The code provides secret-free profile rendering, a private opt-in
authentication fixture, PPP supervision and cleanup, and normalized
wire acceptance tooling. Accel-PPP compiled offline from the pinned
source. Static hardening adds stricter discovery and PPP verification,
peer-only packet and counter probes, session expectation tracking and
scoped cleanup failure handling. The earlier Stage 04 run passed 157 unit
tests. This environment's preflight reports unresolved Ubuntu Snapshot and
package pins, rootless Docker, missing Containerlab, missing /dev/ppp,
missing kernel features, and insufficient namespace capabilities.

| Acceptance | Status |
| --- | --- |
| P01 Discovery | BLOCKED |
| P02 CHAP and IPCP | BLOCKED |
| P03 Negative authentication | BLOCKED |
| P04 Disconnect and reconnect | BLOCKED |
| P05 Capacity, NAT, MTU and MSS | BLOCKED |

Stage 02 and Stage 03 live statuses are unchanged. Image vulnerability
scanning and later-stage protocols remain NOT RUN. Stage 05 requires a
runtime-verified PPPoE baseline and NAS-Port or equivalent circuit
authorization before replacing the local fixture with RADIUS. The pinned
local CHAP backend has no circuit-binding check. The wrong-circuit live
probe is blocked by the same runtime prerequisites.

## Stage 05

The repository includes the PostgreSQL schema and migration runner,
deterministic FreeRADIUS configuration, the RADIUS-only BNG cutover
and integration entry points. The selected Noble builds are FreeRADIUS
3.2.5 with package revision 3~ubuntu24.04.3 and PostgreSQL 16.15.
Runtime package plans still depend on the signed snapshot.

| Live acceptance case | Status |
| --- | --- |
| A01 Authentication and authorization | BLOCKED |
| A02 Negative authentication and fail-closed behavior | BLOCKED |
| A03 Accounting | BLOCKED |
| A04 Persistence and database security | BLOCKED |
| A05 CoA and Disconnect | BLOCKED |

The Stage 02 Ubuntu Snapshot gate remains unresolved. The cloud preflight
also found rootless Docker, missing Containerlab and /dev/ppp, missing
kernel features, and insufficient namespace capabilities. Container
image builds, Trivy, and SBOM generation remain NOT RUN. Stage 06
requires verified PPPoE and AAA admission plus the accounting identity
and address-interval contract.

### Stage 05 final hardening

Migration 003 preserves historical accounting and applies forward-only
integrity checks to new admissions and allocation intervals. Signed
readiness leaves no accounting-like records. CoA and Disconnect require
the active Class and a short replay window. Live A01–A05 remain BLOCKED.
The existing signed package, image security, and runtime gates still apply.

## Stage 06

The codebase includes inventory-derived IPv4 routes, deterministic TCP/UDP
mapping, isolated NAT444 policy, simulator services, a scoped generation gate
and conntrack collector, and read-only SQL attribution. The userspace
checks do not establish live NAT444 behavior. N01, N02, N03, N04 and N05 are
blocked in the managed environment. The host prerequisites and unresolved
Ubuntu Snapshot/image and Stage 05 package pins still apply. Stage 07
runtime work requires a verified Stage 06 deployment and the NAT444 acceptance
evidence from that environment.

### Stage 06 hardening

The reconcile timer, bounded kernel leases, device-generation admission,
pending journal recovery, generation archives, and sealed evidence are
implemented. Trace checks the full uncertainty interval against flow windows,
confirmed grants, snapshot coverage and the Stage 05 SQL report. FreeRADIUS
silence assertions observe bounded loopback UDP exchange directly, with
three combined PostgreSQL, FreeRADIUS and Accel-PPP userspace runs passed.

N01–N05 remain **BLOCKED**. The managed host cannot create the required
namespaced NAT444 runtime or exercise nftables through netlink. The Stage 02
Ubuntu Snapshot/image and Stage 05 package gates and Stage 06 host systemd
requirement apply. The Stage 07 native IPv6 integration point remains in
the architecture document and requires live Stage 06 acceptance evidence.

## Stage 07 implementation progress

The resumed branch is `feature/ipv6-prefix-delegation` from the verified
PR #8 merge `8a81d5348a8a85b4f2a5d123e38c1b00bffacaf7`. At the interruption
there were no Stage 07 commits or staged changes. The worktree contained
the IPv6 prefix and route renderers, Accel-PPP and odhcp6c configuration,
the event parser, an initial PD controller, the simulator DNS service,
and forward-only SQL migration 004. Both profiles rendered locally.
Reference nftables ran up to netlink initialization, which the managed
environment denied. Runtime wiring, acceptance tests, CI, and final checks
were still pending.

The scope preserves the inventory, IPv4 mapping hashes and migration
001–003 checksums. Stage 07 runtime validation still requires the pinned
namespace, PPP device, rootful runtime, and Ubuntu Snapshot prerequisites.

### Resumed Stage 07 checklist

| Original section | Disposition |
| --- | --- |
| 1–2. Scope, Git and baseline review | COMPLETED. Existing Stage 07 branch preserved from the PR #8 merge. |
| 3. Source and images | COMPLETED for pinned source SHA-256, offline builds and ELF checks. BLOCKED for signed Ubuntu image builds. |
| 4. Prefix IPAM | COMPLETED. Inventory pools, lengths, containment, capacity and overlap checks are covered. |
| 5. BNG IPv6CP and IA_PD | IMPLEMENTED. Live Request/Ack, DHCPv6 responses and installed routes remain BLOCKED. |
| 6. RADIUS IPv6 attributes | COMPLETED for source semantics and strict reply policy. IPv6 overrides remain denied. |
| 7. odhcp6c lifecycle | IMPLEMENTED. Live DUID/IAID, restart and generation checks remain BLOCKED. |
| 8. SLAAC, RA and LAN | IMPLEMENTED. Reference radvd syntax passed. Live DAD and RA evidence remain BLOCKED. |
| 9. Native IPv6 routes | COMPLETED for deterministic rendering. Live paths remain BLOCKED. |
| 10. IPv6 firewall | IMPLEMENTED with static checks. nftables netlink and runtime ruleset verification remain BLOCKED. |
| 11. Expiry and reconciliation | IMPLEMENTED with expiration, stale-event and fail-closed tests. Kernel race verification remains BLOCKED. |
| 12. Prefix accounting | COMPLETED for migration and PostgreSQL userspace tests. Live NAS accounting correlation remains BLOCKED. |
| 13. IPv6 simulator and DNS | COMPLETED for isolated socket tests. Native routed traffic remains BLOCKED. |
| 14. MTU, MSS and dual stack | IMPLEMENTED. Actual same-session flow and PTB capture remain BLOCKED. |
| 15. Lifecycle and health | IMPLEMENTED in the existing deploy system. Managed preflight remains BLOCKED. |
| 16. V01–V05 | BLOCKED. The acceptance cases require actual isolated NAT444 and native IPv6 evidence. |
| 17–18. Tests and CI | COMPLETED for the local unit, static and userspace jobs. The opt-in suites are separate. |
| 19. Documentation | COMPLETED for architecture, operation, protocol, test plan and ADR. |
| 20. Handoff | Static checks and userspace verification precede the Stage 07 branch commit and push. |

The resumed implementation touched lifecycle and supervisor wiring,
the family-scoped firewall, DHCPv6 event processing, RA and DNS services,
migration 004, CI render checks and opt-in packet tests. Existing inventory,
IPv4 CGNAT mapping digests and migration 001–003 files were verified
against the Stage 06 merge.

The runtime gate remains explicit. The managed environment has rootless
Docker and lacks Containerlab, the PPP device, namespace privileges and a
running systemd manager. Ubuntu Snapshot and package plans remain gated.
Kernel-policy verification, both-family forwarding and live prefix
reassignment receive separate evidence before Stage 08.

Local closure evidence comprises 338 passing unit tests, including the
299 prior tests and 39 additions, and 10 passing PostgreSQL, FreeRADIUS,
and Accel-PPP userspace tests. HTTP, UDP and DNS IPv6 loopback probes
passed. Accel-PPP's three IPv6 modules and patched odhcp6c compiled
from checksum-verified archives. Reference radvd and dnsmasq syntax checks
passed. Stage 07 preflight exited 2. All eight opt-in packet tests were
collected and skipped without isolated runtime authorization.

### Stage 07 final hardening progress

Migration 005 now separates immutable authorization coverage from delegation
observations. The controller seals past coverage only when the same grant is
verified before its conservative timeout. The event hook now invalidates
the prior lease before publishing an update. Reconciliation checks candidates
before retiring old prefixes and verifies IPv6 conntrack cleanup across all
five participating namespaces. RA and DNS workers use bounded deadlines.
Static, userspace and live acceptance results are tracked separately. The
next step is packet evidence correlation and regression verification.

Packet evidence now correlates PPPoE session, direction, endpoints, transaction
ID, DUIDs, IAID, lifetimes and status across DHCPv6 exchanges. RA verification
checks link-local source, hop limit, PIO flags and RDNSS lifetimes. Opt-in tests
cover replay of an old event token, the pinned server's Release behavior,
and timer isolation in both directions. Exact live same-prefix reuse and
cross-subscriber reassignment still need controlled allocation fixtures.

The managed environment still blocks Stage 07 preflight and nftables
netlink. V01–V05 have no live results. Continue with the static and
userspace regression checks and retain the runtime gates for Stage 08.

Final local verification passed 361 unit tests and 10 userspace integration
tests (five PostgreSQL, four FreeRADIUS and one Accel-PPP). The smoke and full
render checks, IPv4 mapping digest comparison, source archive checks, patched
odhcp6c build, reference radvd/dnsmasq checks, and static linters passed.
The eight opt-in packet tests were collected and skipped. Preflight returned
2 and the nftables kernel check returned 1 because netlink access is denied.

## Stage 08 routing and QoS progress

Started from merge commit `da64781` of PR #9 on `feature/routing-qos`.
The smoke and full BGP configurations render the inventory-derived peer
addresses and expected 1/1 and 2/1 EDGE prefix counts. The pinned Accel-PPP
ingress policer uses a single `ETH_P_ALL` selector. Debian reference packages
were extracted from signed metadata for FRR 10.3 and iperf3 3.18. The target
Ubuntu Snapshot dependency gate remains unresolved.

The existing lifecycle now has a Stage 08 transit mode, timed forwarding
fences, RIB/FIB verification, and QoS inspection. A loopback reference check
parsed real IPv4/IPv6 TCP/UDP iperf3 results in both directions. Next, exercise
parser and failure regressions, complete the opt-in suites and document the
remaining runtime gates.

The Stage 08 local checks passed 406 unit tests, including 45 new cases,
and 10 userspace PostgreSQL, FreeRADIUS, and Accel-PPP integration tests.
Debian FRR 10.3 parsed the four smoke and full router configurations.
Reference iperf3 3.18 passed eight loopback combinations. Smoke and full
BGP rendering and IPv4 mapping digest comparisons passed. The existing
inventory, addressing, SUB-006 suspension, and migrations 001–005 were
preserved. The opt-in integration and performance selection collected
seven cases and skipped them.

The Stage 08 host preflight exited 2. The signed resolver could not obtain
the pinned snapshot's InRelease files because the proxy returned HTTP 403.
The BGP nftables check reached the netlink permission failure. Live R01–R05
remain blocked on the signed image and kernel gates. The next acceptance
action is to run the isolated runtime suites once those gates are available.

### Stage 08 resume audit

The interruption point was the draft PR API denial after push of
`6508c57`. At resume the feature branch and its remote agreed, the
index and working tree were clean, and no pull ref matched the commit.
Completed code and the earlier results were preserved.

| Original section | Local implementation | Remaining evidence |
| --- | --- | --- |
| 1–2 Scope and Git | COMPLETED. On the requested branch based on the PR #9 merge | Draft PR API access is BLOCKED |
| 3 FRR and iperf3 dependencies | COMPLETED for image integration and signed Debian references | Target Ubuntu pins and image gates are BLOCKED |
| 4–5 Peers and policy | COMPLETED for configuration, exact prefixes, and direct AS-path policy | Live peers and route leaks are BLOCKED |
| 6 Static transition | COMPLETED for the owned route matrix and timed fence | Kernel transition is BLOCKED |
| 7 RIB/FIB readiness | COMPLETED for independent parsers and status | Live Zebra and kernel comparison is BLOCKED |
| 8 Withdrawal | COMPLETED for the opt-in link and origin fixtures | Kernel withdrawal and measured recovery are BLOCKED |
| 9–10 QoS | COMPLETED for service plans, pinned classifier semantics, and tc evidence | Live qdiscs and shared enforcement are BLOCKED |
| 11–12 Throughput and capacity | COMPLETED for the matrix and independent capacity fixture. Resume enforces identity across all repetitions | Subscriber goodput and sufficient capacity are BLOCKED |
| 13 Dynamic authorization | COMPLETED for the opt-in CoA case. Resume retains measurements on a replacement session if needed and verifies authentic CoA for both changes | Live acknowledgement, tc and rate evidence are BLOCKED |
| 14 Deployment | COMPLETED for preflight, ownership, execution, and reservations | Rootful deploy is BLOCKED |
| 15 Acceptance | COMPLETED for the opt-in cases | R01–R05 are BLOCKED |
| 16–17 Tests and CI | COMPLETED for regression suites and optional userspace reference tests | Runtime and performance are excluded from default CI |
| 18 MPLS | COMPLETED as the future design in ADR 0009 | Future design only |
| 19 Documentation | COMPLETED | Revisit package-specific details when pins resolve |
| 20 Closure | NEEDS VERIFICATION after resume changes | Rerun static and userspace checks and verify the pushed commit |

The resume changed the throughput classifier and capacity provenance,
the R05 recovery and restoration fixture, and the recovery timer bounds.
The reference FRR dry-run and controlled localhost iperf tests are now
repeatable through `tests/integration/test_stage08_reference.py`.

Resume verification exited 0 for lint, all 408 unit tests, configuration
and routing checks, smoke/full renders, both canonical IPv4 mapping
digests, pinned-source inspection and static linters. PostgreSQL,
FreeRADIUS and Accel-PPP contributed 10 passing userspace tests. Four
FRR 10.3 dry-runs and eight iperf3 3.18 loopback combinations passed.
Both Stage 08 preflights exited 2. The seven live acceptance cases
were collected and skipped. The remaining work is target package
resolution, image evidence, and isolated live R01–R05.

## Stage 08 final hardening

PR #10 originally pointed to `83ce611` on `feature/routing-qos`.
The final pass adds inventory FIB allow-lists, policy-rule and effective
forwarded lookups, FRR process and policy checks, paired transit closure,
and bounded reconciliation. Stage 08 subscriber admission now verifies
the shared tc policy before renewing either family.

Performance evidence now keeps bounded receiver intervals, shared time,
source and counter correlation, resource snapshots and private atomic
evidence files. The direct capacity fixture is diagnostic. No reliable
same-generation subscriber-path headroom has been established.
Migration 006 adds audited CAS recovery of temporary benchmark plans
without modifying migrations 001–005. R05 checks repeated results for
both in-session changes and archives reconnect-fallback evidence
separately.

Final verification passed all 439 unit cases, including the previous 408
and 31 new cases. Six PostgreSQL, four FreeRADIUS and one Accel-PPP
userspace test passed. Debian FRR 10.3 accepted all four smoke and full
router configurations, and iperf3 3.18 passed eight IPv4/IPv6 TCP/UDP
loopback combinations. The inventory retains 24 nodes, 23 links, six
subscriber circuits and the SUB-006 suspension. Both canonical IPv4
mapping digests and migration 001–005 contents were preserved.

The 12 opt-in cases were collected and skipped. Both direct preflights
exited 1, and the nftables dry-run exited 1 because the kernel denied
netlink. The Ubuntu Snapshot resolver exited 1 after HTTP 403 for all
three signed suites. Image builds, Trivy and SBOM generation were not run.

| Live acceptance | Status | Evidence still needed |
| --- | --- | --- |
| R01 Peer policy, effective FIB and packet paths | BLOCKED | Live IPv4 and IPv6 RIB, FIB and owned-HOST forwarding |
| R02 Negative route origin, attributes and shadows | BLOCKED | Live policies, alternate routing and measured transit closure |
| R03 Withdrawal and recovery | BLOCKED | Live timed grants, stale FIB, rollback and monotonic recovery |
| R04 QoS and throughput | BLOCKED | Live `tc`, controlled subscriber-path capacity and correlated goodput |
| R05 CoA and restoration | BLOCKED | Authenticated in-session changes, correlated throughput and verified restoration |

Stage 09 requires verified Ubuntu pins, pinned image builds and release
security evidence, an isolated rootful runtime with PPP, namespaces,
netfilter, tc and systemd, and live R01–R05 acceptance. The current evidence
does not establish full-profile timer performance or subscriber-path
capacity. The MPLS ADR remains a future design.

## Stage 09 implementation progress

Verified PR #10 merge `d0b053e` and branched `feature/security-resilience` from
that revision. The runtime gates from Stage 08 continue to apply. Migration 007
introduces runtime NAS ownership, transactional circuit fencing and epoch-bound
admission without changing the historical migrations or inventory. Code
integration and userspace verification are in progress.

### Stage 09 resume audit

The interruption left an unstaged implementation on the expected branch,
with no Stage 09 commit or remote branch. The existing SQL migration,
management policy, controller, release gate, CLI, and two unit-test files
were preserved. The first checkable gaps were an incomplete session test
import, missing supply-chain and privilege tests, missing userspace
ownership coverage, runtime fixtures, and runbooks. PR lookup returned 403.

| Original section | Disposition |
| --- | --- |
| 1–2 Scope and Git | Completed. Verified PR #10 merge and preserved the assigned branch and previous contracts. |
| 3 Threat model | Completed. Per-threat prerequisites, controls, evidence and risks, trust boundaries and plane diagram. |
| 4 Data plane | Existing generation-bound firewall reused. Added active NAS enforcement and preinstalled empty standby IPv6 sets. Live S01/S02 blocked. |
| 5 Service plane | Completed for the management allow-list, IPv4 PPP local filtering, counters and NAS rate limits. Live checks blocked. |
| 6 Privilege and credentials | Inspection implemented for actual capability masks, security profiles, devices, mounts, namespaces, resources and redirects. Residual Docker default capabilities and rootful runtime remain. |
| 7–8 Ownership and SQL | Implemented per-circuit full-mode transfer, fenced single owner, revision/epoch checks, and authenticated NAS source/station checks. |
| 9 State machine | Implemented bounded lock use, private durable recovery, inspected discovery, and explicit failover/failback. A lost or replaced namespace blocks transfer. |
| 10–11 Recovery | Reused scoped NAT/PD cleanup and accounting, and added correlated dual-stack evidence and monotonic timings. S03/S04 and measured RTO blocked. |
| 12 Supply chain | Implemented release provenance, Trivy/CycloneDX correlation, exception checks and pinned dependency review. Actual image evidence blocked. |
| 13 Lifecycle | Existing timers and locks retained. Conflicting provisioning and benchmark operations are blocked during pending recovery. |
| 14 Acceptance | S01–S05 blocked. Opt-in fixtures cover a subset of live acceptance; full wire-level fault and isolation evidence remains pending. |
| 15 Tests | Static and userspace coverage expanded for ownership, active NAS, isolation policy, interruptions, privilege and release gates. |
| 16 CI and CLI | Implemented security targets and read-only workflow. Hosted deployment remains explicit. |
| 17 Docs | Completed architecture/security docs and operator recovery and failback runbooks. |
| 18 Delivery | Mandatory local checks passed. Delivery was scoped to the feature branch; the historical record did not verify PR creation. |

Final local evidence includes 463 passing unit tests (439 previous and 24
new), seven PostgreSQL tests including concurrent ownership and admission,
five signed FreeRADIUS tests, one pinned Accel-PPP test, four FRR 10.3
configuration checks and eight iperf3 3.18 loopback checks. Both security
profiles render. The inventory, both IPv4 mappings, and migrations 001–006
were compared byte for byte or by canonical digest as appropriate.

All S01–S05 cases remain BLOCKED. Five new opt-in cases were collected and
skipped. The managed preflight returned 2 through Make. Reference nftables
dry-runs returned 1 because netlink access is denied. The snapshot resolver
returned 1 after HTTP 403 from all three signed-suite requests. The image
scan Make target returned 2 at the build dependency gate. Trivy 0.76.2
archive and version verified. Image builds, image scans and SBOM generation
were not executed. Physical failover, actual RTO and minimum privileges
are unverified. Stage 10 depends on signed images and runtime S01–S05.

### Stage 09 closure continuation

The second continuation started with commit `2f56e50` on the clean local
and remote feature branch. It verified the original implementation and found
that the migration 007 transfer predicate compared a return destination with
its own home address, rejecting failback. Migration 008 retains the published
schema history, checks the destination against the outgoing NAS, and requires
the fence and transfer to belong to the same operation, epoch and circuit set.

The controller now checks the retired NAS again before transfer and before
opening admission. Loss of the supervisor marker requires independent CLI
listener and process absence checks. Completion discards obsolete session or
lease evidence, checks the installed CGN grants, and measures the current
generation before advancing. SQL upgrade, RADIUS ownership, and controller
regressions cover these paths.

Closure verification passed 470 unit tests, preserving all 439 Stage 01–08
cases and all 24 cases from the initial Stage 09 commit. Eight PostgreSQL,
five FreeRADIUS and one Accel-PPP userspace tests passed. The signed RADIUS
suite exercised admission on BNG-02 and return to BNG-01. An initial run
intermittently missed a smoke readiness response. The fixture now matches the
runtime radclient timeout, and the full rerun passed. Four FRR and eight
iperf3 reference checks also passed, along with all mandatory static checks
and both security renders.

Five opt-in cases were collected and skipped. Live S01–S05 and observed
RTO remain blocked. Preflight and the image-scan Make target exited 2.
The signed Snapshot resolver and nftables dry-run exited 1 with the same
proxy and kernel restrictions. Image builds, scans and SBOM generation did
not run. GitHub's GraphQL PR lookup still returns HTTP 403.

### Stage 09 final ownership and release hardening

Draft PR #11 and its initial head `3e2c761` were verified through Git.
Migration 009 checks current owners and the complete cohort before replay,
reserves epochs across operations, and keeps ambiguous admission reservations
closed. The PostgreSQL replay/concurrency test passed, and signed FreeRADIUS
verified retirement and a genuine prior Accounting-Stop.

The controller now distinguishes an explicit planned switchover from
unexpected loss of a verified BNG worker within an intact owned namespace.
It correlates prior state using existing CGN, accounting and PD evidence.
Final confirmation requires current PPP, accounting, both installed grants,
delegated route and CPE state, tc identity and recent HTTP for every circuit.
The S01 fixture targets a distinct live IPCP address and uses both LAN and
downstream captures. The management fixture exercises the exact allowed
PostgreSQL path as its positive control.

Release now rejects every nonempty exception list, incomplete or stale scan
evidence, mismatched package inventories and incomplete local provenance.
The pinned Trivy converter produced a matching CycloneDX package inventory
from synthetic data. The GitHub API returned 403 for Dependency Graph and
PR reads. Static dependency pin/hash review is a separate fallback. Live
failure recovery, image builds, vulnerability scans and image-specific SBOMs
remain blocked by the existing runtime and signed-input gates.

Final verification passed all 509 unit tests, including the previous 470 and
39 new cases. Nine PostgreSQL, five FreeRADIUS, one Accel-PPP, four FRR and
eight iperf3 reference cases passed. One full FreeRADIUS run missed a
standby accounting response. The isolated case passed and the complete suite
passed after extending the fixture's bounded receive timeout. Both security
renders, all requested static checks, exact dependency pin/hash validation,
and both historical mapping digests passed. Migrations 001–008 remain
byte-identical.

Six opt-in runtime cases were collected and skipped. S01–S05 remain BLOCKED.
Preflight and image scan Make targets exited 2. The snapshot resolver, release
gate and nftables dry-run exited 1. Image builds, vulnerability scans,
image-specific SBOMs and live RTO measurements did not run. Stage 10 remains
dependent on the existing signed-input, runtime and acceptance gates.

## Stage 10 — observability implementation checkpoint

The working branch starts at verified PR #11 merge
`638ce965cc31de357cbf3f21791b8d292710c546`. The metrics contract, aggregate SQL
migration 010, host collection, NMS exporter/runtime, rule tests, Grafana
provisioning, private operational JSONL and NOC runbooks are implemented.

An interim verification passed 547 units, all Stage 01–09 static targets, actual
Prometheus 3.5.0 rule checks, Prometheus/Grafana 12.3.1 userspace provisioning, 15
PostgreSQL/FreeRADIUS userspace cases and 12 FRR/iperf3 reference cases. The
userspace monitoring test used synthetic snapshot values. Target image, NMS
deployment and M01–M05 still require owned target evidence. Finalizing static
checks and Git handoff is the next checkpoint.

### Stage 10 verification and handoff

Final static verification passed 548 unit cases, including all 509 prior
cases and 39 new monitoring cases. The Stage 01–09 checks, all five new
monitoring targets, both profile renders, the opt-in Containerlab schema
validation, ShellCheck, Hadolint and actionlint exited 0. Inventory and SQL
migrations 001–009 are byte-identical to the PR #11 merge. Both CGNAT mapping
digests match the baseline. PostgreSQL/FreeRADIUS userspace passed 15 cases,
the pinned Accel-PPP patch check passed one, and FRR/iperf3 passed 12. The
actual checksum-pinned Prometheus and Grafana userspace process test passed
against a synthetic snapshot and verified five provisioned dashboards and
their datasource.

M01–M05 are blocked on owned runtime evidence. Read-only preflight exited 2
through Make. Target image build and security-scan both exited 2 at the
signed Ubuntu Snapshot and exact image-package gate. The managed Debian host
has rootless Docker, no /dev/ppp, missing namespace capabilities, missing
Containerlab and no usable host systemd transient timer. The Ubuntu Snapshot
request returned HTTP 403. The GitHub native dependency-review API was also
forbidden. No target image, Trivy scan or image-specific SBOM was produced.
Subscriber-path capacity and complete BNG container-loss recovery remain
open. Stage 11 requires target pins, scoped runtime evidence and release gates.

### Stage 10 final hardening checkpoint

The existing Draft PR #12 and its feature branch were verified at
`d135d50b34d71fc5e67e1e76de33eaf73b6c90f1`. The original producer
timestamped the snapshot at cycle start while the validator expected every
source to predate the cycle. Snapshot v2 independently validates cycle start,
source acquisition, source observation, completion, publication, and scrape.
The real worker and HTTP pipeline exercised a collection exceeding three
seconds, delayed scheduling and publication, partial failure, native lease
expiry, clock and boot rejection, an observed counter reset, and ownership
change at publication using controlled userspace source adapters.

Further hardening adds per-family grant witnesses, shared cycle reads, exact
Prometheus identities, Grafana query and datasource readback, supervisor and
listener attestation, a durable sealed NAT mirror cursor, and clock-safe
operational log retention. Migration 001–010 and the inventory are unchanged.
An explicitly opted-in fresh-lab M05 fixture was added alongside the previous
owned runtime tests. M01–M05 still depend on owned target runtime evidence.

Final verification passed 557 unit cases (548 retained and nine added), all
previous static stages and current monitoring targets, actual pinned promtool
configuration/rule checks, ten PostgreSQL and five FreeRADIUS cases, one
Accel-PPP case, and twelve FRR/iperf3 cases. The monitoring integration module
passed two userspace cases and skipped three explicitly opted-in owned cases.
The inventory and migrations 001–010 remain byte-identical to the previous
feature tip and both canonical CGNAT mapping digests are unchanged.

Full preflight, target monitoring-image build and release scan stopped at
the existing environment and exact dependency gates (Make exit 2).
This host remains rootless and lacks usable systemd timers, Containerlab,
required namespace capabilities and /dev/ppp. No target image, Trivy scan,
image-specific SBOM or M01–M05 evidence was produced. Native GitHub dependency
review remains blocked. The Stage 08 subscriber-path capacity and Stage 09
complete BNG container-loss recovery limitations remain open.

## Stage 11 — implementation checkpoint

The branch started at verified Draft PR #12 merge
`3213a81c18e2e2b530e4f959a31fecdb23578329` with 557 baseline unit tests.
The existing Makefile, kernel fixtures and reference variables remain the
authoritative protocol paths. The new strict pytest taxonomy, 54-entry matrix,
central runner, explicit ownership reservation, bounded child process control,
private evidence seals, hosted and trusted workflow separation, scale access
fixture and elevated-rate subscriber witness are implemented.

The first actual smoke preflight stopped safely with wrapper exit 2 and a
structured BLOCKED result. Runtime and expanded end-to-end throughput remain
unverified. Final regression, documentation and Git handoff follow this checkpoint.

The final Stage 11 verification records 590 unit cases (557 retained and 33
added) and 30 userspace cases, including actual Prometheus/Grafana and the
producer-to-HTTP pipeline. Baseline topology, inventory, migration 001–010
bytes, and both CGNAT hashes were compared with PR #12's merge. Actionlint
initially rejected the dedicated label and passed after explicit custom-label
configuration. Validation cleanup now binds the intended UUID and rechecks
run ownership inside the lifecycle lock. Release evaluation reports a recorded
quality failure as FAIL even when other acceptance evidence is missing.

This managed host blocked smoke/full, security, resilience, performance and
all four requested scale tiers before deployment. Preflight returned child
exit 1 and harness exit 2. T04 is evidenced by actual detection and a sealed
BLOCKED report. The target build/release scan is blocked on signed dependency
plans. Ubuntu Snapshot returned HTTP 403, and native GitHub dependency review
is unverified. Stage 11 adds an executable access and CGN scope for expanded
tiers. Its native LAN and subscriber-host throughput coverage remains partial.
R04/R05 still need live same-generation capacity for every required geometry.

## Stage 12 source candidate

The starting revision is the PR #13 merge `59d3270556c97039f8a5f67be251412ba930a08e`.
It contains the Stage 11 baseline of 590 unit and 30 userspace cases.
This candidate adds the owned broadband service sequence, repeat deployment
witness, source manifest and exact-revision release evaluation with Z01–Z05.

Observational preflight blocked on this managed host before deployment.
The existing solver reported HTTP 403 for all three official dated
snapshot InRelease endpoints when given the Ubuntu diagnostic keyring.
The dependency lock remains gated. See [acceptance](acceptance.md) and
[open limitations](known-limitations.md) for the current scope.

The working checkout passed 602 unit cases (590 retained and 12 added).
Final clean-revision evidence is sealed independently.
