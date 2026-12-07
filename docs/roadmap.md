# Development roadmap

The twelve stages below describe the delivered source candidate. Source implementation and runtime acceptance are separate; see [historical stage records](status.md) and [release acceptance](acceptance.md).

| Stage | Scope | Implementation status |
| --- | --- | --- |
| 01 | Repository standards, architecture, inventory, IPAM, canonical rendering, and CI | Implemented |
| 02 | Container images, generated topology, host preflight, and lifecycle automation | Code implemented. Live validation BLOCKED. |
| 03 | Implement bridged access, C-VLAN isolation, QinQ trunks, and aggregation | Code implemented. Live validation BLOCKED. |
| 04 | Bring up CPE PPPoE and Accel-PPP session termination | Code implemented. Live validation BLOCKED. |
| 05 | FreeRADIUS and PostgreSQL authentication, subscriber profiles, and accounting | Code implemented. Live validation BLOCKED. |
| 06 | Implement deterministic IPv4 CGNAT, port maps, and return routing | Code implemented. Live validation BLOCKED. |
| 07 | Implement IPv6CP, DHCPv6-PD, routed delegations, and subscriber LAN advertisements | Implemented. Live validation BLOCKED. |
| 08 | Routing, BGP, and QoS, including FRRouting eBGP and rate-policy verification | Code implemented. Live validation BLOCKED. |
| 09 | Security and resilience, including policy enforcement and controlled recovery | Code implemented. Live validation BLOCKED. |
| 10 | Monitoring and logging, including metrics, dashboards, and protocol captures | Code implemented. Live validation BLOCKED. |
| 11 | Automated validation and CI/CD, including smoke, full, and opt-in scale scenarios | Code implemented. Live validation BLOCKED. |
| 12 | Release and deployment, including repeatable builds, release evidence, and operational documentation | Source candidate delivered. Stable release BLOCKED. |

Before Stage 02, obtain an isolated Ubuntu 24.04 LTS x86_64 host or VM
with the Docker and Containerlab privileges required for its network
namespaces and virtual links. Resolve and verify the Docker Engine,
host or base image, and toolchain pins relevant to that stage. Verify
the release lock before starting any runtime profile. The MPLS/SR-MPLS
handoff remains a documented extension point.

Stage 05 runtime evidence and the dependency blockers are tracked in
[project status](status.md). The Stage 06 accounting handoff is documented
in the [RADIUS accounting contract](operations/accounting.md).

Stage 06 hardening adds the supervised lease and evidence integrity controls.
The existing Stage 06 runtime acceptance gate remains a prerequisite for
validating the native IPv6 handoff in Stage 07.

Stage 07 keeps the native routing handoff and route ownership separate
from the Stage 08 BGP and QoS work. The Stage 08 integration requires
live Stage 07 acceptance and verified runtime dependencies.

Stage 08 implementation and runtime evidence are tracked independently.
The next stage depends on runnable Stage 08 package and kernel gates
and on live R01–R05 evidence. The MPLS handoff remains a separate future
design. [Progress](status.md) · [MPLS ADR](adr/0009-future-mpls-handoff.md)

Stage 10 depends on signed target packages, pinned images, image-specific
vulnerability/SBOM and privilege evidence, and isolated Stage 09 S01–S05
acceptance. Stage 08 R01–R05 and the subscriber-path capacity gate remain
outstanding where live infrastructure has not been verified.

## Stage 10 closure

Static rendering and userspace validation are tracked in
[engineering status](status.md). Record actual M01–M05 evidence on an owned
target, resolve exact target package and release checks, and verify private
native dependency review before Stage 11. The prior subscriber-path capacity
and complete BNG container-loss limitations stay open.

Stage 11 evidence is tracked in the [central matrix](test-matrix.md).
Before Stage 12, resolve the signed target package and private native review
gates, verify owned smoke/full runtime acceptance and real scale, and close
any remaining subscriber-path and expanded forwarding witness gaps.

## Release candidate handoff

Stage 12 consolidates the source candidate and operator workflow. The
[Linux checklist](deployment/final-validation-checklist.md) and
[limitation register](known-limitations.md) track remaining verification
and partial coverage. Stage 12 is the final development stage.
