# Development roadmap

| Stage | Scope | Implementation status |
| --- | --- | --- |
| 01 | Repository standards, architecture, inventory, IPAM, canonical rendering, and CI | Implemented |
| 02 | Verify Ubuntu runtime prerequisites and pin images, then build and test a minimal Containerlab topology | NOT RUN |
| 03 | Implement bridged access, C-VLAN isolation, QinQ trunks, and aggregation | NOT RUN |
| 04 | Bring up CPE PPPoE and Accel-PPP session termination | NOT RUN |
| 05 | Integrate FreeRADIUS and PostgreSQL authentication, subscriber profiles, and accounting | NOT RUN |
| 06 | Implement deterministic IPv4 CGNAT, port maps, and return routing | NOT RUN |
| 07 | Implement IPv6CP, DHCPv6-PD, routed delegations, and subscriber LAN advertisements | NOT RUN |
| 08 | Integrate dual-stack FRRouting eBGP and the simulated upstream domain | NOT RUN |
| 09 | Enforce subscriber QoS and verify rate profiles with traffic | NOT RUN |
| 10 | Add metrics, dashboards, and protocol capture procedures | NOT RUN |
| 11 | Validate smoke and full profiles, opt-in scale scenarios, and controlled recovery | NOT RUN |
| 12 | Verify repeatable builds, security, release evidence, and operational documentation | NOT RUN |

Before Stage 02, obtain an isolated Ubuntu 24.04 LTS x86_64 host or VM
with the Docker and Containerlab privileges required for its network
namespaces and virtual links. Resolve and verify the Docker Engine,
host or base image, and toolchain pins relevant to that stage. Verify
the release lock before starting any runtime profile. The MPLS/SR-MPLS
handoff remains a documented extension point.
