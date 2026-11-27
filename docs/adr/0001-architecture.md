# ADR 0001 — Isolated Linux broadband access laboratory

**Status** Accepted for Stage 01 design

## Decision

| Layer | Technology and purpose |
| --- | --- |
| Host and orchestration | Ubuntu 24.04 LTS on x86_64, Docker Engine, and Containerlab |
| Access | Linux Bridge with IEEE 802.1Q customer tags and IEEE 802.1ad QinQ service tags |
| BNG | Accel-PPP for PPPoE termination, AAA integration, address assignment, and QoS |
| CPE | pppd with a compatible PPPoE plugin, odhcp6c for DHCPv6-PD, radvd for router advertisements, nftables for filtering and IPv4 LAN NAT, and dnsmasq for LAN DHCPv4 and DNS |
| AAA and persistence | FreeRADIUS 3.x and PostgreSQL for subscriber and accounting data |
| CGNAT | nftables for deterministic port-block translation and conntrack-tools for inspection |
| Routing | FRRouting for eBGP at the edge and upstream, with explicit internal next hops |
| Observability | Prometheus and Grafana under one logical NMS inventory entry |
| Automation | Python for inventory validation and rendering, Bash for orchestration |
| Verification | pytest for automation, iperf3 for throughput, and tcpdump for protocol evidence |
| CI and security | GitHub Actions with read-only permissions, Gitleaks for secret scanning, and image/dependency advisory scanning before future runtime release |

Keep the inventory authoritative and drive derived artifacts from validated
inputs. Development profiles select subgraphs. Subscriber LANs use isolated
routing domains. Management is a separate control plane. Use synthetic
subscribers and simulated internet endpoints.

The lab's scope is educational and experimental. Its throughput, protocol
coverage, convergence, and availability require measured evidence. Two BNGs
model separate pools and access paths. Stateful session and NAT replication,
production ISP capacity, full RFC compliance, and live internet service are
outside the design guarantees.

## Version and integrity policy

Use `versions.lock` for upstream origin, resolution status, and integrity
metadata. Keep the Ubuntu series and architecture fixed, then select a
verified point release or image digest and signed package snapshot for the
runtime. Pin Docker Engine packages and Docker base images by exact package
versions and immutable digests. Select a Containerlab version compatible
with that host and verify its release archive checksum.

Pin Accel-PPP and CPE tools to checked release archives or verified commits
and match pppd to its PPPoE plugin ABI. Resolve FreeRADIUS 3.x, PostgreSQL,
FRRouting, nftables, conntrack-tools, and monitoring tools to exact packages,
verified source releases, or image manifest digests. Preserve signed
repository metadata and package signatures, validate release signatures when
published, and compare artifacts with authoritative upstream checksums. Keep
TLS verification enabled. Record third-party licenses, image provenance, and
the architecture-specific digests used to build and test.

CI uses an Ubuntu 24.04 runner label and the Python 3.12 series. The runner
image and patch release can receive updates. Python packages and CI action
revisions have immutable pins. Future deployment and release gates must fail
closed if any dependency required by a profile is `UNRESOLVED`, its verified
pin is missing, or provenance checks fail. Stage 01 contains no runtime
deployment gate because it exposes no runtime entry point.
