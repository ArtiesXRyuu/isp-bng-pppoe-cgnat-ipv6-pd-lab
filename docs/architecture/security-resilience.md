# Security and reconnect-based resilience

The normal smoke and full profiles retain the original home-BNG mapping.
A full-profile operator operation can move SUB-001–003 from BNG-01 to
the existing standby terminals on BNG-02. SUB-004–006 keep their original
owner. BNG-02 may have both groups after failover. Smoke has no standby
and supports the security controls only.

| Component | Source of truth after transfer |
| --- | --- |
| Circuit and station | Validated inventory terminal and MAC |
| Routing and NAT | Existing active-NAS routes and deterministic map |
| Policy and rate | Current SQL revision and checked Accel-PPP/tc evidence |
| RADIUS admission | SQL owner and epoch, checked before admission under account lock |
| Session identity | New SID, Class, ifindex and group in the owned namespaces |
| Forwarding | Stage 06 IPv4 and Stage 07 IPv6 timed memberships, plus BGP transit |
| Evidence | Private host journal, SQL transitions, verified accounting and correlated HTTP |

BNG-01 uses the existing 110 IPCP addresses beginning at 100.64.0.10 and
128 potential delegations in 2001:db8:1000::/49. BNG-02 starts at
100.64.0.138 and uses 2001:db8:1000:8000::/49. The respective NAT addresses
are 198.51.100.10 and 198.51.100.11. Controllers derive them from inventory
and allocate no new pools. Each new session can use its owner's pool only.

The standard IPv6 lab policy drops all packets carrying a Fragment header.
That general lab policy also rejects fragmented ND. Required unfragmented
ND/DAD, DHCPv6-PD, ICMPv6 errors and PTB keep their existing allowances.
IPv4 carries the existing simulator fragmentation restrictions. Session
source/interface checks replace any need to enable host-global strict
reverse-path filtering. Stage 09 validates owned namespace redirect settings
and leaves the host network configuration alone.

See [the ownership decision](../adr/0010-security-and-per-circuit-bng-ownership.md)
and [trust boundaries](../security/trust-boundaries.md).
