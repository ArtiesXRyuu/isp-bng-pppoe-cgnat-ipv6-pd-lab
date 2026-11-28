# Dual-stack routing and subscriber QoS

Stage 08 uses the existing EDGE–UPSTREAM veth for eBGP. EDGE-01 uses
AS 65001 and UPSTREAM-01 uses AS 65002. Each router uses its transit IPv4
address as its router ID. IPv4 and IPv6 have separate transport sessions
and only the matching unicast address family activates on each peer.

| Sender | IPv4 prefixes | IPv6 prefixes |
| --- | --- | --- |
| EDGE, smoke | `198.51.100.10/32` | `2001:db8:1000::/48` |
| EDGE, full | `198.51.100.10/32`, `198.51.100.11/32` | `2001:db8:1000::/48` |
| UPSTREAM, both | `203.0.113.0/24` | `2001:db8:dead:1::/64` |

Both directions use exact prefix lists with a terminal route-map deny.
Import also requires a one-hop AS path matching the remote ASN. Each
network statement requires an exact origin in Zebra. Maximum-prefix is
the length of the exact import list. FRR 10.3 counts accepted routes by
default. Its `force` option changes counting to include filtered routes
with inbound soft reconfiguration. The lab uses exact allow-lists and
leaves `force` off. Review these semantics when the Ubuntu release is pinned.

EDGE keeps its CGN /32s and BNG /49s. Its new /48 discard covers the
unused half of the smoke aggregate, while each existing /49 wins longest
prefix match. Each BNG still drops unassigned parts of its /49 and sends live
/56s toward the corresponding PPP device. BGP replaces only the prior
provider transit routes. IPv4 return traffic continues through CGN, and
IPv6 continues directly through the home BNG.

The transit firewall accepts BGP TCP only on the owned link with exact
local and remote addresses. FRR's targeted listener command-line option
also disables kernel route updates. The lab uses its ordinary listeners
with the checked transits and verifies the process owning each socket.
A separate short nftables lease fences transit forwarding when process,
policy, RIB or FIB verification fails. Graceful Restart is disabled.

One account's IPv4 and IPv6 packets share one downstream TBF shaper and
one upstream ingress policer on the BNG PPP interface. TBF queues packets
and schedules transmission. The policer drops excess packets. A successful
RADIUS exchange is followed by identity, SQL, NAS and tc verification.
Stage 08 reports mismatches as pending QoS and rejects benchmark evidence
for that session. The Stage 06 and Stage 07 security grants retain their
existing independent admission and expiration contracts.
