# Addressing and subscriber design

The [inventory](../topology/inventory.yml) is authoritative. Management uses
`10.255.0.0/24` and is excluded from data-plane default routing. The transit
parent `10.254.0.0/24` contains six /30s. Routed links use the provider domain.

| Link | Left IPv4 | Right IPv4 | IPv6 subnet and endpoints |
| --- | --- | --- | --- |
| BNG-01 → CGN-01 | 10.254.0.1/30 | 10.254.0.2/30 | — |
| BNG-02 → CGN-01 | 10.254.0.5/30 | 10.254.0.6/30 | — |
| BNG-01 → EDGE-01 | 10.254.0.9/30 | 10.254.0.10/30 | 2001:db8:ffff:1::/64, ::1 and ::2 |
| BNG-02 → EDGE-01 | 10.254.0.13/30 | 10.254.0.14/30 | 2001:db8:ffff:2::/64, ::1 and ::2 |
| CGN-01 → EDGE-01 | 10.254.0.17/30 | 10.254.0.18/30 | — |
| EDGE-01 → UPSTREAM-01 | 10.254.0.21/30 | 10.254.0.22/30 | 2001:db8:ffff:3::/64, ::1 and ::2 |
| UPSTREAM-01 → INTERNET-01 | 203.0.113.1/24 | 203.0.113.10/24 | 2001:db8:dead:1::/64, ::1 and ::10 |

| BNG | Shared IPv4 child | PPP peer | Dynamic range | PD child | CGN address |
| --- | --- | --- | --- | --- | --- |
| BNG-01 | 100.64.0.0/25 | 100.64.0.1 | 100.64.0.10–100.64.0.119 | 2001:db8:1000::/49 | 198.51.100.10 |
| BNG-02 | 100.64.0.128/25 | 100.64.0.129 | 100.64.0.138–100.64.0.247 | 2001:db8:1000:8000::/49 | 198.51.100.11 |

The parent pools are `100.64.0.0/24` for shared IPv4, `2001:db8:1000::/48`
for PD, and `198.51.100.0/28` for CGN external IPv4. Each BNG has 110 IPv4
leases, 128 /56 delegations, and 126 complete 512-port blocks per protocol
(TCP and UDP) on its external IPv4 address. Port blocks span 1024–65535.
Map subscriber IPv4 addresses by their zero-based offset in the BNG pool:
the first port is 1024 plus 512 times the offset. This reserves stable blocks
for all 110 modeled IPv4 leases. The stage validates capacity against the
largest selected session reservation, including the 100-session design
target on either BNG.

PPP IPv6CP link-local connectivity is separate from DHCPv6-PD. The optional
`2001:db8:1001::/48` global PPP WAN pool is disabled. Select a /64 from each
delegated /56 for the subscriber LAN. All six IPv4 LANs use
`192.168.1.0/24` in separate routing domains, with .1 at the CPE and .10 at
the host.

EDGE is AS65001 and UPSTREAM is AS65002. Each BNG defaults IPv4 to CGN and
IPv6 to EDGE. CGN routes each subscriber /25 to its BNG and defaults to EDGE.
EDGE routes the two CGN /32s through CGN and the two PD /49s through their
BNGs. Later eBGP policy exchanges only approved simulated prefixes with
UPSTREAM. Documentation networks stay inside the lab and forwarding rules
belong inside the deployed data plane.

## VLANs and account design

| Subscriber | C-VLAN | Access switch / S-VLAN | Profile and download/upload |
| --- | --- | --- | --- |
| SUB-001 | 101 | ASW-01 / 2001 | Basic 25/5 Mbps |
| SUB-002 | 102 | ASW-01 / 2001 | Basic 25/5 Mbps |
| SUB-003 | 103 | ASW-01 / 2001 | Standard 100/20 Mbps |
| SUB-004 | 104 | ASW-02 / 2002 | Standard 100/20 Mbps |
| SUB-005 | 105 | ASW-02 / 2002 | Premium 250/50 Mbps |
| SUB-006 | 106 | ASW-02 / 2002 | Premium 250/50 Mbps |

Each subscriber record is a synthetic account and references a service
profile and access circuit. Optional IPAM assignment records are distinct from
accounts. Dynamic IPv4 leases and delegated IPv6 prefixes have separate BNG
pools and will have independent binding and lifetime records when allocated.
A future RADIUS accounting session links an account and BNG/NAS to an
`Acct-Session-Id`, with start, interim, and stop records and assigned
addresses or prefixes when available. Multiple sessions over time may share
one account. Accounting events belong to runtime data.

Fixture designs cover an active account with a runtime-generated credential
(accept), an active account with an invalid credential (reject), and a
suspended account with a runtime-generated credential (reject).

## Access links

Stage 03 introduces no new IP addresses. The access bridges, CPE WANs,
trunks, and BNG VLAN termination interfaces are unnumbered. Management,
subscriber LAN, and transit addressing remain in the central inventory.
The [access architecture](architecture/l2-access.md) describes the Layer 2 map.

Stage 04 allocates the existing per-BNG pool addresses dynamically with
IPCP. Each PPP node receives a local and remote /32 endpoint. The CPE's
first-stage NAT uses the negotiated local address. The BNG's peer address
is excluded from the allocator. [Pool and MTU contract](protocols/pppoe.md)
