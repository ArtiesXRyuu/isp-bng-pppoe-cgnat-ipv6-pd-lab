# Stage 07 native dual-stack architecture

A single RADIUS-authorized PPPoE session can carry both families. IPv4
follows the existing CPE and CGN NAT444 path. IPv6 carries the subscriber's
SLAAC address unchanged through its home BNG, EDGE, and UPSTREAM to
`2001:db8:dead:1::10`. IPv6 forwarding remains disabled on CGN.

| Node | Native IPv6 routing |
| --- | --- |
| BNG-01 | Default via `2001:db8:ffff:1::2` on edge0, discard its /49, and use the active /56 on the PPP interface |
| BNG-02 | Default via `2001:db8:ffff:2::2` on edge0, discard its /49, and use the active /56 on the PPP interface |
| EDGE-01 | Selected /49s toward their home BNGs and simulator /128 via `2001:db8:ffff:3::2` |
| UPSTREAM-01 | Delegated /48 via `2001:db8:ffff:3::1`, with the simulator connected |
| INTERNET-01 | Delegated /48 via `2001:db8:dead:1::1` |

The /56 is more specific than the /49 discard, so an active route wins.
The CPE uses a scoped default via `fe80::1` through ppp-lab. It selects LAN
subnet index 0, assigns ::1 and advertises the /64. The HOST uses DAD,
SLAAC and the RA-learned default. Smoke instantiates only the BNG-01 pool.

Firewall dispatch is explicitly family-specific. The IPv6 packet must
match the active prefix and session PPP ifindex and device group. The
group labels the authenticated kernel device independently of CGNAT marks.
The IPv6 and IPv4 operating leases and timers are separate and use the
existing lifecycle lock. The IPv6 controller caps its kernel leases at
30 seconds and at the remaining monotonic valid lifetime. Endpoint and
provider policy restrict traffic to the documentation simulator, validate
ND and RA scope, and admit related ICMPv6 errors. The stage deliberately
drops all IPv6 fragments before reassembly on selected nodes. This
rejects fragmented Neighbor Discovery and also affects otherwise valid
fragmented data traffic. Applications must fit datagrams to the path MTU
or use transport segmentation. PTB is still allowed for tracked flows. Stateful forwarding tracks the native
return path. No IPv6 translation is configured.

The basic PPP MTU/MRU is 1492 with IPv4/IPv6 TCP MSS ceilings 1452/1432.
The IPv6 ICMP Echo payload boundary is 1444 bytes for basic IPv6 headers.
A router unable to forward a larger IPv6 packet returns Packet Too Big.
The absence of a PD lease does not stop the independent IPv4 PPP service.


Both timers target five seconds after their preceding activation finishes,
with one-second timer accuracy. IPv6 starts after two seconds and CGNAT after
five. Each can spend up to two seconds waiting for the existing lab lock
inside its 25-second systemd runtime budget. systemd can spend two additional
seconds stopping a timed-out service. A run that consumes its full budget can
already exhaust an earlier 30-second grant before the next successful
refresh. Simultaneous starts, SQL delays, slow Docker exec and six
subscriber circuits can extend the gap further. A contender that cannot
get the lock reports deferral and leaves the timed gates to expire.
The stagger and bounded wait improve incidental collisions. They give no
renewal guarantee during repeated overruns or lifecycle operations.

A timer failure stops that family's renewal. The other timer can continue
when the shared lock and common dependencies are healthy. PPP, RADIUS,
PostgreSQL, Docker and routing capacity remain common dependencies.
