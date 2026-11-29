# Operate Stage 07 prefix delegation

Stage 07 extends the owned Containerlab deployment. Prepare its access
fabric and AAA, configure CGNAT, then run `configure-ipv6` before PPPoE
setup. The IPv6 systemd unit shares the existing lock and performs bounded
reconciliation independently of the CGNAT service. Runtime mutations use
the same explicit apply and instance ownership requirements.

```sh
make preflight IPV6=1 PROFILE=smoke
make ipv6-config PROFILE=smoke
make configure-ipv6 PROFILE=smoke APPLY=1
make pd-status PROFILE=smoke
make ipv6-status PROFILE=smoke
```

The CPE's pinned odhcp6c export supplies the bound client and server DUIDs
and the IAID from its single IA_PD entry. Upstream `PREFIXES` encodes IAID as
`class` and omits the value for IAID 1. The event hook requires the separate
`PD_IAID` export even when `class` is absent. It checks the server's
link-local source and the expected home pool and PPP identity. Event writes
and gate application share a lock. Once an active handler begins an update,
the old lease record is ineligible for refresh. If revocation fails or the
handler dies mid-update, the kernel's original timeout bounds stale forwarding.

Reconciliation closes retired or invalid generations before attempting
admission. It rejects duplicate live prefix observations even if only one
route currently matches. Before reuse, it deletes and verifies conntrack
entries for the exact /56 in each original and reply tuple direction on
CPE, BNG, EDGE, UPSTREAM and INTERNET-01. A cleanup failure fences admission.
The pending journal path fences kernel grants before recovery. Real PPP
ifindex reuse and crash timing still require authorized kernel tests.

The pinned Accel-PPP `ipv6/dhcpv6.c` Release handler discards the message.
The CPE withdraws its local authorization and the controller removes the
BNG grant independently. The server route and pool allocation can remain
until PPP teardown, when `ev_ses_finished` deletes the active route and
returns the prefix. The lab keeps this pinned behavior.

radvd advertises M=0 and O=0, on-link and autonomous PIO flags, and RDNSS.
The controller checks the configuration and uses SIGHUP on the same radvd
process during renewal. dnsmasq keeps its listener on the same LAN address
and receives a refreshed watchdog deadline. PIOs decrement. radvd stops
early enough to bound the last router and RDNSS advertisements by the lease
deadline. Controlled withdrawal sends zero router, PIO and RDNSS lifetimes
from the LAN link-local address with hop limit 255. A killed process may
leave stale host state until its advertised expiry. The RFC 4862 two-hour
rule can preserve a SLAAC address longer. Timed forwarding gates enforce
authorization regardless of stale host state.

The isolated simulator provides HTTP 8080, UDP echo 9000, iperf3 5201 and
authoritative DNS over IPv6 UDP and TCP 53. The CPE dnsmasq forwards solely
to that simulator for the lab A and AAAA records. RDNSS supplies discovery
information. Because the owned Linux HOST may lack an RDNSS consumer, the
controller writes that container's resolver file to use the CPE gateway.
Withdrawal restores the container's loopback resolver. IPv4 and IPv6
literal-address forwarding remain separate. Both A and AAAA resolution
through this configured resolver depend on the CPE and IPv6 DNS path.
The system makes changes only inside owned containers.

`pd-status` reports route, lease and policy observations. `ipv6-status`
also probes DNS over UDP and TCP from the HOST and native reachability.
The combined healthcheck reports the two families separately. The
[accounting runbook](accounting.md) describes UTC prefix attribution.

## BNG ownership transfer

The full profile preinstalls empty timed sets for approved circuits on both
BNGs. The current Class and PPP generation can open only the owned branch.
Recovery closes the old gates, stops RA and the PD client, and retires
the old prefix evidence. Prefix-specific conntrack cleanup stays local
to the retired generation. The pinned Accel-PPP DHCPv6 Release limitation
still applies. A host retaining an old address does not retain authorization.
