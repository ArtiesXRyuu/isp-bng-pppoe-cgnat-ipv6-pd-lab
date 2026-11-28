# IPv6CP and DHCPv6 Prefix Delegation

IPv6CP negotiates IPv6 PPP interface identifiers using Configure-Request and
Configure-Ack. Each CPE has a circuit-specific IID and the BNG uses `::1`.
The addresses on PPP are link-local. The CPE asks for DHCPv6 IA_PD only after
IPCP and IPv6CP are consistent with its live, authorized PPP session.

The pinned Accel-PPP server offers a dynamic /56 from the home's /49.
The CPE sends Solicit, accepts an Advertise for its client DUID and IAID,
then sends Request and verifies the Reply. The controller requires the
installed BNG /56 route on the actual PPP interface before forwarding.
The pinned client event hook validates `PREFIXES`, its `class` IAID field,
exclusions, the source link-local address, and the selected server DUID.
The client patch exports the DUID already selected by odhcp6c. Each CPE
has a stored DUID-UUID unique to its deployment and uses IAID 1.
DUID and IAID are protocol identifiers. RADIUS authorizes the circuit.

Normal preferred and valid lifetimes are 120 and 240 seconds. Accel-PPP
sets T1 to half and T2 to four fifths of the preferred lifetime. Renew
uses the bound server. Rebind can omit the server identifier. On SIGTERM,
odhcp6c can send Release. The pinned server does not acknowledge or free
the delegation on Release. It removes PPP routes and releases the pool
allocation when the session ends. A withdrawn local lease closes IPv6
forwarding even if that PPP-owned server route remains until teardown.

IPv6CP framing follows the design of RFC 5072. The DHCPv6 exchange uses
IA_PD and IAPREFIX as described by RFC 9915 and its predecessors. Release
handling, timer edge cases, complete option processing, and recovery are
subject to the pinned implementations and live interoperability tests.
