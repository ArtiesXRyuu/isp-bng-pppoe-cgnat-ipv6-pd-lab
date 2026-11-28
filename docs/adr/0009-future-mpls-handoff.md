# ADR 0009 — Future ISP-to-MPLS handoff

Status proposed for a separate future integration.

Create a routed handoff between EDGE and a PE in the separate MPLS lab.
A direct BNG-to-PE handoff would require a separate service contract.
Reserve an unused per-handoff /31 and /127 after checking both labs'
inventory. Record reservations before choosing addresses and keep them
outside this lab's management, subscriber, NAT and documentation transit
blocks. A lab ASN on each side and a named customer VRF define the
failure and import/export boundaries. Assign independent per-VRF route
distinguishers and use explicit route targets derived from a documented
registry. Import only the target associated with this subscriber service.

Export only provisioned IPv4 service or CGN return prefixes and the approved
IPv6 delegation aggregate. Import only the approved remote service
prefixes. Use exact policies, import limits and a withdrawal test. Exclude
RFC6598, LAN, management, transit, link-local and default routes unless a
separately reviewed contract provides an explicit exception.

Reserve 4 bytes per MPLS label, accounting for the transport label, service
label and any additional entropy labels, plus Ethernet and possible VLAN
overhead. Validate the resulting payload budget on every hop with both
families before setting PPP MTU and MSS. Test ICMP Packet Too Big and the
actual service path. Preserve IPv4 return through CGN and native IPv6
return through the home BNG.

Use separate ownership, credentials, counters and rollback for the two
labs. Verify dual-stack VRF RIBs, FIBs and label forwarding independently,
including route leaks, maximum prefix and withdrawal. Neither lab requires
the other to boot or run its baseline acceptance suite. This ADR adds no
nodes, links or runtime configuration.
