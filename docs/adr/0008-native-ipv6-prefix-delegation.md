# ADR 0008 — Native delegated IPv6 over the existing PPP session

Use Accel-PPP's home-node /49 pool and the pinned DHCPv6-PD server to issue
dynamic /56s. Require route evidence, the current PPP device, and the
accounting Class before forwarding. Retain the strict Access-Accept
allow-list. Dynamic PD does not require adding prefix overrides to RADIUS.

Use independent expiring IPv6 forwarding leases and a family-specific
timer. Share the authorized PPP device identity without reusing its IPv4
NAT mark. Keep the existing CGNAT path for IPv4. Route IPv6 over the direct
BNG–EDGE links with aggregate discards and no translation.

The evidence records observation, activation, confirmed forwarding, and
retirement separately from NAS accounting. Requiring both evidence
sources can return an incomplete result during outages or before Stop.
Validate the gate and kernel race behavior in the pinned runtime before
treating Stage 07 as verified.
