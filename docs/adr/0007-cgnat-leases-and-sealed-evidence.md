# ADR 0007 — Expiring CGNAT admission and sealed NAT evidence

## Decision

Bind CGNAT admission to a verified NAS/session allocation, a per-device PPP
link group and nftables element leases. Use a singleton transient systemd
timer in the isolated host and the existing instance lock. Reserve generation
marks in a durable journal before publishing. Treat uncertainty about partial
publication as a reason to close the gates and clean up scoped conntrack
state before quarantine.

Seal observed conntrack events into generation-specific segments. Bind trace
to the manifest, mapping hash, exact flow lifetime, confirmed grant interval
and existing read-only SQL accounting boundaries.

## Tradeoffs

Timer failure and long operations trade CGNAT availability for bounded
authorization. Evidence collection rejects races and incomplete observations,
which increases inconclusive traces. Checkpoint agreement does not establish
loss-free kernel delivery. The journal and manifest are private integrity
records and rely on the host trust boundary. Live validation is required for
device recreation, nftables transactions, conntrack faults and both traffic
directions.
