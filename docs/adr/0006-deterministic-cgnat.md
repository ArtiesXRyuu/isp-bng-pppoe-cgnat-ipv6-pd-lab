# ADR 0006 — Deterministic IPv4 CGN and session-bound attribution

## Decision

Use inventory-derived TCP and UDP blocks at CGN-01 and separate IP-only ICMP
translation. Route IPv4 from each BNG through its CGN link. Apply the
subscriber gate at BNG against the active PPP ifindex and address and at CGN
against the home ingress and connection generation. Quarantine reuse after
scoped cleanup. Keep default Stage 04 deployment peer-only unless Stage 06
is explicitly selected.

Store mapping digests, grant generations and event streams in the deployment's
private volume. Require a reconciled NAT lifetime and the same Class from the
read-only accounting contract before returning definitive attribution.

## Consequences

An active PPP session can exist while CGN admission is pending or
quarantined. New grants need live AAA and the current service and collector.
Retained deterministic mappings support candidate lookups even when evidence
is insufficient for identity. Runtime claims require packet captures and
conntrack with the verified Ubuntu image and target kernel. The architecture
and operational details are in [NAT444](../architecture/nat444.md).
