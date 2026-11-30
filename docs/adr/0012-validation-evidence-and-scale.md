# ADR 0012 — Validation ownership and evidence

Use a central supervisor to run the existing fixtures as independent
bounded processes. Their lifecycle ownership remains authoritative. The
validation run identity lets a supervisor recover failed jobs without
claiming foreign resources. Public CI sees structured, validated summaries
and a digest. Raw evidence remains local and scope-bound. A clean source
quality result is a separate input to the runtime release decision.

Keep the canonical topology and migration history unchanged. Scale attaches
short-lived point-to-point client namespaces to BNG-01 in fresh owned
full-profile labs. Temporary RADIUS accounts live only in the disposable
instance database. This supports direct measurement of establishment,
RADIUS, IPCP and PD. Expanded CGN grants use the existing Stage 06
authorization and finite lease policy with a scoped live tuple witness.
Expanded native routed-LAN forwarding and full subscriber-host throughput
require independent witnesses and remain incomplete. The existing verified elevated-tier CoA is the
only accepted method for temporary subscriber-path capacity measurement.
