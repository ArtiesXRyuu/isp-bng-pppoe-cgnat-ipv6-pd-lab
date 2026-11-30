# ADR 0011 — Stage 10 observability trust boundary

**Status:** Accepted for the laboratory implementation.

## Decision

Use the owned host lifecycle for source reads, namespace and generation checks,
and write-only transfer of aggregate snapshots. NMS serves snapshots locally and
runs Prometheus and Grafana without capabilities. Apply the existing signed Ubuntu
package-plan gate to the optional monitoring image. Verify Prometheus by its
upstream release checksum and Grafana by its official Ubuntu OCI manifest digest.
Include monitoring in the audited release image set.

The SQL monitor role has no login and reads only the forward-only aggregate view.
The view counts authenticated circuit outcomes and packet-derived accounting
evidence. Monitoring never receives SQL credentials, individual station data, or
raw accounting rows. Use an independent, bounded operational log and preserve
private attribution in the original stores.

## Consequences

A missing, stale, or malformed source suppresses its measurements independently of
HTTP scrape success. Counter resets follow the underlying authority. An initial
dashboard may show No data while collectors or rules initialize. Monitoring TSDB
and dashboard runtime state are ephemeral. The managed cloud can exercise userspace
binaries and PostgreSQL access control. Owned full-profile monitoring acceptance
depends on the existing target-package, kernel, image, and private GitHub gates.
