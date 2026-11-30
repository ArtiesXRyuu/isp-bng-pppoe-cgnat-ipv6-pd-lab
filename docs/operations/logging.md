# Structured operational logging

The trusted host collector writes the instance's `operational-telemetry/`
directory under existing private evidence storage. Records use
[schema version 1](../../schemas/observability-event.schema.json). Polling
records have a UTC observation timestamp and a null event timestamp. A source
timestamp is present only where the source actually recorded the event.
The config SHA-256 identifies the rendered monitoring configuration. NAT and
grant records carry the canonical mapping digest. The opaque lab run ID supports
authorized correlation across the separate evidence stores.

Operational records contain fixed node, event, severity, evidence, and quality
fields. The allow-list excludes usernames, addresses, ports, MACs, session IDs,
Class, passwords, tokens, and packet payloads. Source/circuit detail used to verify
an observation remains in the existing authorized source. Avoid copying private
reports or Grafana credentials into CI artifacts or incident tickets.

Operational JSONL uses directories with mode 0700 and atomically replaced 0600
segments with a 128 KiB limit and up to 12 segments. Seven-day age retention uses
observation time. The durable checkpoint follows segment publication. Restart
reads retained segments, revalidates schema, and deduplicates by the event ID.
Out-of-order records are evaluated independently for retention. Failures emit a
fixed storage or schema category and degrade the logging source. A failed logging
write does not alter subscriber state or evidence journals.

Gap observations are incomplete. For private attribution, use the original
bounded [NAT trace](nat-trace.md) and [IPv6 prefix delegation](ipv6-prefix-delegation.md)
workflows. Compare the deployment generation, mapping and event time, and demand
complete authoritative accounting and coverage. Preserve the underlying data
under its existing retention and incident evidence rules.

### Durable NAT mirror cursor

The operational mirror binds its private checkpoint to the deployment, NAT
generation, mapping digest, sealed segment SHA-256, sequence and record
offset. Each acquisition can inspect up to four sealed segments and copy up
to 128 sanitized GAP or flow-open observations. Backlog is processed on later
cycles. Segment checksums and the manifest are checked before advancing.
The cursor is written after the JSONL data, so restart can replay safely.
Event identifiers derive from committed record identity, which distinguishes
two events with identical UTC timestamps. The mirrored timestamp reflects the
authoritative conntrack collector's observation time.

On retention overrun, record a mirror discontinuity and retain incomplete
coverage for that NAT generation. Stop cursor advancement on a malformed or
replaced anchor or changing manifest. JSONL write success and mirror
completeness are reported separately. The mirror does not extend private
attribution intervals or replace the authoritative event log.

Size rotation stages a private, durable replacement before evicting the
oldest operational segment. A restart can validate and finish a staged
rotation. Age retention uses a monotonic advance bound across wall-clock
jumps. Corrupt or lost age checkpoints use retained observations as a
conservative restart point. Authoritative NAT, PD and RADIUS stores remain
under their existing retention contracts.
