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
