# Operational evidence GAP

## Alert condition

Conntrack evidence GAP or operational-log storage unavailable

## Scope and impact

A private attribution interval can be incomplete even when forwarding is healthy.

## PromQL

```promql
isp_lab_nat_evidence_gap == 1 or isp_lab_operational_log_ready == 0
```

## Read-only diagnosis

Compare observed UTC time and config/mapping hashes. Determine whether collection lag, storage, or authoritative evidence produced the gap.

## Source verification

`make cgnat-status PROFILE=full`, `make pd-status PROFILE=full`, and authorized `make nat-trace` or `make pd-lookup` with the original event time and scope.

## Expected evidence

The operational record marks incomplete evidence. A definitive private lookup requires complete accounting and NAT or PD coverage.

## Safe recovery and explicit mutation requirements

Address only the owned monitoring storage fault or restart monitoring via the documented apply targets. Keep the original evidence intact.

## Rollback

Keep the record incomplete if critical inputs cannot be recovered. Restore operational collection before retaining new observations.

## Escalation

Escalate disk exhaustion, clock jumps, invalid generations, or missing authoritative coverage. Do not infer a subscriber from the operational logs.

## Mirror and storage diagnostics

Compare `isp_lab_operational_log_ready` with
`isp_lab_operational_nat_mirror_complete`. A failed write and a lagging or
incomplete mirror are different problems. Inspect the bounded private cursor
and the committed NAT manifest through the trusted host. Recovery may replay a
sealed batch after interruption. Retained event identifiers prevent duplicate
entries. A retention overrun remains incomplete for that NAT generation.
Preserve the authoritative evidence and escalate a bad segment hash or replaced
manifest before attempting attribution.
