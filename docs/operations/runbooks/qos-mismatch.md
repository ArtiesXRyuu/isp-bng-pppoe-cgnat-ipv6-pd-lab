# QoS mismatch

## Alert condition

Verified live session count is below the active session count, or QoS observations become stale

## Scope and impact

Some active subscriber sessions lack matching effective shaping and policing evidence.

## PromQL

```promql
isp_lab_qos_validated_sessions < on(node) isp_lab_pppoe_active_sessions
```

## Read-only diagnosis

Check physical interface traffic and the per-profile download and upload rates. Compare policy with tc. Do not infer subscriber throughput from aggregate active-session byte gauges.

## Source verification

`make qos-status PROFILE=full` verifies SQL, Accel, tc, and kernel evidence in the owned instance. `make check-qos` verifies the static policy.

## Expected evidence

The profile matches SQL, egress shaping is download, and ingress policing is upload. The observed generation must agree across checks.

## Safe recovery and explicit mutation requirements

Restore the authorized circuit's intended rate via the documented subscriber workflow. Any change requires the existing explicit authorization.

## Rollback

Restore the previous plan with the same authorization and verify effective tc state before proceeding.

## Escalation

Escalate unresolved classifier/byte counter differences, stale sources, or a blocked benchmark fixture.
