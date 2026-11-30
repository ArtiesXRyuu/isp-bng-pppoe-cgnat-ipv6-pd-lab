# BNG recovery pending

## Alert condition

RecoveryPending

## Scope and impact

An authoritative full-profile ownership transition has not reached RECOVERED after one minute. The affected circuits may be fenced.

## PromQL

```promql
isp_lab_recovery_pending == 1 and on(node) isp_lab:source_fresh{source="recovery"}
```

## Read-only diagnosis

Inspect the owned state-machine phase, current NAS, and epoch. Distinguish worker-loss recovery from complete BNG namespace loss.

## Source verification

`make resilience-status PROFILE=full`, `make pppoe-status PROFILE=full`, and the private `resilience.json` authorized through the existing incident workflow.

## Expected evidence

Ownership, accounting generation, timed grants, and actual dual-stack service agree before the completed RTO is visible.

## Safe recovery and explicit mutation requirements

Follow the Stage 09 recovery runbook. Execute the specifically authorized failover or failback with `APPLY=1`; alerts do not trigger either action.

## Rollback

Resume a valid interrupted phase through the existing Stage 09 operation. Use failback only after the prior operation reaches RECOVERED.

## Escalation

Escalate namespace loss or replacement, ownership mismatch, or unverifiable packet evidence. Complete container-loss recovery is unsupported.
