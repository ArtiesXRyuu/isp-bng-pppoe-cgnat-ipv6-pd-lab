# RADIUS reject spike

## Alert condition

AuthenticationRejectSpike

## Scope and impact

The recorded reject ratio is above 40% with at least five outcomes in five minutes. Login attempts may fail while existing sessions remain open.

## PromQL

```promql
isp_lab:auth_reject_ratio_5m and on(node) (isp_lab:auth_attempts_5m >= 5)
```

## Read-only diagnosis

Verify the scrape source is fresh. Check the NAS and SQL readiness separately. Confirm whether a controlled Framed-User test occurred in the observation window.

## Source verification

`make aaa-status PROFILE=full` checks AAA readiness and may issue the dedicated readiness probe. For read-only source comparison use the fixed `monitoring_aaa` SELECT in the existing DB-01 local socket and set the role to `isp_metrics`.

## Expected evidence

The aggregate matches retained Framed-User outcomes for an inventory circuit. Readiness probes and pre-policy rejects are separate.

## Safe recovery and explicit mutation requirements

Correct only the affected owned circuit's validated configuration after approval. Use the existing `make subscriberctl` interface and its mutation authorization. Avoid using CoA as a diagnostic.

## Rollback

Revert the specific provisioned profile or test context using the same authorized interface and retain intervening accounting.

## Escalation

Escalate continuing rejects on both NASes, a failed SQL role boundary, or exposure of any authentication material.
