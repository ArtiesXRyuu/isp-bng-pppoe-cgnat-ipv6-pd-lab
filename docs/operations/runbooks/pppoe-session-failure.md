# PPPoE session failure

## Alert condition

BNGActiveDown or SubscriberGrantUnhealthy

## Scope and impact

An enabled BNG loses its owned Accel-PPP worker, or forwarding grants fail verification. A zero session count can also be intentional during a maintenance window.

## PromQL

```promql
isp_lab_pppoe_active_sessions and on(node) isp_lab:source_fresh{source="bng"}
```

## Read-only diagnosis

Follow VLAN → PPPoE discovery → LCP → AAA → IPCP/IPv6CP → PD → routing → CGN. Check each boundary in that order. Verify planned ownership before comparing session counts.

## Source verification

`make access-validate PROFILE=full`, `make pppoe-status PROFILE=full`, `make aaa-status PROFILE=full`, `make ipv6-status PROFILE=full`, and `make cgnat-status PROFILE=full`. AAA status can run its dedicated readiness probe. This probe is excluded from the subscriber outcome aggregate.

## Expected evidence

An active circuit appears on the expected NAS with matched accounting generation and current forwarding grants.

## Safe recovery and explicit mutation requirements

After isolating a single failed test circuit, use the owned lifecycle `python -m automation.lifecycle pppoe-reconnect --subscriber SUB-001 --profile full --apply` only for an authorized circuit, substituting its actual name.

## Rollback

Recheck ownership and grants. If the reconnection was for an intentionally disabled test fixture, disconnect the same authorized circuit with `pppoe-disconnect` and `--apply`.

## Escalation

Escalate changed ownership, incomplete Stop evidence, invalid generation, or multiple affected circuits. Preserve private captures under the existing evidence policy.
