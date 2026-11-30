# IPv6 prefix capacity

## Alert condition

IPv6PrefixCapacityHigh

## Scope and impact

Unexpired delegated slots exceed 80% for one minute. New IPv6 delegations may be affected independently of IPv4.

## PromQL

```promql
isp_lab:ipv6_prefix_utilization_ratio > 0.8
```

## Read-only diagnosis

Verify the rendered pool size and actual bound leases on the affected BNG. Check the source deadline and IPv6CP readiness.

## Source verification

`make pd-status PROFILE=full` and `make ipv6-status PROFILE=full` for owned PD and route witnesses. Private investigation uses the documented `make pd-lookup` arguments.

## Expected evidence

The canonical delegation is in the owned pool and its validity, RIB and grant state agree.

## Safe recovery and explicit mutation requirements

End only explicitly authorized test demand. Any reconnect requires the specific circuit and `--apply` through the lifecycle.

## Rollback

Restore only the intended test session and recheck coverage. Preserve the old generation's evidence.

## Escalation

Escalate duplicate delegation, unauthorized ownership, inconsistent routes, or incomplete coverage.
