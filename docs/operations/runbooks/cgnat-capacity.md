# CGNAT capacity

## Alert condition

CGNConntrackHigh

## Scope and impact

Kernel conntrack exceeds 80% of its observed maximum for one minute. This can affect new IPv4 flows. NAT slot pressure is a separate measure.

## PromQL

```promql
isp_lab_conntrack_utilization_ratio > 0.8
```

## Read-only diagnosis

Compare count and maximum in the same kernel namespace. Compare configured slots, live verified slots, and quarantine independently.

## Source verification

`make cgnat-status PROFILE=full` and, in owned CGN-01, `sysctl -n net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max`.

## Expected evidence

The kernel ratio agrees with Prometheus and a verified mapping digest is attached to operational evidence.

## Safe recovery and explicit mutation requirements

Stop any authorized load generator through the same fixture and let flows expire. Changing kernel sizing requires an explicitly authorized change to the isolated laboratory.

## Rollback

Restore any load fixture only after the kernel settles. Preserve the quarantine and generation witnesses.

## Escalation

Escalate continued growth, evidence GAP, or an unexpectedly low maximum. Preserve data needed for attribution.
