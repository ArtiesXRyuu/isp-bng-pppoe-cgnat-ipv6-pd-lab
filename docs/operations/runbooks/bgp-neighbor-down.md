# BGP neighbor down

## Alert condition

BGPNeighborDown

## Scope and impact

The expected FRR neighbor is no longer established for a specific address family. The existing timed transit fence controls forwarding.

## PromQL

```promql
isp_lab_bgp_established_neighbors < on(node,address_family) isp_lab_bgp_expected_neighbors
```

## Read-only diagnosis

Compare both routers, the planned address family and ASNs. Check route policy, RIB/FIB consistency, and transit authorization.

## Source verification

`make bgp-status PROFILE=full`. From the owned edge or upstream node use `vtysh -d bgpd -c "show bgp summary json"`.

## Expected evidence

The pinned peer and imported/exported prefixes match both FRR and kernel observations after recovery.

## Safe recovery and explicit mutation requirements

Reverse only a previously authorized laboratory fault using its documented rollback. Leave the current timed fence in force and require explicit apply for runtime changes.

## Rollback

Revert the exact lab change, verify both AFIs, then verify subscriber paths.

## Escalation

Escalate failed RIB/FIB validation, missing ownership, or unresolved native IPv6. Preserve the existing expiry and fencing contracts.
