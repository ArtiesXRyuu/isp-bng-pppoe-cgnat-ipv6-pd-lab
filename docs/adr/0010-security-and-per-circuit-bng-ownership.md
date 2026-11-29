# ADR 0010 — Session security and per-circuit reconnect ownership

## Decision

The original plan placed every subscriber on BNG-01 with BNG-02 as a global
standby. In the delivered inventory SUB-001–003 normally use BNG-01 and
SUB-004–006 use BNG-02. Preserve that home topology. The explicit full-profile
recovery workflow uses BNG-02's existing standby terminals for SUB-001–003.
SUB-004–006 retain their home assignments and SUB-006 remains suspended.

The controller first closes admission, removes old listeners, stops the old
primary worker when it has no remaining circuits, and verifies old CPE and
provider cleanup. It changes ownership in SQL while the new owner is closed.
It prepares the successor discovery listeners before a distinct SQL open
transaction. Failback uses the same ordering and removes only the affected
terminals from BNG-02.

Use per-circuit epochs and new Class tokens and retain the connecting NAS's
inventory pools. The timed firewall grants are renewed only for active,
observed sessions. Existing CGNAT, native IPv6 and BGP timers retain their
locks and lease caps. Long waits for worker shutdown and service run outside
the deployment lock.

## Consequences

Existing sessions disconnect and start again. IPv4, delegated prefix, NAT
mapping, PPP identity and Class may change. Failback is explicit. A replaced
namespace or insufficient proof leaves standby admission closed. CGN, EDGE,
UPSTREAM, AAA and DB each remain an individual failure domain. There is no
state transfer of live sessions or NAT flows.
