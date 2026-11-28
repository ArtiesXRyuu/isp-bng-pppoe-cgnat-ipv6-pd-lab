# BNG reconnect recovery

Use an explicitly authorized owned full dual-stack Stage 08 deployment built
from the Stage 09 checkout. The regular deployment and service setup install
the namespace policies. Use the normal full RADIUS fixture and start its
authorized clients before recovery.

1. Run `make resilience-status PROFILE=full` and inspect AAA, discovery,
   route, PPP, QoS and grant evidence.
2. Run `make failover PROFILE=full` to read the operation preview.
3. Run `make failover PROFILE=full APPLY=1` for a controlled failover.
4. Inspect the journal, including per-subscriber RTO and last evidence.

The state machine is `FAILOVER_PENDING`, `PRIMARY_FENCED`,
`OLD_STATE_RETIRED`, `OWNER_TRANSFERRED`, `STANDBY_ENABLED`,
`RECONNECTING`, `VERIFYING`, and `RECOVERED`. An interruption is reported
as `FAILED_FENCED` after verified fencing, or `RECOVERY_REQUIRED` when
fencing or successor state needs verification. The current phase remains in
the journal. After restoring management access and AAA health, use
`make reconcile-sessions PROFILE=full APPLY=1` to revalidate and resume.
Repeated SQL operations for the same operation/epoch are idempotent.

The controller writes its intent before fencing, blocks renewal for affected
sessions, and requires supervised worker or listener readback. Losing contact
with the primary supplies no evidence of shutdown. Namespace replacement,
a changed boot, or an unreadable journal requires owned cleanup and
redeployment. A stopped container whose namespace cannot be verified cannot
complete the transfer.

RTO starts at the controlled admission fence and ends upon correlated HTTP
from the actual HOST over both families, plus a verified new Class, address,
prefix, QoS and active grants. The target is 60 seconds. The journal retains
the phase timestamps, subscriber milestones and worst observed RTO. A result
above 60 seconds records a missed target. Lease expiration is a safety bound,
not proof of completed recovery.

Evidence remains in private instance state. A completed operation is archived
when a later operation starts. Destroy archives the final journal alongside
other instance evidence. Accounting records record a real Stop only when
observed, while controller-confirmed closure is reported separately.
