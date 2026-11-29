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

Planned switchover measures elapsed time from the controlled admission fence.
It is reported as switchover duration. For confirmed unexpected Accel-PPP
worker loss in the original owned namespace, use
`scripts/failover.sh --profile full --mode worker-failure --apply`.
The controller requires the prior supervisor PID/start identity to be gone,
an unlocked supervisor, independent process and listener absence, and a
correlated prior CGN, accounting, and PD generation. An unavailable container
or changed namespace, missing prior evidence, or a restarted worker blocks
the transfer. This mode does not support container-loss recovery.

The runtime reports observation-to-recovery duration when the timestamp of a
spontaneous failure is unavailable. Opt-in controlled worker-failure tests
start the RTO clock immediately before the owned worker stop and use the
verified recovery timestamp as the endpoint. The target is 60 seconds.
Recovery rechecks installed CGN and IPv6 grants, the current delegated route
and CPE address, open accounting, current PPP identity and tc enforcement.
All subscribers need correlated dual-stack HTTP evidence in a shared
20-second window. An expired lease or a changed generation or QoS action
invalidates the sample.

Evidence remains in private instance state. A completed operation is archived
when a later operation starts. Destroy archives the final journal alongside
other instance evidence. Accounting records record a real Stop only when
observed, while controller-confirmed closure is reported separately.
