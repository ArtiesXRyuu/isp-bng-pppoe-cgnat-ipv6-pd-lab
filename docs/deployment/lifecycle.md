# Lab lifecycle

Run the following on an authorized, isolated Ubuntu VM after the image and
dependency gates pass. Use a trusted checkout and invoke the root commands
explicitly as the VM administrator.

```sh
make preflight PROFILE=smoke PROBE=1
make build
make deploy PROFILE=smoke APPLY=1
make healthcheck PROFILE=smoke
make destroy PROFILE=smoke APPLY=1
```

Replace `smoke` with `full` consistently for the larger profile. The profiles
use the same management subnet and therefore cannot run together. Use the opt-in scale validation target for expanded access fixtures. `make topology` writes a deterministic design
output for review. Use the deployment script to run a lab so that the internal
management bridge, ownership token and baseline policies are installed.

Baseline deploy starts topology and access. The [quickstart](quickstart.md) uses
`make up` for ordered broadband setup and optional monitoring. Deploy performs pin, privilege, name and subnet checks, compares local
image IDs against recorded build metadata, and creates a labelled internal
Docker bridge. Containerlab starts idling non-root processes, then creates
veth pairs. A bounded post-deployment step waits for the required endpoints,
removes management default routes, loads a per-node nftables policy, brings
links up, and configures existing LAN and transit addresses. IPv6 link
addresses are point-to-point assignments checked by IPAM, and are installed
without Duplicate Address Detection. Access and QinQ links remain unnumbered.

Health compares Docker and Containerlab inspect data, node images and
resources, checks veth state and addresses, pings management and directly
connected links, checks default-route absence, and evaluates IPv4 and IPv6
leakage separately. Subscriber CPEs and hosts have no routes to the simulated
internet or to external documentation destinations. Family-specific local
canaries must hit nftables egress-drop counters. This sends no packets to the
public internet. A topology pass does not indicate service readiness.

State is stored under root-only `/var/lib/isp-bng-lab`. Operations are
serialized. Each deployment records its own token in the state and resource
labels. On a failure, cleanup verifies ownership before stopping containers,
runs Containerlab destroy for the exact topology, then removes the verified
bridge by ID. Cleanup refuses foreign attachments or collisions, and retains
state when rollback is incomplete. Destroy is safe to repeat after successful
cleanup. Keep the deployment checkout available for recovery until the lab
is destroyed.

Containerlab may write names to the host's `/etc/hosts`, write managed SSH
configuration and create network namespace symlinks. Its destroy command
cleans up lab entries. Docker creates and removes the management bridge and
its associated firewall state. The lifecycle commands do not flush global
host firewall rules or remove unrelated images, volumes or networks.

On the authorized VM, `make integration APPLY=1` builds and verifies smoke,
destroys it and redeploys it, and verifies that an unrelated sentinel network
survives. Set up a verified Docker host before running this target. Ordinary
unit tests execute no deployment.

## Stage 03 access setup

After Stage 02 baseline configuration, deploy derives the access plan from
the recorded inventory and revalidates the container and network ownership.
The Stage 03 step verifies effective NET_ADMIN, takes only affected lab
veth ports down, installs and inspects all memberships and tc filters, then
raises the ports. It disables bridge netfilter and IPv6 autoconfiguration
only in the recorded lab namespaces. Host tools enter just the owned network
namespace for these writes, which avoids Docker's read-only proc sysctl mount.

Run `scripts/configure-access.sh --profile smoke --apply` under the same
lifecycle lock to configure a healthy pre-Stage-03 instance or verify an
already configured one without editing it. Unexpected pre-existing state
blocks setup. Failed setup leaves affected ports down and retains its pending
marker. New deployments use the existing instance rollback. For an existing
instance with a pending marker, destroy that verified instance and deploy it
again. Healthcheck retains the Stage 02 checks and verifies the Stage 03
configuration when recorded. `make access-validate` requires the Stage 03
state and verifies L01 on the live deployment.

`make integration-l2 PROFILE=smoke APPLY=1` and
`make integration-l2 PROFILE=full APPLY=1` create, test, and remove their
own instances on the authorized Ubuntu VM. Resolve dependencies and build
the images first. Case evidence is saved under `artifacts/` and remains
after cleanup. See the [capture guide](../architecture/l2-access.md).

Stage 04 starts only through an explicit local fixture configuration on an
owned Stage 03 deployment. See the [session lifecycle](../operations/session-lifecycle.md)
for authorization flags, service commands, captures, and cleanup.

## Stage 05 persistence

The existing deployment ID determines the DB-01 bind path under
/var/lib/isp-bng-lab/data. Container ownership and the exact bind source
and destination are verified before services start. Teardown stops
the owned BNGs first, then FreeRADIUS and PostgreSQL. It retains the
instance database and its recovery keys outside the disposable state
directory. Default destroy has no database purge option.

Archive a stopped cluster or use pg_dump with a matching PostgreSQL
major version and a private credentials file. Verify the backup before
any operator-managed purge. Failed schema migrations roll back automatically.
For an applied schema change, use a new forward migration or restore a
verified backup into isolated storage. Destructive rollback is separate
from normal migration and destroy commands.

## Stage 06 lifecycle

`CGNAT=1` selects the optional evidence mount at deploy time. Apply Stage 03
access, configure AAA and then configure CGNAT before starting PPPoE. The
CGN binds a distinct private directory for each instance. The deployment
verifies the mount, owned routes, namespace identity, collector and simulator.
The usual destroy preserves the mount's source directory. See the
[CGNAT operational procedure](../operations/cgnat.md).

The opt-in CGNAT configure command starts a bounded systemd timer named
for the deployment instance. Routine rechecks share the lifecycle lock.
Destroy stops that timer and its service before removing owned containers.
Each configure generation writes to a new NAT evidence directory. Prior
generation directories and database storage survive default destroy.

## Stage 07 lifecycle

Configure the native IPv6 routes, simulator, and firewall after CGNAT
and before PPPoE setup. The Stage 07 controller reconciles PD under
the existing lock. Default destroy stops the owned timer and preserves
the database and deployment evidence. [Stage 07 operation](../operations/ipv6-prefix-delegation.md)

## Stage 08 mode

Use an explicit BGP-enabled deployment. After L2, configure AAA, CGNAT and
IPv6 before starting Stage 08 routing. Configure PPP subscribers after
transit RIB/FIB verification. The existing instance record scopes both
the BGP refresh timer and the measurement reservation. Destroy refuses
to race an active reservation. A partial BGP transition remains fenced.
[BGP runbook](../operations/bgp.md)

## Stage 09 security and recovery

New owned deployments install a management allow-list and namespace-local
redirect restrictions. Normal profile home assignments remain as rendered.
The full profile can separately opt into manual [recovery](../operations/recovery.md)
and [failback](../operations/failback.md). The controller uses the same
deployment lock, plus the existing benchmark reservation. Pending operation
state blocks conflicting provisioning and benchmark changes.

## Opt-in monitoring

Choose `MONITORING=1` at both build and full-profile BGP deployment. NMS-01 is
already in the full inventory. After existing AAA, CGNAT, IPv6, BGP, and PPPoE
configuration, use `make configure-monitoring PROFILE=full APPLY=1`. Monitoring
health is reported separately. Independent collection and stop operations preserve
the established recovery and reconciliation timing contracts. Destroy stops any
owned monitoring timer first and retains host evidence.
