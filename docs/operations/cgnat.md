# Operate the Stage 06 CGN

Use an authorized isolated Ubuntu 24.04 host with a verified image build.
The deployment owns its network, containers, namespaces and evidence directory.
Commands that configure or update the lab require explicit application.

```sh
make preflight PROFILE=smoke CGNAT=1
make cgnat-config PROFILE=smoke
make deploy PROFILE=smoke CGNAT=1 APPLY=1
python -m automation.lifecycle configure-aaa --profile smoke --apply
make configure-cgnat PROFILE=smoke APPLY=1
python -m automation.lifecycle configure-pppoe --profile smoke --apply --aaa --connect-all
make cgnat-status PROFILE=smoke
make healthcheck PROFILE=smoke
```

Use `--full-fixture` for full PPP setup. The normal full profile has five
active subscribers and one suspended subscriber. The sixth subscriber requires
the existing `--capacity-fixture` authorization. The larger scale profiles
remain design-only.

Use lifecycle `pppoe-connect`, `pppoe-disconnect` or `pppoe-reconnect` with
`--subscriber SUB-001 --apply` to manage the CPE. The owned systemd timer
rechecks PPP sessions after initial setup, recovery, LCP timeout or RADIUS
Disconnect. After verified cleanup, it reevaluates quarantined addresses
automatically once 120 seconds have passed. `make cgnat-sync PROFILE=smoke
APPLY=1` remains available for controlled diagnostics and recovery.

Each pass has a 25-second process limit and runs under the lifecycle lock.
The timer waits five seconds after a pass stops. CGNAT leases expire within
30 seconds when they cannot be renewed. They renew only after live NAS,
SQL and device identity checks and a healthy simulator and collector. Existing
PPP sessions are governed by the Stage 05 admission policy. Long lifecycle
operations may hold the lock long enough for CGNAT leases to expire. A
changed namespace or corrupt journal requires owned recovery with a new
deployment generation. The status command shows the timer, collector
heartbeat, evidence checkpoint, simulator, and kernel-verified lease state.

Run `make integration-cgnat PROFILE=smoke APPLY=1` and the equivalent
full invocation on fresh lab instances. Use `make integration-cgnat-exhaustion
PROFILE=smoke APPLY=1` for the separate bounded workload. It opens at most
513 clients per protocol against a single target in a fresh deployment,
checks the allowed ports against observed conntrack, and removes the owned
instance. On a slow system, flow expiry can prevent saturation before the
workload reaches the block boundary. TCP/UDP cross-destination tests measure actual reuse across service ports and
verify the assigned block after cleanup. The separate kernel table-limit
probe uses a disposable network namespace and at most 129 clients. It only
runs the saturation phase if the pre-existing limit is at most 128 flows.
It leaves kernel-wide conntrack settings untouched. Collector death,
reconciler termination, journal mismatch and partial-update faults have
separate fixtures. Review the current [acceptance status](../status.md).

The deployment gates on snapshot, packages, local rootful Docker and existing
AAA preflight. Configuration verifies ownership, current image IDs, routes,
namespace clocks, nftables syntax and collector/service readiness before
enabling IPv4 forwarding in provider namespaces. Destroy removes owned
runtime resources and preserves the database and NAT evidence directories.

## BNG ownership transfer

The recovery controller removes old BNG and CGN grants with the existing
scoped IPv4 cleanup and preserves the 120-second reuse quarantine. A
replacement session uses the active NAS's original map. The old conntrack
mark and NAT state remain tied to the old generation.
