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
`--subscriber SUB-001 --apply` to manage the CPE. On automatic PPP recovery,
run `make cgnat-sync PROFILE=smoke APPLY=1` to reconcile the new NAS session
and account. A status of `quarantined` requires another sync after 120
seconds. An interface index or namespace conflict requires an owned
redeployment. Check SQL/RADIUS readiness, owned routes, simulator sockets
and the collector heartbeat when a subscriber has PPP but cannot reach the
simulator. Inspect local counters `cgnat_forward_drop`,
`cgnat_fragment_drop`, and `cgnat_egress_drop` in the owned nodes.

Run `make integration-cgnat PROFILE=smoke APPLY=1` and the equivalent
full invocation on fresh lab instances. Use `make integration-cgnat-exhaustion
PROFILE=smoke APPLY=1` for the separate bounded workload. It opens at most
513 clients per protocol against a single target in a fresh deployment,
checks the allowed ports against observed conntrack, and removes the owned
instance. On a slow system, flow expiry can prevent saturation before the
workload reaches the block boundary. Table-limit fault conditions,
cross-destination reuse and recovery remain separate live cases.

The deployment gates on snapshot, packages, local rootful Docker and existing
AAA preflight. Configuration verifies ownership, current image IDs, routes,
namespace clocks, nftables syntax and collector/service readiness before
enabling IPv4 forwarding in provider namespaces. Destroy removes owned
runtime resources and preserves the database and NAT evidence directories.
