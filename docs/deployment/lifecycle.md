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
use the same management subnet and therefore cannot run together. There is
no scale deployment target. `make topology` writes a deterministic design
output for review. Use the deployment script to run a lab so that the internal
management bridge, ownership token and baseline policies are installed.

Deploy performs pin, privilege, name and subnet checks, compares local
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
