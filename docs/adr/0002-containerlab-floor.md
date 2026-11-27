# ADR 0002 — Containerlab baseline and runtime boundaries

Stage 02 renders Linux nodes with Containerlab 0.83.0. Interface names and
addresses come from the inventory, with `mgmt0` represented by Docker's
`eth0` and kept outside the veth lists. Linux nodes are privileged by
default upstream unless overridden. The generated topology sets
`privileged: false` and adds only `NET_ADMIN` to Docker's normal capability
set, which includes `NET_RAW`. Only BNG and CPE get the PPP device. Containers
run a non-root idle process. Docker exec with UID 0 handles lab namespace
setup, and probes run through that same scoped mechanism.

Use a precreated Docker `--internal` bridge and set
`mgmt.external-access: false`. In Containerlab 0.83.0 the flag skips its
Docker forwarding-rule installation. Docker still manages firewall and
bridge state for the internal network. Node-local policy removes management
defaults, blocks IPv4 management egress outside the permitted peer subnet
and to the host bridge gateway, blocks IPv6 management traffic and Docker's
embedded DNS upstream path, and drops forwarding. Docker daemon and host
administrators remain trusted. The topology forbids physical NICs, host
network/PID sharing, bind mounts and port publishing.

Pin the Ubuntu OCI index and amd64 manifest separately and use the latter
in builds. Apt uses signed dated snapshot metadata whose digest must match
the lock. Pin Accel-PPP and odhcp6c to checked source archives. FRRouting and
the PPPoE plugin use Ubuntu's snapshot packages. Future service dependencies
have a separate release gate. See [deployment requirements](../deployment/requirements.md).
