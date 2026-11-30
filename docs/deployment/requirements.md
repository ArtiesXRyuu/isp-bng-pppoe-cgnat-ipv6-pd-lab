# Stage 02 host requirements

Use an authorized, disposable Ubuntu 24.04 LTS x86_64 VM with kernel 6.8 or
later, a local rootful Docker Engine, buildx, Containerlab 0.83.0, and
Python 3.12. Smoke targets two CPUs, 4 GiB RAM and 12 GiB free disk. Full
targets four CPUs, 8 GiB RAM and 20 GiB free disk. The preflight checks
available capacity and fails on relevant host route, Docker subnet or name
conflicts. Smoke and full share the management CIDR, so only one can run on
a host at a time. The validator also reserves the provider transit and pool
prefixes. Subscriber LAN reuse is confined to node namespaces.

`make preflight` is observational. It checks host/root privileges and
effective NET_ADMIN, NET_RAW and SYS_ADMIN, as well as Ubuntu, x86_64, kernel,
memory, disk, Docker reachability and broker type, Containerlab version,
management and transit conflicts, required pins, and readable/writable
`/dev/ppp`. Runtime device mappings require PPP support for both profiles.
Preflight uses kernel config, built-in module metadata, and loaded module
evidence for bridge, veth, PPP, PPPoE, PPPoX, 802.1Q, Netfilter and IPv6. It
also reports traffic control evidence. Module availability and later-stage
capability checks do not establish protocol readiness.

On the authorized VM, `make preflight PROBE=1` adds a bounded temporary
namespace probe for veth, bridge, IPv6 and nftables. The namespace and
objects disappear when the process exits. Preflight uses no sudo, sysctl
changes or explicit module loads. Containerlab deploy requires root and
an approved named lab on the local Docker socket.

## Version gates

- The image gate requires a verified Ubuntu amd64 manifest, Ubuntu apt
  snapshot, package groups, and Accel-PPP and odhcp6c archives.
- The bootstrap gate requires signed snapshot evidence, host package
  verification, and a verified Containerlab archive.
- Deploy requires verified image inputs, matching local image IDs, the
  expected Containerlab version, and capability and conflict checks.
- The future full-service release gate additionally checks the separately
  tracked service pins, including FreeRADIUS, PostgreSQL, and monitoring.

The current package gates are blocked by missing verification of Ubuntu's
dated snapshot. The cloud executor also lacks rootful Docker, namespace
privilege, and `/dev/ppp`. Consult [versions.lock](../../versions.lock) for exact pins.

## Stage 03 requirements

Layer 2 also requires VLAN-aware Linux Bridge, 802.1Q and 802.1ad stacked
VLAN devices, tc clsact, flower, matchall, and gact. Existing iproute2,
nftables, and tcpdump packages provide the networking tooling and procps
supplies sysctl. The snapshot resolver includes the new package requirement.
The source lock remains gated until it has verified package plans.

Preflight reports kernel evidence and required host binaries without
modifying the system. `PROBE=1` exercises stacked VLANs, bridge filtering,
software ingress actions, and the 1500/1504/1508 MTU settings inside a
disposable namespace. Runtime health checks measure the per-link MTUs.

Stage 04 additionally checks PPP device access in the owned BNG/CPE
containers, effective NET_ADMIN and NET_RAW, Accel-PPP modules and CLI,
pppd and its verified plugin path, conntrack, and nftables NAT/MSS syntax.
The opt-in namespace probe exercises isolated nftables support. Signed
Ubuntu Snapshot pins remain a prerequisite.

## Stage 05 dependencies

The Stage 05 gate tracks FreeRADIUS 3.2.5 with the Noble security update
and PostgreSQL 16. Exact binary and transitive package pins come from the
same signed Ubuntu Snapshot as the existing images. This gate is separate
from Stage 02 preflight and the final release gate. The BNG build enables
the pinned Accel-PPP RADIUS and shaper modules and checks the dictionary
and ELF dependencies. FreeRADIUS and PostgreSQL have separate build
targets plus the existing image scan and SBOM path.

## Stage 06 requirements

The earlier host and image requirements apply. CGN requires nftables NAT,
conntrack, conntrack events and netlink support. CGN and the simulator use
Python 3 from the same verified archive as the other image packages. The
simulator requires bounded iperf3 one-off operation. The owned-node setup
checks routing, nftables transactions, collector readiness, free disk space,
clock agreement with PostgreSQL and the Stage 05 reporting role.
`make preflight PROFILE=smoke CGNAT=1` reports host and lock prerequisites.

Hardening adds a running host systemd manager with transient timer support
for the opt-in Stage 06 supervisor. The verified nftables build must support
key timeouts in maps and concatenated sets, PPP link-group metadata, and the
JSON representation read by the controller. Check these in the owned
kernel namespaces before treating the forwarding path as ready.

## Stage 07 checks

Stage 07 uses the pinned Accel-PPP IPv6 pool, ND and DHCP modules, pppd
IPv6CP, patched pinned odhcp6c, radvd, dnsmasq, conntrack and nftables
IPv6 support. The Ubuntu Snapshot package and image gates still apply.
The isolated host needs systemd, /dev/ppp, and the owned namespace
capabilities. Preflight runs with `IPV6=1`, and setup verifies local
binaries, dictionaries, data-plane routes, and nftables syntax.

## Stage 08 routing and benchmarks

Stage 08 requires the signed router and endpoint packages, FRR Zebra/bgpd
and vtysh, iproute2 TBF/ingress/u32/police, rootful Containerlab and systemd
for the existing lifecycle. Enable the package-requested Zebra capability
only on the two owned BGP routers using the Stage 08 deployment option.
The benchmark also requires cgroup v2 CPU evidence. Debian FRR 10.3 and
iperf3 3.18 are reference checks separate from the unresolved Ubuntu pins.

Stage 09 security acceptance requires actual owned-container inspect and
namespace capability evidence, plus pinned image, scanner and SBOM evidence.
The failover fixture requires the full dual-stack profile with working
PPP, nftables, conntrack, tc, FRR, systemd timers, AAA and database.
See [privilege inventory](../security/privilege-inventory.md).

## Stage 10 monitoring requirements

The optional image adds pinned Prometheus/promtool 3.5.0, Grafana 12.3.1, and
exact Ubuntu Snapshot Python 3 and util-linux packages. The trusted host uses the
existing pinned Python dependencies and the source nodes' existing psql, Accel,
FRR, netfilter and iproute2 commands. NMS needs one core and a 768 MiB memory
ceiling with up to 512 MiB of private tmpfs. Confirm cgroup v2, systemd timer,
the pinned Containerlab resource settings, and standard target image gates.

Stage 11 uses cgroup v2 CPU, memory and PID controllers, explicit rootful
local Docker for runtime modes, and the existing pinned Containerlab,
kernel, device and signed dependency requirements. The [runner guide](ci-runners.md)
documents the manual trust boundary. Reference userspace binaries have
separate prerequisites and do not satisfy target package gates.
