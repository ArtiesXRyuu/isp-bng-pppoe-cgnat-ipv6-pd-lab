# Operate the Stage 08 BGP transit

The managed workspace currently blocks the runtime prerequisites.
An authorized isolated deployment becomes eligible when its signed image
and package locks, kernel and device probes, and local supervisor are ready.

```sh
make preflight PROFILE=smoke BGP=1
make bgp-config PROFILE=smoke
make deploy PROFILE=smoke BGP=1 APPLY=1
python -m automation.lifecycle configure-aaa --profile smoke --apply
make configure-cgnat PROFILE=smoke APPLY=1
make configure-ipv6 PROFILE=smoke APPLY=1
make configure-bgp PROFILE=smoke APPLY=1
python -m automation.lifecycle configure-pppoe --profile smoke --apply --aaa --connect-all
make bgp-status PROFILE=smoke
make qos-status PROFILE=smoke
```

Deploying with `BGP=1` authorizes the package's Zebra capability set only
for the two provider routers. It does not switch routing mode by itself.
`configure-bgp` validates the existing static routes and firewall,
records pending state and fences provider data traffic. It then prepares
origins, validates and starts Zebra and bgpd, and removes the static
EDGE–UPSTREAM service paths. It verifies peers, advertised prefixes,
locally accepted paths, Zebra's installed routes and the kernel FIB before
opening the transit. The existing systemd lifecycle renews a bounded lease.
A failed transition leaves the owned instance fenced for inspection or
destruction. Standalone Stage 06 and Stage 07 continue to use static mode.

The configured peer addresses are `10.254.0.21` and `10.254.0.22` on the
/30, and `2001:db8:ffff:3::1` and `2001:db8:ffff:3::2` on the /64.
`bgp-status` reports Zebra, bgpd, listener ownership, the firewall, and
per-family adjacency, exports, BGP RIB and Zebra/kernel FIB consistency.
The full health check adds authorized HOST reachability. Unexpected fields,
unexpected next hops and incomplete JSON are treated as degraded evidence.

The opt-in `integration-bgp` suite owns its own lifecycle. Its controlled
peer temporarily originates forbidden routes and checks both export
suppression and import rejection following an observed BGP UPDATE. The
withdrawal case changes the owned EDGE veth only. It checks both peers
and both RIB/FIB families, exercises blocked HOST traffic and isolation,
restores the link, and records elapsed monotonic convergence. Kernel
withdrawal and recovered reachability are separate observations.

Debian FRR 10.3 was used only for parser reference and JSON source
inspection. The signed target Ubuntu package and actual kernel behavior
remain gated.
