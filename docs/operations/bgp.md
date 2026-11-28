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

## Hardening and recovery

Each pass verifies the default local/main policy rules, exact routes from
the provider inventory, permitted connected/local address ownership, and
forwarded lookups with the source and ingress interface for each authorized
return path. Alternate tables, source-specific or multipath forwarding,
and unexpected static routes invalidate the verdict. An installed BGP
prefix alone cannot enable a transit grant.

The verifier compares bgpd's running route policy and checks daemon PID,
start time, foreground command and VTY socket inside the original
namespace. A partial renewal closes both sets. An unknown guard or damaged
journal triggers a separate scoped emergency fence. A daemon restart parks
the original deployment behind the fence. Recovery uses the existing
owned destroy and deployment commands, then fresh BGP configuration and
readiness checks. The system does not signal stale PID files or restore
static transit paths. An uncatchable interruption can still leave a
partial timed grant until the 25-second transit expiration.

The BGP verification budget is 14 seconds. Stage 08 IPv4 and IPv6 passes
use a 19-second command budget. All three retain the two-second lock wait,
five-second interval, and 25-second systemd bound. In-lock verification
keeps ownership and state checks consistent. IPv4 and IPv6 leases retain
their 30-second cap. SQL, Docker and CPU delays can still starve a family,
especially in the full profile. Failed checks leave that family's grants
closed or expiring, and shared dependency failures can affect all three.
