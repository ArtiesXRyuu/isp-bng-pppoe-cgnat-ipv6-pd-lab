# Operate Stage 07 prefix delegation

Stage 07 extends the owned Containerlab deployment. Prepare its access
fabric and AAA, configure CGNAT, then run `configure-ipv6` before PPPoE
setup. The IPv6 systemd unit shares the existing lock and performs bounded
reconciliation independently of the CGNAT service. Runtime mutations use
the same explicit apply and instance ownership requirements.

```sh
make preflight IPV6=1 PROFILE=smoke
make ipv6-config PROFILE=smoke
make configure-ipv6 PROFILE=smoke APPLY=1
make pd-status PROFILE=smoke
make ipv6-status PROFILE=smoke
```

The CPE runs odhcp6c on ppp-lab. The hook checks its deployment-local token,
device index, and group before recording a lease. It closes the local gate
on an invalid or changed event. The controller validates the BNG route,
starts radvd and dnsmasq, and only then opens timed native gates. Pending
journal recovery closes the inventory-scoped sets before retrying. A lost
worker or superseded generation closes the gates. Prefix reuse clears
scoped IPv6 conntrack along the previous path. An observed IPv6 event never
changes the IPv4 port mapping or grants.

radvd advertises M=0 and O=0 with on-link and autonomous prefix flags and
RDNSS. Its PIO lifetimes decrement from the observed bound. The controller
validates configurations before launching the service. The worker stops
by the delegation's valid deadline. During withdrawal the CPE closes
forwarding and sends a zero-router-lifetime RA with a deprecated PIO and
expired RDNSS. A HOST may retain a stale SLAAC address under the RFC 4862
two-hour rule. The forwarding gate still rejects that prefix.

The isolated simulator provides HTTP 8080, UDP echo 9000, iperf3 5201, and
authoritative IPv6 DNS on UDP and TCP 53. The name `internet.lab.test`
has the simulator's A and AAAA records. The CPE DNS proxy uses only that
IPv6 server, and the owned HOST resolver uses the advertised CPE gateway.
The resolver uses loopback during withdrawal and has no public upstream.

`pd-status` reports route, lease and policy observations. `ipv6-status`
also probes actual HOST DNS and native IPv6 reachability. The combined
healthcheck reports IPv4/CGNAT and IPv6 separately. The read-only
`pd-lookup` command supports an explicit UTC timestamp and delegated /56.
