# CGN firewall

The existing `configs/cgnat/nftables.conf.in` and its renderer own the
interface-bound source sets, conntrack marks and NAT maps. Stage 09 reuses
their scoped generation cleanup during circuit transfer. CGN IPv6 forwarding
remains disabled.
