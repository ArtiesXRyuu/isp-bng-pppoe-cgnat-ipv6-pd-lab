# CPE firewall

The existing PPP hook and `automation.pppoe.cpe_rules` own IPv4 CPE filtering
and the NAT active set. `automation.render_ipv6.cpe_policy` owns native IPv6,
LAN RA/ND and DNS controls. WAN input and replies remain restricted by the
relevant current interface, family, addresses and conntrack flow.
