# BNG firewall

The Stage 06 provider and Stage 07 native IPv6 renderers own the BNG's timed PPP
forwarding sets. The Stage 09 management overlay denies local IPv4 PPP services
except echo and related ICMP errors. The IPv6 renderer owns ND, DHCPv6 and PTB
handling. Discovery listening and active ownership are managed by the same
PPPoE lifecycle.
