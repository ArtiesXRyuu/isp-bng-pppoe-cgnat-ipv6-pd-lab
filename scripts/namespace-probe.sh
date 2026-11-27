#!/bin/bash
# The probe must run in a newly unshared network namespace.
set -euo pipefail
self_ns=$(readlink /proc/self/ns/net)
if [[ $self_ns == "$(readlink /proc/1/ns/net)" || $self_ns == "$(readlink "/proc/$PPID/ns/net")" ]]; then
  printf 'Refusing probe without a separate network namespace\n' >&2
  exit 1
fi
ip link add probe0 type veth peer name probe1
ip link add labbr0 type bridge
ip link set probe0 up
ip -6 addr add 2001:db8:ffff::1/64 dev probe0 nodad
nft add table inet isp_probe
printf 'Temporary namespace, veth, bridge, IPv6, and nftables verified\n'
# Prove the named VLAN protocols and ACL syntax on disposable links only.
ip link set probe0 mtu 1508
ip link set probe1 mtu 1508
ip link set labbr0 type bridge vlan_filtering 1 vlan_default_pvid 0 vlan_protocol 802.1ad
ip link add link probe0 name probes type vlan protocol 802.1ad id 2001
ip link set probes mtu 1504
ip link add link probes name probec type vlan protocol 802.1Q id 101
ip link set probec mtu 1500
ip link set probe1 master labbr0
bridge vlan add dev probe1 vid 2001
tc qdisc add dev probe0 clsact
tc filter add dev probe0 ingress pref 10 protocol 802.1ad flower skip_hw \
  num_of_vlans 2 vlan_id 2001 vlan_ethtype 802.1Q cvlan_id 101 action gact pass
tc filter add dev probe0 ingress pref 1000 protocol all matchall skip_hw action gact drop
printf 'Stage 03 stacked VLANs, bridge VLAN filtering, MTU and tc filters verified\n'
