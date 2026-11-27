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
