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
ip link add probeq0 type veth peer name probeq1
ip link add labbrq type bridge vlan_filtering 1 vlan_default_pvid 0 vlan_protocol 802.1Q
ip link set probeq0 master labbrq
bridge vlan add dev probeq0 vid 101 pvid untagged
tc qdisc add dev probeq0 clsact
tc filter add dev probeq0 ingress pref 10 protocol all flower skip_hw \
  num_of_vlans 0 src_mac 02:00:00:00:00:01 action gact pass
tc filter add dev probeq0 ingress pref 1000 protocol all matchall skip_hw action gact drop
"${1:-python3}" - <<'PY_PROBE'
import json

from automation.access import ensure, trunk_filters, verify_filters
from automation.runtime import run

verify_filters(run, "probe0", trunk_filters([(2001, 101)]))
verify_filters(run, "probeq0", [("all", {"num_of_vlans": 0, "src_mac": "02:00:00:00:00:01"})])
vlans = {
    row["ifname"]: row.get("vlans", [])
    for row in json.loads(run("bridge", "-j", "vlan", "show").stdout)
}
ensure(vlans.get("probe1") == [{"vlan": 2001}], "probe trunk VLAN state differs")
customer = vlans.get("probeq0", [])
ensure(
    len(customer) == 1 and customer[0]["vlan"] == 101
    and set(customer[0].get("flags", [])) == {"PVID", "Egress Untagged"},
    "probe customer VLAN state differs",
)
PY_PROBE
printf 'Stage 03 customer/trunk classifiers and JSON inspection verified\n'
nft -f - <<'NFT_PROBE'
add chain inet isp_probe ppp_forward { type filter hook forward priority filter; policy drop; }
add rule inet isp_probe ppp_forward ct state established,related tcp flags & syn == syn tcp option maxseg size > 1452 tcp option maxseg size set 1452
add table ip isp_ppp_probe
add chain ip isp_ppp_probe nat { type nat hook postrouting priority srcnat; }
add rule ip isp_ppp_probe nat oifname "probe0" ip saddr 192.168.1.10 masquerade
NFT_PROBE
printf 'Stage 04 nftables connection tracking, NAT and bounded SYN MSS syntax verified\n'
