# Layer 2 access and aggregation

The central inventory defines the circuit identity and the physical veth
endpoints. Smoke enables SUB-001 and SUB-002, ASW-01, AGG-01, and BNG-01.
Full also includes ASW-02 and BNG-02 and enables all six Layer 2 circuits.
Scale remains design-only.

| Subscriber | CPE | Switch and port | C-VLAN | S-VLAN | Home BNG | Inner BNG interface |
| --- | --- | --- | --- | --- | --- | --- |
| SUB-001 | CPE-01 | ASW-01 sub1 | 101 | 2001 | BNG-01 | s2001c101 |
| SUB-002 | CPE-02 | ASW-01 sub2 | 102 | 2001 | BNG-01 | s2001c102 |
| SUB-003 | CPE-03 | ASW-01 sub3 | 103 | 2001 | BNG-01 | s2001c103 |
| SUB-004 | CPE-04 | ASW-02 sub1 | 104 | 2002 | BNG-02 | s2002c104 |
| SUB-005 | CPE-05 | ASW-02 sub2 | 105 | 2002 | BNG-02 | s2002c105 |
| SUB-006 | CPE-06 | ASW-02 sub3 | 106 | 2002 | BNG-02 | s2002c106 |

```text
CPE wan0 — untagged — ASW subN — cbr (802.1Q, per-subscriber PVID)
                                  |
                         s2001/s2002 (tagged C trunk on S VLAN interface)
                                  |
ASW uplink — QinQ — AGG access1/access2 — sbr (802.1ad)
                                  |
                     AGG bng1/bng2 — QinQ — BNG access0
                                  |
                            s2001/s2002 — s<outer>c<inner>
```

The customer sends destination MAC, source MAC, original EtherType, and
payload. The access bridge classifies that untagged frame with the customer
PVID. Egress on the tagged C trunk adds a 0x8100 C-tag. The uplink's 802.1ad
interface prepends a 0x88a8 S-tag. The aggregation bridge checks the S-VLAN
and preserves the C-tag. The BNG removes the S-tag on the outer interface
and the C-tag on the inner terminal. Return traffic traverses the inverse
path. Customer-port egress removes the C-tag.

AGG access1 carries only S2001 with the selected C-VLANs. Full adds access2
with S2002. The BNG ports carry the selected S/C pairs. Full gives each BNG
both S-VLAN sets and one inner interface per subscriber. There is one
aggregation bridge, one uplink per switch and BNG, and no bridge between
BNGs. The planner rejects extra access fabric links. STP is disabled on
this star. Revisit the topology before adding redundant Layer 2 links.

The distributed home-BNG design differs from the original BNG-01-active,
BNG-02-standby scenario. SUB-001–003 keep BNG-01 as home and SUB-004–006
keep BNG-02 as home. Full exposes both terminal sets for validation, with
the other BNG passive per subscriber. Stage 09 should revisit the original
single-active scenario and failover implications. This stage implements
no service failover or subscriber migration.

## Filtering and management separation

The bridges use VLAN filtering, default PVID 0, and explicit membership.
Only customer egress is untagged. Unused ports and `eth0` join no access
bridge. An ingress tc flower rule on each customer port permits only zero
VLAN headers and the expected source MAC, followed by a catch-all drop.
The MAC is a deterministic locally administered unicast address derived
from the inventory CPE ID, with an optional `wan_mac` override in its
VLAN record. It is a fixed lab fixture.

Trunks require exactly two VLAN headers, outer 802.1ad, the permitted
S-VLAN, inner 802.1Q and the permitted C-VLAN. A catch-all rejects native,
priority-tagged customer, single-tagged, reversed, triple-tagged and
unauthorized inputs. The software dissector handles both VLAN bytes and
skb tag metadata. Captures on both sides of a veth independently verify
actual tag order. If offload or capture tooling hides a tag, the check fails
with its pcap retained. Inspect the receiving endpoint before interpreting
an egress-only trace.

Each access-only interface is unnumbered and has IPv6 disabled to prevent
address autoconfiguration. Bridge-specific IP and ARP netfilter hooks and
the corresponding namespace knobs are disabled in owned switch namespaces.
The Stage 02 inet forward-drop rules and IPv4/IPv6 forwarding settings
remain in effect. The lab leaves host physical interfaces, sysctls, and
firewall policy alone.

## MTU

| Interface | Linux MTU |
| --- | --- |
| CPE WAN, ASW customer port and C bridge, BNG inner | 1500 |
| ASW and BNG outer S-VLAN interface | 1504 |
| Physical trunks at ASW, AGG and BNG, and AGG S bridge | 1508 |

The 1492-byte future PPP IP payload plus the 2-byte PPP protocol field and
6-byte PPPoE header gives a 1500-byte Ethernet payload. An Ethernet
header of 14 bytes produces an untagged frame of 1514 bytes without FCS,
or 1518 with it. The C-tag and S-tag add 4 bytes each, giving 1522 without
FCS and 1526 with FCS. Preamble and inter-frame gap are excluded. Veth
captures omit FCS. L05 checks the 1500-byte synthetic session-format payload
at each hop, for every selected circuit, in both directions. It requires
each 1501-byte untagged AF_PACKET send at the originating CPE WAN or BNG
inner terminal to fail with EMSGSIZE before VLAN encapsulation. The
evidence records the interface and rejection layer. AF_PACKET validates
the source netdevice's MTU for untagged Ethernet sends. Tagged frame
overhead on the trunk is checked independently in pcap and can be
represented as skb VLAN metadata until the packet reaches the wire-facing
veth. Live PPP MTU/MRU negotiation remains NOT RUN.

## Captures and Stage 04 contract

Use the capture helper with the recorded profile, node and interface. It
requires root and explicit permission on the isolated VM. Supported points
include CPE `wan0`, ASW subscriber ports and `uplink`, AGG access and BNG
trunks, BNG `access0`, and BNG terminal interfaces.

```sh
scripts/capture-l2.sh --apply --profile smoke --node agg-01 \
  --interface access1 --seconds 5 --ready-timeout 8 --count 128
make access-validate PROFILE=smoke
```

Pcap and logs are written to mode-0700 instance-specific directories under
`artifacts/`. Readiness uses a common startup deadline from the first
launch. The controller stops captures after the traffic and drain phase,
with a remote timeout as a backstop. Allowed bounds are 1–20 seconds
for readiness, 1–60 seconds for activity, and 1–4096 packets per point.
The suite checks reported packet counts, kernel drops, capture exit status,
pcap completeness, Host-Uniq, MAC addresses, and VLAN order. Hitting a
packet limit invalidates the capture. For a configured lab, use
`.venv/bin/python -m automation.lifecycle test-l2 --profile full --apply`
to run the evidence suite directly with the same timeout overrides.

Use `tcpdump -e -nn -r`
on a capture to inspect tag order. Inside an owned switch, `bridge -j vlan show`
shows membership and `tc -s -j filter show dev <port> ingress` shows counters.
`ip -d -j link show` shows parents, VLAN protocols and MTUs.

Generate the BNG map with `make access-config PROFILE=full`. Stage 04
may bind Accel-PPP only to interfaces marked **home** in that profile.
Standby interfaces remain passive to prevent competing PADO responses.
Layer 2 transport is independent of subscriber account status.

The reverse suite first sends a PADI to establish the CPE's per-VLAN
forwarding database entry. It then injects a synthetic PADO from each
BNG terminal with the same Host-Uniq and verifies learned delivery only
to the intended CPE. A separate unknown-unicast control first verifies an
FDB miss, then checks flooding within the same circuit. Neither fixture
starts a PPPoE daemon. Forward and reverse wire evidence is kept separately.

## Implementation references

The [Linux 6.8 flow dissector](https://github.com/torvalds/linux/blob/v6.8/net/core/flow_dissector.c)
counts VLAN headers even when the outer header is carried in skb metadata.
The [iproute2 flower parser](https://github.com/iproute2/iproute2/blob/v6.1.0/tc/f_flower.c)
provides the matching keys used by the generated rules.
