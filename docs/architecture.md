# Logical architecture

For current protocol behavior and runtime boundaries, see the
[broadband protocol flow](architecture/broadband-flow.md).

```mermaid
flowchart LR
    H1["HOST-01–03"] --- C1["CPE-01–03"]
    H2["HOST-04–06"] --- C2["CPE-04–06"]
    C1 -- "C-VLAN 101–103" --- S1["ASW-01"]
    C2 -- "C-VLAN 104–106" --- S2["ASW-02"]
    S1 -- "S-VLAN 2001" --- A["AGG-01"]
    S2 -- "S-VLAN 2002" --- A
    A --- B1["BNG-01"]
    A --- B2["BNG-02"]
    B1 -- IPv4 --- C["CGN-01"]
    B2 -- IPv4 --- C
    C -- IPv4 --- E["EDGE-01 · AS65001"]
    B1 -- IPv6 --- E
    B2 -- IPv6 --- E
    E -- "Dual-stack eBGP" --- U["UPSTREAM-01 · AS65002"]
    U --- I["INTERNET-01"]
    B1 -. RADIUS .-> R["AAA-01"]
    B2 -. RADIUS .-> R
    R -. SQL .-> D["DB-01"]
    M["NMS-01"] -. telemetry .-> E
```

Solid lines show data-plane paths. Dashed lines show selected control-plane
relationships on the management network. Service nodes join that network by
`mgmt0`. NMS is one logical component and may use multiple containers later.

| Layer | Responsibility |
| --- | --- |
| HOST and CPE | Generate traffic, establish PPPoE, request DHCPv6-PD, and advertise a delegated /64 on the subscriber LAN |
| ASW and AGG | Isolate C-VLANs per access switch, encapsulate with an S-VLAN, and deliver the tagged circuits to the assigned BNG |
| BNG | Terminate PPPoE, exchange RADIUS messages, assign subscriber addresses and prefixes, and apply rate policy |
| CGN | Translate shared IPv4 addresses using deterministic TCP/UDP ports and return traffic to the appropriate BNG |
| EDGE, UPSTREAM, and INTERNET | Exchange lab-only routes and provide a simulated internet destination |
| AAA, DB, and NMS | Authenticate synthetic accounts, persist accounting and subscriber data, and collect telemetry |

## Data paths

IPv4 flows from the host through its CPE and PPPoE access circuit to the BNG.
The CPE translates its reused LAN addresses to its PPP IPv4 address, and the
BNG defaults toward CGN. CGN translates to its assigned documentation
IPv4 address and forwards via EDGE and UPSTREAM to INTERNET. Return traffic
reaches EDGE, then CGN for reverse translation, then the BNG holding the
subscriber pool or more-specific PPP session route.

IPv6CP establishes PPP link-local connectivity. DHCPv6-PD gives the CPE a
routed /56. A /64 selected from it serves the host LAN. The BNG defaults to
EDGE, then traffic passes through UPSTREAM to INTERNET without NAT66. EDGE
routes each /49 toward its BNG on the return path. The optional global PPP
WAN pool is independent from the delegated LAN prefixes.

## Future MPLS/SR-MPLS L3VPN handoff

EDGE is the lab-side CE. A future backbone PE is the BGP peer in a dedicated
lab VRF. Allocate a dedicated dual-stack L3 point-to-point interface or tagged
subinterface. Agree the interface and VLAN identifiers, IPv4 and IPv6
addresses, peer ASNs, MTU (including any PE encapsulation overhead), and BGP
timer policy in the handoff record. The PE manages labels, route
distinguishers, and route-target import/export. EDGE exchanges IPv4 and IPv6
unicast routes without carrying MPLS labels on the CE link.

Allowlist only agreed simulated aggregates or CGN external host routes and
IPv6 delegated blocks. Import only agreed lab destinations or an explicitly
approved lab default. Deny management, subscriber shared IPv4, and reused
CPE LAN ranges. Apply maximum-prefix limits and fail closed when the VRF,
addresses, or policies are undefined. Acceptance requires reachability in
both directions and evidence of isolation from other VRFs and the public
internet. The interface, VRF, and BGP adjacency are future design work.

## Stage 02 runtime boundary

Smoke and full use a generated set of Linux nodes and veth links. Subscriber
LAN and transit addresses are installed after links exist. Access and QinQ
interfaces remain unnumbered and unbridged. Nodes share an internal
management bridge within a deployment, and each has a separate network
namespace. Node-local firewall and forwarding policies prevent management
from carrying subscriber transit or public traffic. The preserved management
IPv4 peer connectivity is for later control services.

AAA, DB, and NMS share a lifecycle-only image. A running container signifies
only lifecycle reachability. See [ADR 0002](adr/0002-containerlab-floor.md)
and the [lifecycle guide](deployment/lifecycle.md).

## Stage 03 access fabric

The access stage builds a VLAN-filtering customer bridge on each selected
ASW and a service-VLAN-filtering star on AGG-01. BNGs terminate nested
802.1ad and 802.1Q interfaces without starting discovery services. See the
[access architecture](architecture/l2-access.md) for the VLAN map, fencing
rules, tag order, MTU budget, and Stage 04 activation contract.

## Stage 04 subscriber sessions

Accel-PPP listens on the Stage 03 home terminals. The CPE initiates from
its unnumbered WAN interface and obtains an IPv4 point-to-point assignment
through IPCP. Authorized session state opens a peer-only CPE forwarding and
NAT path. See the [PPPoE contract](protocols/pppoe.md).

## Stage 05 control plane

AAA-01 terminates authentication and accounting from the two BNGs and
uses DB-01 for SQL authorization and subscriber records. The management
network carries these exchanges and Dynamic Authorization. The existing
access VLANs, IPv4 pools, LAB forwarding boundaries, and topology profiles
remain authoritative for physical subscriber access. See the [AAA port
matrix](operations/aaa.md) and [accounting contract](operations/accounting.md).

## Stage 06 IPv4 subscriber path

The [NAT444 architecture](architecture/nat444.md) defines the CPE and CGN
translation points, provider routes, subscriber grants, and segregation
from the management network.

## Stage 07 native IPv6

The [dual-stack architecture](architecture/dual-stack.md) describes
the unchanged IPv4 NAT444 path and separate native IPv6 forwarding.

The optional Stage 08 control plane adds eBGP over the existing
EDGE–UPSTREAM transit and verifies shared subscriber QoS at the BNG.
[Stage 08 architecture](architecture/routing-qos.md)
