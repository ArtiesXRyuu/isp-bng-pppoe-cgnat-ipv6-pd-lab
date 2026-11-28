# Stage 04 PPPoE contract

The Stage 03 VLAN map supplies the only allowed Access Concentrator
listeners. BNG-01 (AC-Name `isp-bng-01`) uses `s2001c101`, `s2001c102`, and
`s2001c103` for SUB-001–003. BNG-02 (AC-Name `isp-bng-02`) uses
`s2002c104`, `s2002c105`, and `s2002c106` for SUB-004–006. Smoke binds
only the first two BNG-01 terminals. The standby terminals are passive.
Both BNGs require Service-Name `isp-broadband`. The CPE uses `nic-wan0` and
selects both the service and its home AC. Ubuntu Noble's pppd 2.4.9 package
provides the `rp_pppoe_service` and `rp_pppoe_ac` aliases and Host-Uniq,
PADI timeout, and attempt options. Build and fixture startup validate the
installed plugin path against the local ABI.

Discovery EtherType `0x8863` carries PADI, PADO, PADR, PADS, and PADT.
Acceptance checks actual discovery in both directions on the CPE, access
switch, aggregation, and home BNG ports. It verifies the PADI broadcast,
Host-Uniq, service, AC and AC-Cookie correlation, MAC addresses, QinQ tag
ordering, zero discovery IDs and the assigned PADS ID. Standby captures
must show the forward PADI and silence from the standby AC. The session
capture uses the same Ethernet endpoints and PPPoE ID. The per-daemon
CLI session identity is tracked separately.

The parser checks PPP control and option lengths. LCP and IPCP require
an exact Configure-Ack for each peer's latest request, matching identifier
and ordered option bytes. Negative replies invalidate the request. LCP
verifies both 1492 MRUs and the BNG's request for CHAP-MD5. CHAP requires
a matching BNG challenge, CPE response, and BNG result. The report stores
codes and identifiers and omits authentication payloads. IPCP checks both
wire addresses against accel-cmd and both point-to-point interfaces.
The CPE answers the BNG's CHAP challenge without requiring mutual
authentication. PAP remains a separate opt-in smoke fixture.


## Accel-PPP and address allocation

This stage builds Accel-PPP commit `d80cdc61e82f7beb578f6c8232644f508ec95bb5`.
It loads `pppoe`, `log_file`, `auth_chap_md5`, `chap-secrets`, and
`ippool`. The isolated PAP fixture substitutes `auth_pap`.
The source implements the core PPP, LCP, IPCP, CLI, and `single-session=deny`
options. `ppp.ipv4=require` and `ppp.ipv6=deny` scope the service.
`accel-cmd` connects to namespace-local 127.0.0.1:2001.

| BNG | Pool subnet | PPP peer | Dynamic IPCP range |
| --- | --- | --- | --- |
| BNG-01 | 100.64.0.0/25 | 100.64.0.1 | 100.64.0.10–100.64.0.119 |
| BNG-02 | 100.64.0.128/25 | 100.64.0.129 | 100.64.0.138–100.64.0.247 |

The pool uses the `p2p` allocator. Each assignment appears as a point-to-point
/32 endpoint pair, with the remote endpoint reachable through the PPP
interface. The peer is outside the allocatable range. IPCP can reuse a
released address, and reconnect does not promise the same address.

## MTU and isolated reachability

The PPP IP MTU/MRU target is 1492 and preserves the Ethernet budget
1500/1504/1508. IPv4 TCP headers of 20 + 20 bytes give an MSS ceiling
of 1452. CPE nftables clamps only SYN/SYN-ACK packets with an existing
larger MSS, and only on the permitted subscriber forwarding path. The
IPv4 DF ping boundary is 1464 payload bytes with a 20-byte IPv4 header
and 8-byte ICMP header and no IPv4 options. Wire and endpoint checks are
required to prove these caps.

The static HOST uses the CPE LAN address as default gateway. The CPE
accepts gateway forwarding only from the static HOST address toward
the active BNG PPP peer, and masquerades the source to the current
IPCP address. The BNG terminates peer-local traffic and has forwarding
off. Management forwarding is blocked. The optional dnsmasq config
is local-only and is not automatically started.

The pinned `accel-pppd/extra/chap-secrets.c` backend looks up the username
and secret independently of the inbound terminal. Home-only listeners
limit which interfaces answer. Duplicate-session denial limits simultaneous
use of one username. A free username with valid credentials can authenticate
through another home terminal on the same BNG. The acceptance probe compares
the real daemon outcome and terminal with packet and interface evidence.
An inventory mismatch detected by healthcheck is an operational fault.

Stage 05 requires circuit-aware RADIUS authorization using a trusted
NAS-Port or equivalent terminal identity, mapped to the subscriber's
allowed circuit. The cutover must remove the local backend, fixture
credentials, and authorization flags and deny access when AAA is
unavailable. Stage 06 owns the second NAT and routing handoff. Stage 07
can enable IPv6CP and PD after its IPv6 policy is present.
