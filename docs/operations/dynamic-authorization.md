# Dynamic Authorization

AAA-01 sends CoA and Disconnect from the managed network to UDP 3799.
The namespace firewall and Accel-PPP both restrict the sender to AAA-01.
Each NAS has its own private Dynamic Authorization key. Requests must
include the NAS name and address, username, NAS session ID, IPv4, current
Class, and Event-Timestamp. CoA also requires precisely one valid rate.
The patched NAS rejects missing, duplicate, and unsupported attributes.

A localhost-only Accel-PPP CLI column exposes the active Class. The
controller joins it to fresh SQL accounting and the admission's NAS and
circuit snapshot. It rechecks the NAS immediately before transmission.
The NAS independently compares Class against the active session under its
session lock. A request targeting the previous Class cannot target a new
session that reused the NAS session ID or IPv4.

The request authenticator is verified and the timestamp must fall within
30 seconds of NAS time. The listener suppresses an authenticated duplicate
from a bounded in-memory cache for 61 seconds. Retransmission of a
suppressed request may produce no reply even when the first request
succeeded. The sender uses one bounded attempt and reconciles against
the live state. The cache is volatile across restarts, clocks must be
synchronized, and current Class matching stays mandatory. DAE uses the
RFC 5176 Request and Response Authenticators. DAE Message-Authenticator
and transport encryption are outside this lab implementation.

For FreeRADIUS 3.2.5 the controller requires the verified reply report,
source, packet ID, summary and exit status. The tested Noble build returns exit 0 for ACK and exit 1 for a verified
NAK that fails its default ACK filter. The latter must report a decoded
NAK, one filter failure, and zero lost replies. Lost packets and invalid
replies remain distinct.
A result with insufficient evidence is UNVERIFIED.

For CoA the controller checks the expected SQL profile, Class, reported
Accel-PPP rate, downstream TBF, ingress u32 police rate and class state.
This is kernel configuration evidence. Bandwidth enforcement requires
later throughput tests. A successful Disconnect requires the old Class
and Accounting-Stop to agree. When the CPE has returned on another
Class, the new session is left intact. A suspended account stays
ineligible for subsequent admissions.

## Stage 08 service-rate evidence

In Stage 08 mode, an authenticated CoA ACK triggers a comparison of the
current SQL plan, NAS Filter-Id and shared IPv4/IPv6 tc state for the
same PPP generation. The opt-in performance fixture records before and
after goodput and restores the original SQL rate and live state.
[QoS runbook](qos.md) · [Throughput runbook](throughput.md)
