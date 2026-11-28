# ADR 0003 — Explicit local PPPoE fixture

Stage 04 uses home-only listeners and instance-local random CHAP-MD5
credentials. The Stage 03 topology and account status remain authoritative.
An explicit full fixture exercises normal account policy. A separate
capacity flag permits SUB-006 for that disposable test alone. PAP is
an explicitly selected smoke fixture. The BNG has no runtime dependency on
a future RADIUS service. Stage 05 must remove the local authentication path
as part of the cutover and fail closed when the AAA service is unavailable.

CPE NAT and forwarding are tied to the active IPCP tuple and the BNG's
PPP peer. CGNAT and IPv6 are later integrations.

The pinned `chap-secrets` lookup uses the username independently of the
terminal. VLAN isolation, exact listener placement, duplicate-session
denial and healthcheck circuit validation solve separate problems.
Stage 05 must authorize the username against BNG-provided NAS-Port or
equivalent circuit identity before admitting a session, remove local
credentials and fixture options, and fail closed on AAA loss. A test
with valid credentials on the wrong circuit must prove authorization
denial while the username has zero active sessions.
