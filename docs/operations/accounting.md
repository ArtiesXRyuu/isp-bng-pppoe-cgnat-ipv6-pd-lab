# RADIUS accounting

A committed admission stores a random 128-bit RADIUS Class and the
subscriber, NAS identity and source, circuit, MAC, session ID, profile,
rate, and IPv4 pool used at authorization. The BNG echoes Class in
accounting. The same NAS session ID or IPv4 can be reused with a new
Class, subject to the accounting integrity checks below.

Start, Interim-Update, and Stop are distinct observations. PostgreSQL
stores UTC timestamps. A valid Event-Timestamp takes precedence. In its
absence the server uses the receipt time adjusted by Acct-Delay-Time.
The SQL boundary limits delay to 300 seconds, allows five seconds of
future event skew, and checks plausibility against admission and the
previous observations. Mandatory NULL values, conflicts in identity or
address, impossible timing, and conflicting Stops return failure. The
server suppresses Accounting-Response when SQL cannot accept an event.

A valid repeat is idempotent. A delayed Start can fill a missing start
before an observed Stop. It cannot reopen the record or move a known
Start. Delayed interims leave closed records untouched. Repeated Stops
preserve the first valid Stop and its cause. Accounting-On and
Accounting-Off do not synthesize per-session Stops.

Counter values combine the 32-bit octets and gigawords. Increasing
gigawords preserve an observed wrap. A decrease in newer reconstructed
counters marks the record ambiguous for reset or unreported wrap.
Out-of-order observations do not add to or reduce the stored high-water
values. Those values do not establish exact traffic totals after a reset.

## IPv4 attribution for Stage 06

Use the reporting role and the read-only lookup, passing the subscriber
IPv4 and the UTC time from the future CGNAT event.

    SELECT * FROM lookup_ipv4_allocation('100.64.0.10', '2026-11-28T00:00:00Z');

| Result | Meaning |
| --- | --- |
| unique-verified-match | A single complete, internally consistent observed interval contains the event, with no other plausible allocation |
| no-match | No observed candidate covers the time |
| ambiguous-match | Multiple complete intervals contain the event |
| incomplete-interval | One candidate could cover the event but its boundaries or admission snapshot cannot establish attribution |
| conflicting-allocation | Multiple candidates could cover the event, including an incomplete or overlapping interval |

Only a unique verified match returns the account and Class. Candidate
counts are available for the other results. The verified interval uses
observed Start inclusive and Stop exclusive. Admission establishes an
earlier policy decision. It does not show when the IPv4 was assigned.
The last accepted accounting time shows the most recent observation.
It is insufficient to close an open interval. The admission-to-Start gap
and missing Stops therefore remain explicit ambiguities. Dynamic reuse
can continue even when a previous Stop is missing, and the lookup flags
the affected overlap. Historical rows upgraded from migrations 001 and
002 stay available as legacy evidence.

Stage 06 needs live proof of the admission, allocation, and accounting
relationship before using this lookup for subscriber attribution.

The Stage 06 [trace command](nat-trace.md) combines this contract with a
versioned port map, reconciled evidence of the actual flow, and the
recorded Class of the kernel forwarding grant. It checks for competing
allocations over the timestamp uncertainty interval using the reporting role.

## Stage 07 prefix accounting

Migration 004 stores authorized controller observations of IA_PD and the
installed /56. Accel-PPP can send Delegated-IPv6-Prefix in Interim-Update
after allocation. Accounting-Start can precede DHCPv6, and a reported
prefix alone cannot establish a completed lease. The read-only lookup
joins controller evidence to the exact NAS session and Class. It uses
inclusive activation and exclusive confirmation and retirement bounds,
and distinguishes absent, incomplete, ambiguous, and conflicting
allocations. IPv4 lookup and migration 001–003 checksums are unchanged.
