# NAT event collection

CGN-01 launches one root-owned collector through a private advisory lock.
The conntrack command listens for events and reconciles the live flow set
against periodic dumps using IPv4 `extended,id,ktimestamp` records. NEW, UPDATE and
DESTROY retain the original source and the reply destination. The reply
destination is the translated source tuple. The event includes the deployment,
CGN, collector generation, flow and event IDs, protocol, translated and
original coordinates, mark, UTC observation time, and mapping schema and hash.
The source and integrity fields distinguish events, snapshots and gaps.
Kernel start and stop timestamps use UTC with one-second precision when the
owned namespace supports conntrack timestamps. Missing timestamps remain null. The evidence contains
neither packet payloads nor authentication material.

Snapshots detect disagreements with the event stream. Events received while
a snapshot runs are excluded from that reconciliation comparison and
considered again at the next checkpoint. Initialization emits an incomplete
window until reconciliation obtains a consistent baseline. ENOBUFS, other
netlink diagnostics, malformed relevant tuples, unseen flow transitions,
duplicate events, snapshot disagreement, collector restart, and a clock jump
open incomplete windows. Drop counts remain unknown when netlink provides no
exact count. A snapshot checkpoint cannot substitute for a missing flow event.
An unwritable log, rotation error or dead event stream prevents a new
reconciled checkpoint. Trace also rejects truncated segments.

The default snapshot interval is 15 seconds. The log rotates after 1 MiB and
retains eight private segments at
`/var/lib/isp-bng-lab/data/<profile>/<instance>/nat/`. The mapping, grant
history and collector heartbeat share the directory. `make nat-events` lists
retained segment sizes and heartbeat health for the owned instance. The collector retries a failed event stream with bounded backoff. Each restart opens a new generation and cannot complete previously unmatched flow
lifetimes. Preserve the directory through the existing persistence procedure
if historical evidence is required.
