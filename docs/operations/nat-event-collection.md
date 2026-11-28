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

Snapshot dumps are non-atomic. The collector drains the event socket for a
bounded period after each dump. If any NEW or DESTROY arrives during the
dump or drain, the checkpoint is incomplete even when the net transition
count is zero. Delayed transitions with a kernel timestamp before the last
covered checkpoint invalidate that interval. ENOBUFS, stale heartbeat,
parser failure, duplicate or missing transitions, clock discontinuity, and
snapshot failure also limit evidence. Unknown loss is reported without an
invented count. Events that appear and disappear entirely between snapshots
can escape detection if both netlink notifications are lost. A reconciled
checkpoint attests to the observed stream and dump agreement.

The collector reports heartbeat and evidence quality separately. A valid
collector heartbeat is at most six seconds old. Lease renewal also needs a
verified snapshot within three snapshot intervals. The collector retries
failed event streams with bounded backoff. The reconciliation timer can
restart a dead collector if the deployment-generation lock is free. A new
collector generation starts with a gap and cannot complete an old lifetime.

The default snapshot interval is 15 seconds. Files seal at checkpoints or
at 1 MiB. Eight sealed segments are retained per deployment generation at
`/var/lib/isp-bng-lab/data/<profile>/<instance>/nat/generations/<generation>/`.
The private manifest records contiguous segment numbers, sizes and SHA-256
digests. Segment numbers and offsets also appear in the records. Unsealed
segments and interrupted rotations are excluded from trace. Reads reject
missing files, gaps in the manifest, checksum errors and concurrent manifest
changes. These checks detect accidental damage and incomplete reads. An
actor with write access to the files and manifest could alter both.
