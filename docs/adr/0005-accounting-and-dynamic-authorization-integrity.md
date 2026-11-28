# ADR 0005 — Allocation evidence and Class-bound session control

RADIUS authorization and admission share a snapshots-and-revalidation
contract. The current subscriber revision and rate must still match when
post-auth commits the Class. Diagnostic probes authenticate separately
from subscriber admission and do not grow accounting or admission tables.

Accounting writes serialize on the immutable admission. Conflicts fail
closed and missing Stops remain incomplete. The reporting lookup returns
an identity only for a complete unique interval. Multiple possible
allocations are kept visible so IP reuse is possible without implying
definitive Stage 06 attribution.

Dynamic Authorization uses Class in SQL, the local CLI, and the NAS
request verifier. The NAS independently enforces the timestamp window
and duplicate suppression. A lost response may require reconciliation
and never justifies sending a stale action to a newer Class.
