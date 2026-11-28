# Measure subscriber throughput

Run performance checks only on an approved isolated Stage 08 deployment.
`make performance-qos PROFILE=smoke APPLY=1 CAPACITY_FIXTURE=1` exercises
the managed lab. The single-subscriber CLI is available through
`scripts/measure-throughput.sh --profile smoke --subscriber SUB-001 --apply --capacity`.
The optional capacity check uses an independent benchmark listener on the
owned EDGE–UPSTREAM transit. It leaves subscriber policers enabled.

The matrix measures Basic, Standard and Premium in both directions and
both IP families. TCP runs use one and four streams with three repeats
of 25 measured seconds and three omitted seconds. UDP offers a controlled
rate with 1,200-byte payloads. The simultaneous dual-stack test starts one
UDP client per family from the same HOST. Upload is the ordinary direction.
Download uses reverse mode. Two concrete simulator addresses support one
one-off process per family on port 5201. A reservation protects the lab
during testing, while short ownership and tc checks use the deployment
lock. The reconciler continues during the measured traffic.

Normalized evidence includes receiver and sender results, packet loss and
jitter for UDP, TCP retransmits, runtime CPU and quota metrics, dates, raw
JSON references, verified subscriber generation and tc counter deltas.
The classifier compares every repetition and the median to the nominal
rate ±15% and requires a capacity baseline of at least 120%. Missing or
insufficient capacity is inconclusive. A verified rate or upper-bound
violation fails. The independent capacity path does not reproduce PPPoE
and NAT444 overhead, so CPU contention and endpoint limits are separately
reported. PPPoE headers, MSS, scheduling, and policing loss can all lower
the application goodput. These figures describe a lab capability.

The opt-in plan-change case uses the audited subscriber operation, verifies
authenticated CoA and the same generation, measures both rates and restores
the original plan. If the kernel rate cannot be verified after restoring
SQL, the fixture reconnects only the selected owned subscriber and verifies
restoration with the new generation.
