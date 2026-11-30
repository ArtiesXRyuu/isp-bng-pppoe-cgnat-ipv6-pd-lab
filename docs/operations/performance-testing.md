# Performance and subscriber scale

## Existing subscriber traffic

```sh
make validate-performance PROFILE=full APPLY=1
```

The validation runner requires a fresh owned full lab and all signed target
dependencies. The benchmark reuses the Stage 08 recovery intent, profile
revision and CoA contracts. For a single-family Basic or Standard trial, it
can request the next existing service tier on the same subscriber session,
obtain receiver goodput under verified tc policy, and restore the original
profile before repeating the lower-tier measurements. The witness compares
Class, SID, interface/group, delegated lease, subscriber and protocol,
direction, family, and stream geometry. It rejects changed sessions, failed
CoA, resource contention and mismatched path evidence. Inspect private raw
iperf3 JSON together with the capacity and restoration evidence. A pending
restoration stops cleanup until the established Stage 08 recovery operation
resolves it.

Conservative gaps remain for highest-tier, nested temporary policy changes
and concurrent dual-stack capacity. End-to-end R04/R05 remain inconclusive
until every required scenario has qualifying actual evidence. The direct
EDGE–UPSTREAM measurement remains diagnostic only.

## Isolated single-BNG access scale

```sh
make validate-scale SUBSCRIBERS=10 APPLY=1
make validate-scale SUBSCRIBERS=25 APPLY=1
make validate-scale SUBSCRIBERS=50 APPLY=1
make validate-scale SUBSCRIBERS=100 APPLY=1
```

A request runs the existing six-circuit capacity case first, then progresses
through the requested tiers. A new full instance with a disposable database
is used for each tier. It creates unique temporary accounts, terminals, MACs
and private client network namespaces, and attaches them to the existing
BNG-01. Real pppd, Accel-PPP, RADIUS and DHCPv6-PD run from verified images.
The fixture checks unchanged limits of 110 IPv4 pool slots, 128 /56s, and 110
canonical deterministic addresses on BNG-01. It starts at most four clients
per batch and stops on unsafe resources or a failed admission/PD batch.

PPP setup begins immediately before spawning the client, ends at the first
witnessed active NAS session, and excludes failed attempts from percentile
samples. PD delay starts at that observation and ends when a unique valid
/56 is observed on the client. P50/P95/P99 use nearest rank
`ceil(p × n / 100)`. The private report records requested and attempted
counts, the attained phase, observed IPCP, PD, authentic accounting,
resource measurements, peer loss and cleanup. Strong thresholds terminate
the exercise on sustained CPU throttling or memory pressure.

The expanded fixture uses the existing timed CGN authorization against real
Class-bound sessions and checks a translated UDP exchange with the owned
simulator. Its namespace attachments lack a separate expanded routed-LAN
service fixture. Native LAN delivery and subscriber-host throughput remain
unqualified at expanded levels. Verified access and CGN observations can
continue to the next tier while full T05 remains inconclusive. A blocked preflight yields no scale measurement or capacity claim.
