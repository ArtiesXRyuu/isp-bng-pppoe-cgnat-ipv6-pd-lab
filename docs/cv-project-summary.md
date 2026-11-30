# ISP Broadband Access Lab

**CV description:** Built an isolated ISP access lab with Containerlab, Linux and Accel-PPP. Implemented PPPoE and RADIUS subscriber authorization, deterministic CGNAT, native IPv6 Prefix Delegation, dual-stack BGP, QoS, and Prometheus/Grafana observability. Added validation with commit-bound evidence and separate codebase and Linux release gates.

- Modeled 24 logical nodes, 23 data-plane links and six subscriber circuits across CPE, QinQ access and aggregation, two BNGs, CGN, edge, upstream, AAA, SQL and NMS.
- Implemented Class-bound session accounting, deterministic port blocks, PD lease lifecycle, fenced reconnect-based BNG recovery and owned cleanup.
- Verified 590 Stage 11 unit tests and 30 userspace reference tests, including PostgreSQL, FreeRADIUS, Accel-PPP, FRR/iperf3 and monitoring. See the [candidate acceptance record](acceptance.md).
- Built opt-in 10/25/50/100 subscriber fixture tiers. Capacity, end-to-end throughput and failover RTO remain unmeasured. The 60-second reconnect objective is a design target.

**Stack:** Ubuntu, Docker, Containerlab, Linux Bridge, nftables, tc, Accel-PPP, FreeRADIUS, PostgreSQL, FRRouting, Prometheus, Grafana, Python and GitHub Actions.

See [runtime and coverage limitations](known-limitations.md) for the outstanding Linux, image security and performance acceptance evidence.
