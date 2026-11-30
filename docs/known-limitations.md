# Candidate limitation register

The [Linux checklist](deployment/final-validation-checklist.md) defines the
order of verification. The following rows can serve as issue descriptions
when they do not duplicate existing records.

| Issue | Status and cause | Impact and next verification | Stable blocker |
| --- | --- | --- | --- |
| Dated Ubuntu Snapshot and exact package plans | BLOCKED. Official dated InRelease endpoints returned HTTP 403 on all three suites. | Run the existing resolver with the trusted Ubuntu keyring on a host that reaches the official snapshot. Review, apply and revalidate verified plans. | Yes |
| Target images | BLOCKED by signed target package plans and missing target runtime. | Run `make validate-build PROFILE=full APPLY=1` and verify current local IDs and build fingerprints. | Yes |
| Trivy, SBOM and Buildx provenance | NOT RUN for candidate target images. | Collect actual image-specific evidence and verify it through `make validate-build PROFILE=full APPLY=1`. | Yes |
| Native GitHub dependency review | UNVERIFIED. GitHub API access returned Forbidden. | Verify the same revision’s native dependency-review check. Static pin/hash review is separate. | Yes |
| Linux runtime | BLOCKED. This host is Debian with rootless Docker and lacks required capabilities, Containerlab, PPP/tc features, the PPP device and systemd timers. | Run active smoke and full preflight on the supported Ubuntu host. | Yes |
| Stage 01–11 live protocols and ownership | BLOCKED before deploy. T02, T03 and T05 require actual observations. | Run `make validate-smoke PROFILE=smoke APPLY=1` and `make validate-full PROFILE=full APPLY=1` plus the remaining checklist suites. Verify scoped teardown. | Yes |
| M01–M05 monitoring | BLOCKED on the owned runtime. M01/M05 carry partial security and correlation coverage. | Run the full owned monitoring exercise. Verify listener and scrape isolation, alert transitions, PPP, NAT, PD and heartbeat evidence. Close any required witness gaps. | Yes |
| Expanded native IPv6 LAN and subscriber-host throughput | PARTIAL COVERAGE. Scale exercises real PPP, PD admission and a bounded CGN witness. Expanded LAN traffic, subscriber-host throughput and broader reconciliation are missing. | Complete qualifying witnesses and run `make validate-scale SUBSCRIBERS=100 APPLY=1` while preserving canonical pools. | Yes |
| R04/R05 capacity | PARTIAL COVERAGE. Same-generation CoA elevation covers selected lower-rate geometries. Highest-tier, nested-policy and concurrent dual-stack cases remain incomplete. | Complete missing geometries and use `make validate-performance PROFILE=full APPLY=1` with NAT444 and native IPv6 proof and verified restoration. | Yes |
| Complete BNG container-loss recovery | KNOWN LIMITATION. Recovery fences and reconnects sessions while its topology remains available. | A container-loss claim requires a replacement topology and state-recovery proof. | Outside supported scope |
| Failover RTO | RUNTIME VERIFICATION PENDING. No qualifying measurement for the 60-second target. | Use `make validate-resilience PROFILE=full APPLY=1` and retain monotonic outage and recovery intervals. | Yes for reconnect acceptance |
| Offline distribution and alternate hosts | NOT VERIFIED. No complete offline export, import and deploy or WSL2 validation. | Use native target Linux and authenticated inputs. Verify alternatives before claiming support. | Outside supported scope |
