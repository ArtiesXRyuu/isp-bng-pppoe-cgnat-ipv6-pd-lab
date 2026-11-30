# Observability architecture

The full profile can opt in to Stage 10 at deployment. The existing NMS-01 node
keeps its management address, 10.255.0.32, and has no data-plane links. Ordinary
full and smoke deployments still use their baseline topology and image choices.
Smoke renders the schema, Prometheus rules, and dashboards with no scrape targets.

```mermaid
flowchart LR
    A[Owned CLI, kernel, SQL and journals] -->|Fixed read-only queries| B[Trusted host collector]
    B -->|Bounded sanitized JSON| C[Loopback snapshot exporter on NMS-01]
    C --> D[Prometheus on NMS-01]
    D --> E[Grafana on NMS-01]
    B --> F[Private host operational JSONL]
```

The host keeps the Docker and namespace authority already used by the lifecycle.
It verifies container ownership, image ID, capability and mount policy, the host
boot and network namespace fingerprints, and configuration and recovery journal
identities on both sides of collection. Accel-PPP and grant collectors also verify
worker or session generations. Queries run under individual deadlines with at most
four concurrent source jobs, 512 KiB of CLI output per command, and an 18-second
collection budget. The monitoring timer uses a separate lock and reduced CPU
priority. A failed source omits its samples and preserves its last success time
within the same collector generation. Monitoring never renews a grant.

NMS accepts only the schema-validated snapshot and bounded inventory labels.
The HTTP server accepts only fixed paths. The database query uses the DB-01 Unix
socket and immediately enters a read-only transaction under the aggregate-only
`isp_metrics` role. DB TCP reachability and all Stage 09 rules are unchanged.

The NMS processes run as UID/GID 65534 without supplemental groups or Linux
capabilities and with no-new-privileges. Containerlab sets a one-core CPU quota,
a 768 MiB memory limit, and a 512 MiB private tmpfs. The lifecycle validates
these limits and checks that the node has no Docker socket, bindable host storage,
published ports, or device passthrough. Prometheus, Grafana, and the exporter bind
to IPv4 loopback inside NMS. Dashboard and service failure has no forwarding
effect.

See [ADR 0011](../adr/0011-observability-trust-boundary.md),
[monitoring operations](../operations/monitoring.md), and
[metrics reference](../operations/metrics-reference.md).
