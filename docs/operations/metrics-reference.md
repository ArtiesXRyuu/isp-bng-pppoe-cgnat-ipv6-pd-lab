# Metrics reference

All exposed series start with `isp_lab_`. The [machine-readable contract](../../monitoring/metrics-contract.yml)
defines the source, collection method, labels, units, per-metric cap, interval, freshness, reset
semantics and missing-data behavior. The global source-series cap is 4,096. Labels are selected
from the inventory and fixed enumerations and dynamic PPP interfaces are excluded.
Source failures preserve the last-success timestamp within the same trusted generation.
Valid measured zero stays visible. Missing or expired samples are absent.

### Metric catalogue

| Metric suffix | Type | Unit | Authority | Labels |
| --- | --- | --- | --- | --- |
| `source_up` | gauge | boolean | Trusted collector | node, source |
| `source_last_success_timestamp_seconds` | gauge | seconds | Trusted collector | node, source |
| `source_collection_duration_seconds` | gauge | seconds | Trusted collector | node, source |
| `source_errors_total` | counter | count | Trusted collector | node, source |
| `snapshot_deadline_timestamp_seconds` | gauge | seconds | Trusted collector | node, source |
| `pppoe_active_sessions` | gauge | count | Accel-PPP and rendered PPP plan | node |
| `pppoe_expected_sessions` | gauge | count | PostgreSQL FreeRADIUS aggregate view | node |
| `accel_ready` | gauge | boolean | Accel-PPP and rendered PPP plan | node |
| `ipv4_pool_utilization_ratio` | gauge | ratio | Accel-PPP and rendered PPP plan | node |
| `ipv6_prefix_allocations` | gauge | count | Stage 07 PD allocation journal | node |
| `ipv6_prefix_capacity` | gauge | count | Stage 07 PD allocation journal | node |
| `forwarding_grants` | gauge | count | CGNAT and PD grant authorities | node, address_family |
| `forwarding_grants_unhealthy` | gauge | boolean | CGNAT and PD grant authorities | node, address_family |
| `auth_results_total` | counter | count | PostgreSQL FreeRADIUS aggregate view | node, result |
| `accounting_starts_total` | counter | count | PostgreSQL FreeRADIUS aggregate view | node |
| `accounting_stops_total` | counter | count | PostgreSQL FreeRADIUS aggregate view | node |
| `accounting_open_sessions` | gauge | count | PostgreSQL FreeRADIUS aggregate view | node |
| `accounting_pending_admissions` | gauge | count | PostgreSQL FreeRADIUS aggregate view | node |
| `accounting_stale_admissions` | gauge | count | PostgreSQL FreeRADIUS aggregate view | node |
| `radius_ready` | gauge | boolean | FreeRADIUS process and sockets | node |
| `sql_ready` | gauge | boolean | PostgreSQL FreeRADIUS aggregate view | node |
| `conntrack_entries` | gauge | count | Kernel namespace sysctls | node |
| `conntrack_limit` | gauge | count | Kernel namespace sysctls | node |
| `conntrack_utilization_ratio` | gauge | ratio | Kernel namespace sysctls | node |
| `nat_mapping_capacity` | gauge | count | CGNAT and PD grant authorities | node |
| `nat_authorized_mappings` | gauge | count | CGNAT and PD grant authorities | node |
| `nat_available_mappings` | gauge | count | CGNAT and PD grant authorities | node |
| `nat_quarantined_mappings` | gauge | count | CGNAT and PD grant authorities | node |
| `nat_heartbeat_timestamp_seconds` | gauge | seconds | Conntrack capture worker | node |
| `nat_evidence_gap` | gauge | boolean | Conntrack capture worker | node |
| `bgp_expected_neighbors` | gauge | count | FRR BGP JSON and transit plan | node, address_family |
| `bgp_established_neighbors` | gauge | count | FRR BGP JSON and transit plan | node, address_family |
| `bgp_accepted_prefixes` | gauge | count | FRR BGP JSON and transit plan | node, address_family |
| `bgp_advertised_prefixes` | gauge | count | FRR BGP JSON and transit plan | node, address_family |
| `bgp_rib_consistent` | gauge | boolean | FRR, kernel and timed transit fence | node |
| `transit_ready` | gauge | boolean | FRR, kernel and timed transit fence | node |
| `qos_rate_bits_per_second` | gauge | bits/second | RADIUS-driven QoS and tc | node, service_profile, direction |
| `qos_active_bytes` | gauge | bytes | RADIUS-driven QoS and tc | node, service_profile, direction |
| `qos_active_dropped_packets` | gauge | count | RADIUS-driven QoS and tc | node, service_profile, direction |
| `qos_active_overlimits` | gauge | count | RADIUS-driven QoS and tc | node, service_profile, direction |
| `qos_validated_sessions` | gauge | count | RADIUS-driven QoS and tc | node |
| `container_cpu_usage_seconds_total` | counter | seconds | Container cgroup v2 | node, role |
| `container_cpu_quota_cores` | gauge | cores | Container cgroup v2 | node, role |
| `container_cpu_throttled_seconds_total` | counter | seconds | Container cgroup v2 | node, role |
| `container_memory_usage_bytes` | gauge | bytes | Container cgroup v2 | node, role |
| `container_memory_limit_bytes` | gauge | bytes | Container cgroup v2 | node, role |
| `interface_bytes_total` | counter | bytes | Inventory and kernel iproute2 | node, interface, direction |
| `interface_packets_total` | counter | count | Inventory and kernel iproute2 | node, interface, direction |
| `interface_errors_total` | counter | count | Inventory and kernel iproute2 | node, interface, direction |
| `interface_dropped_packets_total` | counter | count | Inventory and kernel iproute2 | node, interface, direction |
| `recovery_pending` | gauge | boolean | Stage 09 ownership journal | node |
| `recovery_duration_seconds` | gauge | seconds | Stage 09 ownership journal | node |
| `operational_log_ready` | gauge | boolean | Operational event segment store | node |
| `operational_log_errors_total` | counter | count | Operational event segment store | node, reason |

### Interpretation

- NAT mapping capacity counts unique inside IPv4 slots. TCP/UDP mapping rows for the
  same slot count once. Authorized mappings require current kernel and subscriber
  generation witnesses. The quarantine calculation preserves the 120-second reuse window.
- PPP counts use Accel-PPP. The expected gauge uses active SQL circuit ownership.
  RADIUS readiness and SQL observation success are separate.
- Authentication covers committed Framed-User outcomes for known inventory circuits.
  Authenticate-Only readiness and fixture-only accounts are excluded. An intentional
  authorized Framed-User test using a real inventory circuit is indistinguishable from
  a session attempt at the stored authentication layer. Run controlled tests in a lab
  maintenance window and annotate that window when interpreting statistics.
- Accounting starts and stops are retained packet-derived rows. Stops require a
  packet signature. A controller-observed closure can reduce open accounting without
  increasing the Stop count.
- QoS download is BNG egress shaping. Upload is ingress policing. Session sums are
  gauges as session composition and tc identities can change. Interface throughput
  uses eight times the byte-counter rate. CPU time resets with the cgroup.
- RTO appears only for completed recovery with timestamps measured by the authoritative
  workflow. Worker observation-to-recovery and planned switchover are distinct timings.
- A live source without an input witness provides missing data for the affected measurement.
  Grafana shows No data and readiness alert rules gate on recent authoritative samples.

### Unavailable counters

- `ppp_reconnect_total` — Accel-PPP sessions do not provide a persistent reconnect counter.
- `accounting_interims_total` — radacct persists the latest update and cumulative usage without a lossless Interim packet ledger.
- `forwarding_grants_expired_total` — Timed sets remove elements without a durable per-expiration or revocation event stream.
- `unauthenticated_radius_rejects_total` — Untrusted or pre-policy requests need not reach the durable authentication log.

### Final Stage 10 distinctions

- `forwarding_grants_witnessed` reports whether the IP family could be
  inspected. `forwarding_grants_unhealthy` compares verified grant
  membership with the current live PPP set. A verified empty set with
  expected active sessions is unhealthy. The active-grant deadline is
  available separately for freshness checks. The bounded state distinguishes
  matched, missing, pending, expired, revoked, and unknown evidence.
- `reconciler_timer_active` distinguishes CGNAT, IPv6 and BGP timers.
  Arming a timer does not prove that its last reconciliation succeeded.
  `recovery_duration_seconds` labels planned and worker-loss-observed
  timings separately. Unobserved failure-to-recovery RTO stays unknown.
- `operational_log_ready` measures recent writes. The separate
  `operational_nat_mirror_complete` metric measures retained continuity.
- Open accounting rows describe packet accounting state. They can outlive an
  Accel-PPP session until verified Stop or controller retirement. Authentication
  totals can reset with PostgreSQL replacement or retained-row removal. The
  readiness probe and fixture accounts are excluded by the aggregate contract.
