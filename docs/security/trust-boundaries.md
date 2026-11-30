# Trust boundaries and planes

```mermaid
flowchart LR
  subgraph Data["Subscriber and data plane"]
    HOST["Subscriber HOST"] --> CPE["CPE and private LAN"]
    CPE --> ACCESS["Tagged access and aggregation"]
    ACCESS --> BNG1["BNG-01"]
    ACCESS --> BNG2["BNG-02"]
    BNG1 --> CGN["CGN IPv4"]
    BNG2 --> CGN
    BNG1 --> EDGE["EDGE"]
    BNG2 --> EDGE
    CGN --> EDGE
    EDGE --> UP["UPSTREAM"]
    UP --> SIM["Owned INTERNET simulator"]
  end
  subgraph Services["Control and management plane"]
    AAA["AAA"]
    DB["SQL / SCRAM"]
    CTRL["Owned controller and private evidence"]
    AAA -->|"TCP 5432"| DB
    CTRL -->|"Ownership transactions"| DB
  end
  BNG1 <-->|"RADIUS and DAE on eth0"| AAA
  BNG2 <-->|"RADIUS and DAE on eth0"| AAA
  CTRL -->|"Verified local Docker exec"| BNG1
  CTRL -->|"Verified local Docker exec"| BNG2
  EDGE <-.->|"TCP 179 only on transit"| UP
```

Each subscriber terminal is independently identified by the inventory S/C VLAN
pair and CPE MAC. CPE link-local PPP control supports negotiation and required
IPv6 errors. Forwarding depends on a current SQL-backed Class, authorized
terminal, NAS tuple, observed PPP ifindex and device group, IP allocation,
delegated prefix, QoS and timed firewall membership.

The management bridge permits echo between trusted provider and service namespaces for readiness and the explicit
AAA, database and NAS tuples. PPP negotiation is confined to access terminals.
Neither simulated provider plane has an Internet or Docker-host uplink.
All host Docker actions are local and validated against the deployment labels,
locked images, inventory and instance record.

## Stage 10 observability

The owned lifecycle reads CLI, kernel, and aggregate SQL state from the trusted
host and provides sanitized snapshots to NMS-01. Prometheus, Grafana, and the
exporter listen only on NMS loopback. Stage 09 management rules and the AAA-01
to DB-01 TCP trust boundary remain in effect. The DB-01 local query drops into
the non-login `isp_metrics` role. See [observability architecture](../architecture/observability.md).
