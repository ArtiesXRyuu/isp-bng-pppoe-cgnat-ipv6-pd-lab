# ISP Broadband Access Lab

An isolated Linux lab for BNG, PPPoE, deterministic CGNAT and IPv6 Prefix Delegation. The simulated upstream and internet endpoints live inside the topology. The source candidate is **v1.0.0-rc1**. Stable release requires current image-security and owned Linux acceptance evidence. See the [acceptance criteria](docs/acceptance.md) and [open limitations](docs/known-limitations.md).

```mermaid
flowchart LR
    HOST[Subscriber host] --> CPE[Linux CPE]
    CPE --> ASW[Access switch]
    ASW --> AGG[Aggregation bridge]
    AGG --> BNG[Accel-PPP BNG]
    BNG --> CGN[nftables CGNAT]
    CGN --> EDGE[FRR EDGE]
    BNG -->|Native IPv6| EDGE
    EDGE -->|IPv4 and IPv6 eBGP| UP[FRR UPSTREAM]
    UP --> NET[Simulated internet]
    BNG -.-> AAA[FreeRADIUS]
    AAA -.-> DB[PostgreSQL]
    NMS[Prometheus and Grafana] -.-> BNG
    NMS -.-> CGN
    NMS -.-> AAA
```

| Profile | Inventory nodes | Data-plane links | Subscriber circuits |
| --- | ---: | ---: | ---: |
| Smoke | 13 | 11 | 2 |
| Full | 24 | 23 | 6 |

The [inventory](topology/inventory.yml) is authoritative. C-VLANs 101–106 traverse S-VLANs 2001 and 2002. Subscriber LANs reuse `192.168.1.0/24` in separate routing domains. The two BNGs split `100.64.0.0/24` into /25 pools for IPCP and `2001:db8:1000::/48` into /49 pools for /56 delegation. NAT and routed transit use the lab’s documentation ranges. See the [address and interface map](docs/addressing.md) and [topology](docs/architecture.md).

The code implements RADIUS and Class-bound accounting, NAT444 with fixed per-lease port blocks, IPv6CP and DHCPv6-PD, dual-stack eBGP, subscriber QoS, management isolation, fenced reconnect-based BNG recovery, and optional full-profile observability. The stack uses Ubuntu 24.04, Docker Engine and Buildx, Containerlab 0.83.0, Linux Bridge, nftables, tc, Accel-PPP, FreeRADIUS, PostgreSQL, FRRouting, Prometheus 3.5.0 and Grafana 12.3.1. The [protocol flow](docs/architecture/broadband-flow.md) links to the individual contracts.

## Private clone and source checks

Authenticate with GitHub CLI or an authorized SSH key. Use Python 3.12, venv, pip and GNU Make. See [private access and credentials](docs/security/credential-handling.md).

```sh
gh auth login
gh repo clone ArtiesXRyuu/isp-bng-pppoe-cgnat-ipv6-pd-lab -- --branch release/v1.0.0-rc1
cd isp-bng-pppoe-cgnat-ipv6-pd-lab
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
make check-release
make preflight PROFILE=smoke BGP=1 CGNAT=1
make resolve-dependencies
make bootstrap
```

Observational preflight can report missing runtime prerequisites before bootstrap. Use the [quickstart](docs/deployment/quickstart.md) for signed lock resolution, apply, active preflight, and scanned target builds. Runtime requires authorized native Ubuntu 24.04 amd64, kernel 6.8 or a verified compatible kernel, rootful local Docker, namespaces, `/dev/ppp`, nftables, conntrack, tc and systemd transient timers. [Host requirements](docs/deployment/requirements.md)

## Deployment and validation

On the prepared, authorized host, define `lab_make` as shown in the [quickstart](docs/deployment/quickstart.md). Run one profile at a time.

```sh
lab_make validate-build PROFILE=full APPLY=1
lab_make up PROFILE=smoke APPLY=1
lab_make healthcheck PROFILE=smoke
lab_make down PROFILE=smoke INSTANCE="$INSTANCE" APPLY=1
lab_make validate-smoke PROFILE=smoke APPLY=1
```

Set `INSTANCE` to the UUID printed by `up`. `make deploy` starts baseline topology and access. `make up` then uses the lifecycle to configure AAA, CGNAT, IPv6, BGP and PPPoE in order, with bounded readiness and owned rollback. For full monitoring, use `lab_make up PROFILE=full MONITORING=1 APPLY=1`. The monitoring services bind inside NMS-01. The [monitoring runbook](docs/operations/monitoring.md) covers owned readback and local access.

```sh
make lint
make unit
make check-ci
make check-test-matrix
make validate
make validate-userspace
make check-evidence RUN_ID="$RUN_ID"
make report RUN_ID="$RUN_ID"
```

Provision pinned static and userspace references as described in [central validation](docs/operations/validation.md). The validation harness creates and tears down its own scopes. Close any manual deployment first. Use the [Linux acceptance checklist](docs/deployment/final-validation-checklist.md) for every runtime suite and the commit-bound release decision. [Evidence and checksums](docs/operations/evidence-collection.md)

Database, NAT attribution and private evidence retention follow the [lifecycle contract](docs/deployment/lifecycle.md). Recover pending benchmark or BNG state before destroying an instance. Scale tiers of 10, 25, 50 and 100 are fixture targets. Expanded subscriber throughput and native LAN evidence remain incomplete. The [limitations register](docs/known-limitations.md) tracks those gaps. See also the [changelog](CHANGELOG.md), [historical status](docs/status.md), and [CV summary](docs/cv-project-summary.md).
