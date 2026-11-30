# ISP Broadband Access Network — BNG, PPPoE, CGNAT & IPv6-PD

This project develops a reproducible, isolated ISP lab for generating and
testing real broadband access protocol traffic. The target combines Linux,
Docker Engine, and Containerlab with PPPoE, RADIUS AAA, deterministic CGNAT,
IPv6 Prefix Delegation, BGP, QoS, and monitoring.

**Stage 01 is the engineering foundation.** The inventory defines 24 logical
components, six subscribers, 23 data-plane links, and smoke, full, and design-only
scale profiles. This stage provides offline validation and canonical JSON
generation. The lab is incomplete, runtime tests have status **NOT RUN**, and
service implementation is scheduled for later stages.

Subscriber hosts sit behind Linux CPE routers. Access switches and an
aggregation switch carry PPPoE over VLANs to Accel-PPP BNGs. The IPv4 path
passes through an nftables CGNAT gateway. The IPv6 path routes delegated
prefixes through the FRRouting edge. The upstream and internet services are
simulated inside the lab. FreeRADIUS and PostgreSQL provide the future AAA and
accounting plane, with Prometheus and Grafana planned for observability.

See the [architecture decision](docs/adr/0001-architecture.md),
[logical topology](docs/architecture.md), [addressing plan](docs/addressing.md),
[roadmap](docs/roadmap.md), [test plan](docs/test-plan.md), and
[stage status](docs/status.md).

## Repository structure

| Path | Purpose |
| --- | --- |
| `topology/inventory.yml` | Source of truth for network and subscriber design |
| `schemas/inventory.schema.json` | Inventory structure and allowed values |
| `automation/ipam/validate.py` | Schema and network semantics validation |
| `automation/render.py` | Deterministic canonical JSON renderer |
| `tests/unit/` | Positive, negative, and CLI acceptance fixtures |
| `docs/` | Design, decisions, roadmap, and verification |
| `.github/workflows/ci.yml` | Unprivileged Stage 01 validation |
| `versions.lock` and `requirements-dev.txt` | Upstream provenance and Python artifact pins |

## Stage 01 development

Use Python 3.12 with pip and venv, GNU Make, and standard Linux tools
(`mktemp`, `cmp`, and `sha256sum`). Dependencies are PyYAML, jsonschema,
pytest, and Ruff plus their pinned transitive dependencies. Docker, root,
Containerlab, and PPPoE kernel support are unnecessary for these checks.

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-dev.txt
make help
make lint
make unit
make check-config
make generate
```

`make check-config` validates the inventory and compares two independent
renders byte for byte and by SHA-256. `make generate` writes the ignored
`generated/inventory.json`. To validate a fixture, pass its path to
`.venv/bin/python -m automation.ipam.validate path/to/inventory.yml`.

## Stage 02 container and topology foundation

Stage 02 adds seven image families and generates Containerlab definitions from
the same inventory. Smoke selects 13 nodes, two subscribers and 11 data-plane
links. Full selects 24 nodes, six subscribers and 23 links. Scale profiles remain
design-only. The generated topologies keep Containerlab's management interface
as `eth0`, which represents inventory `mgmt0`.

```sh
make topology PROFILE=smoke
make topology PROFILE=full
make check-topology
.venv/bin/python -m automation.static_checks
make resolve-dependencies
make bootstrap
make preflight PROFILE=smoke
```

The resolver writes a report and candidate lock by default. Apply a fully
verified lock with `make resolve-dependencies APPLY=1`. Installation, builds
and live tests require the verified pins and environment
described in [deployment requirements](docs/deployment/requirements.md).
The [bootstrap guide](docs/deployment/bootstrap.md) covers package and image
provenance. The [lifecycle guide](docs/deployment/lifecycle.md) covers deploy,
healthcheck, destruction and opt-in integration. Review the [stage status](docs/status.md)
for what was tested. Stage 02 provides baseline connectivity and isolation
checks. Live deployment and future protocol services remain unverified.

## Stage 03 subscriber access

Stage 03 renders untagged customer ports, VLAN-filtering bridges, and
S/C-tag allow-lists for the selected profile. Full includes home and passive
standby BNG termination maps. Stage 03 runtime validation is blocked in the
current cloud environment.

```sh
make access-config PROFILE=smoke
make access-config PROFILE=full
make check-access
```

On a verified, isolated Ubuntu VM, `make access-validate PROFILE=smoke`
checks a deployed instance. `make integration-l2 PROFILE=full APPLY=1`
runs live capture, isolation, and MTU tests in its own lab. See the
[access architecture](docs/architecture/l2-access.md), [generated config
reference](configs/README.md), and [stage status](docs/status.md).


Stage 03 hardening adds per-circuit forward PADI and reverse synthetic
PADO evidence, separate home and standby paths, and per-circuit isolation
and MTU tests. The runtime suite records per-profile results and writes
pcaps beneath private instance-specific directories. See the
[Layer 2 test plan](docs/test-plan.md#stage-03-acceptance) and
[capture controls](docs/architecture/l2-access.md#captures-and-stage-04-contract).

## Stage 04 PPPoE

```sh
make pppoe-config PROFILE=smoke
make pppoe-config PROFILE=full
make check-pppoe
```

Runtime acceptance requires the verified Stage 02 and Stage 03 runtime.
Use `make integration-pppoe PROFILE=smoke APPLY=1 AAA=1` on an
authorized isolated VM. Full also requires `FULL_FIXTURE=1`, and the
exceptional six-session test requires `CAPACITY_FIXTURE=1`. The
[session lifecycle](docs/operations/session-lifecycle.md) and
[PPPoE contract](docs/protocols/pppoe.md) document service control, the
temporary credential backend, and the evidence format.

The acceptance suite correlates discovery and bidirectional LCP/IPCP
with the live interfaces and daemon records. It checks peer traffic,
blocked paths, and session cleanup. The temporary CHAP lookup lacks
per-user circuit binding. Stage 05 requires circuit-aware RADIUS
authorization and removal of the local backend. See the live status
and dependency gates in [project status](docs/status.md).

## Stage 05 AAA

FreeRADIUS 3.2 and PostgreSQL 16 centralize CHAP authentication, circuit
authorization, subscriber provisioning, and session accounting. PostgreSQL
records survive container restart and default lab destroy. The BNGs use
RADIUS exclusively for new admission.

Render and check the profiles with:

    make aaa-config PROFILE=smoke
    make aaa-config PROFILE=full
    make check-aaa

See the [AAA runbook](docs/operations/aaa.md), [subscriber provisioning](docs/operations/subscriber-provisioning.md),
and [runtime status](docs/status.md).

Stage 05 final hardening makes IPv4 attribution explicit. The read-only
lookup reports a verified match only for a complete, uncontested observed
interval. RADIUS readiness does not create subscriber admissions.
[Accounting and Stage 06 correlation](docs/operations/accounting.md)

## Stage 06 deterministic IPv4 CGNAT

Stage 06 adds an opt-in NAT444 path to the isolated Internet simulator at
203.0.113.10. Smoke uses one BNG and 198.51.100.10. Full adds the second BNG
and 198.51.100.11. Generate and inspect either profile locally with
`make cgnat-config PROFILE=smoke` or `make cgnat-config PROFILE=full`.
`make check-cgnat check-ipv4-routes` checks deterministic artifacts for both.

See the [NAT444 architecture](docs/architecture/nat444.md),
[deployment and recovery procedure](docs/operations/cgnat.md),
[event retention policy](docs/operations/nat-event-collection.md) and
[read-only trace tool](docs/operations/nat-trace.md). Live NAT444 acceptance
requires the capabilities and verified package pins in
[host requirements](docs/deployment/requirements.md).

The Stage 06 reconciliation timer renews 30-second nftables leases after
checking the exact PPP device, accounting Class, and collector state.
Quarantined addresses are reevaluated automatically. Trace requires sealed
generation evidence and full interval containment. See the
[Stage 06 hardening status](docs/status.md#stage-06-hardening).

## Stage 07 native IPv6

Stage 07 adds IPv6CP, dynamic DHCPv6-PD, LAN SLAAC and native routing on
the existing PPPoE deployment. See the [dual-stack architecture](docs/architecture/dual-stack.md)
and [operating guide](docs/operations/ipv6-prefix-delegation.md). Static
validation uses `make check-ipv6 check-ipv6-routes`.

### Stage 08 routing and QoS

The optional Stage 08 mode adds directly connected IPv4 and IPv6 eBGP
between EDGE and UPSTREAM, exact routing policy and scoped withdrawal
tests. QoS verification correlates the authorized SQL plan, live NAS
generation and installed tc state. Throughput and capacity tests are
explicitly opt-in. See the [BGP runbook](docs/operations/bgp.md),
[QoS runbook](docs/operations/qos.md), and
[throughput runbook](docs/operations/throughput.md).

### Stage 09 security and reconnect recovery

`make check-security check-session-policy check-resilience check-supply-chain`
validates the security policy and recovery code offline. New deployments
install management-plane restrictions within owned namespaces. The full
profile supports an explicit BNG-01 circuit transfer to BNG-02 and controlled
failback. See [security architecture](docs/architecture/security-resilience.md)
and [the recovery runbook](docs/operations/recovery.md).

### Stage 10 observability

The full profile can opt in to Prometheus, Grafana, and structured operational
logging on the existing NMS-01 node. Use `make monitoring-config PROFILE=full`
to render the configuration. The [monitoring operations guide](docs/operations/monitoring.md)
covers activation, private access, health, and retention. Start with the
[NOC runbooks](docs/operations/runbooks/index.md) when a lab alert fires.

### Stage 11 validation

Run `make validate` for the nonprivileged quality gate and
`make validate-userspace` with the declared reference tools. The
[validation guide](docs/operations/validation.md) covers owned runtime
modes and evidence, while the [test matrix](docs/test-matrix.md) lists every
acceptance group and partial witness.
