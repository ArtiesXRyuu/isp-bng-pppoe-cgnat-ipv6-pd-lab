# ISP Broadband Access Network — BNG, PPPoE, CGNAT & IPv6-PD

This project develops a reproducible, isolated ISP lab for generating and
testing real broadband access protocol traffic. The target combines Linux,
Docker Engine, and Containerlab with PPPoE, RADIUS AAA, deterministic CGNAT,
IPv6 Prefix Delegation, BGP, QoS, and monitoring.

**Stage 01 is the engineering foundation.** The inventory defines 24 logical
components, six subscribers, 23 data-plane links, and smoke, full, and design-only
scale profiles. This stage provides offline validation and canonical JSON
generation. The lab is incomplete, runtime tests have status **NOT RUN**, and
Stages 02–12 have no implementations.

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
