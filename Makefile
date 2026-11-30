.PHONY: help lint unit generate check-config

PYTHON ?= .venv/bin/python
INVENTORY ?= topology/inventory.yml

help:
	@printf '%s\n' \
	  'make validate  Run the nonprivileged codebase quality plan' \
	  'make validate-userspace  Run explicitly provisioned reference suites' \
	  'make validate-full PROFILE=full APPLY=1  Schedule isolated owned fixtures' \
	  'make validate-scale SUBSCRIBERS=10|25|50|100 APPLY=1  Test single-BNG access tiers' \
	  'make report RUN_ID=...  Verify and read a private run report' \
	  'make release-check RUN_ID="..."  Evaluate matching signed-input and runtime evidence'
	@printf '%s\n' \
	  'make lint          Check Python style and formatting' \
	  'make unit          Run all unit tests' \
	  'make generate      Validate and render generated/inventory.json' \
	  'make check-config  Validate inventory and compare two independent renders' \
	  'make topology PROFILE=smoke|full  Render Containerlab YAML' \
	  'make check-topology  Check both profiles against the pinned schema' \
	  'make preflight [PROBE=1]  Observe host prerequisites and optionally probe a namespace' \
	  'make bootstrap [APPLY=1]  Plan or explicitly install host prerequisites' \
	  'make resolve-dependencies [APPLY=1]  Verify snapshot and prepare or atomically apply the lock' \
	  'make build [SCAN=1]  Build pinned images and optionally scan them' \
	  'make deploy PROFILE=smoke|full APPLY=1  Start the baseline topology and access' \
	  'make up PROFILE=smoke|full APPLY=1  Start the complete broadband service' \
	  'make healthcheck PROFILE=smoke|full  Verify baseline connectivity and isolation' \
	  'make destroy PROFILE=smoke|full APPLY=1  Remove the owned deployment' \
	  'make integration APPLY=1  Run opt-in smoke redeployment on an isolated host' \
	  'make access-config PROFILE=smoke|full  Render access and BNG VLAN maps' \
	  'make check-access  Validate both deterministic access plans' \
	  'make access-validate PROFILE=smoke|full  Verify live access state' \
	  'make integration-l2 PROFILE=smoke|full APPLY=1  Run live L01–L05 checks' \
	  'make pppoe-config PROFILE=smoke|full  Render secret-free templates' \
	  'make check-pppoe  Validate both deterministic PPPoE profiles' \
	  'make pppoe-status PROFILE=smoke|full  Inspect the owned fixture' \
	  'make integration-pppoe APPLY=1 AAA=1  Run approved PPP runtime tests' \
	  'make cgnat-config PROFILE=smoke|full  Render deterministic Stage 06 policy' \
	  'make integration-cgnat PROFILE=smoke|full APPLY=1  Run authorized NAT444 checks'

lint:
	$(PYTHON) -m ruff check .
	$(PYTHON) -m ruff format --check .

unit:
	$(PYTHON) -m pytest

generate:
	$(PYTHON) -m automation.render --inventory "$(INVENTORY)"

check-config:
	$(PYTHON) -m automation.ipam.validate "$(INVENTORY)"
	@set -eu; \
	  tmp=$$(mktemp -d); \
	  trap 'rm -rf -- "$$tmp"' EXIT; \
	  $(PYTHON) -m automation.render --inventory "$(INVENTORY)" --output "$$tmp/first.json"; \
	  $(PYTHON) -m automation.render --inventory "$(INVENTORY)" --output "$$tmp/second.json"; \
	  cmp "$$tmp/first.json" "$$tmp/second.json"; \
	  cd "$$tmp"; \
	  sha256sum first.json second.json

.PHONY: topology check-topology preflight bootstrap build deploy up down healthcheck destroy integration

PROFILE ?= smoke
APPLY ?= 0
PROBE ?= 0
SCAN ?= 0
CGNAT ?= 0
IPV6 ?= 0
MONITORING ?= 0
EXERCISE ?= 0
INSTANCE ?=
PROMTOOL ?= promtool

topology:
	$(PYTHON) -m automation.topology --profile "$(PROFILE)" --inventory "$(INVENTORY)"

check-topology:
	$(PYTHON) -m automation.topology --check --inventory "$(INVENTORY)"

preflight:
	PYTHON="$(PYTHON)" scripts/preflight.sh --profile "$(PROFILE)" $(if $(filter 1,$(PROBE)),--probe) $(if $(filter 1,$(CGNAT)),--cgnat) $(if $(filter 1,$(IPV6)),--ipv6) $(if $(filter 1,$(BGP)),--bgp)

bootstrap:
	scripts/bootstrap.sh $(if $(filter 1,$(APPLY)),--apply)

build:
	PYTHON="$(PYTHON)" scripts/build.sh $(if $(filter 1,$(SCAN)),--scan) $(if $(filter 1,$(MONITORING)),--monitoring)

deploy:
	PYTHON="$(PYTHON)" scripts/deploy.sh --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply) $(if $(filter 1,$(CGNAT)),--cgnat) $(if $(filter 1,$(BGP)),--bgp) $(if $(filter 1,$(MONITORING)),--monitoring)

healthcheck:
	PYTHON="$(PYTHON)" scripts/healthcheck.sh --profile "$(PROFILE)"

up:
	$(PYTHON) -m automation.services --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply) $(if $(filter 1,$(MONITORING)),--monitoring)

down:
	@[ -n "$(INSTANCE)" ] || { echo 'down requires the owned INSTANCE UUID' >&2; exit 2; }
	$(MAKE) destroy

destroy:
	PYTHON="$(PYTHON)" scripts/destroy.sh --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply) $(if $(INSTANCE),--instance "$(INSTANCE)")

integration:
	@[ "$(APPLY)" = 1 ] || { echo 'Integration requires APPLY=1 on an authorized isolated host' >&2; exit 2; }
	ISP_LAB_INTEGRATION=1 $(PYTHON) -m pytest tests/integration

.PHONY: resolve-dependencies
HOST_PYTHON ?= python3

resolve-dependencies:
	$(HOST_PYTHON) -m automation.dependencies $(if $(SNAPSHOT),--snapshot "$(SNAPSHOT)") $(if $(filter 1,$(APPLY)),--apply)

.PHONY: access-config check-access access-validate integration-l2

access-config:
	$(PYTHON) -m automation.render_access --profile "$(PROFILE)" --inventory "$(INVENTORY)"

check-access:
	$(PYTHON) -m automation.render_access --check --inventory "$(INVENTORY)"

access-validate:
	$(PYTHON) -m automation.lifecycle access-validate --profile "$(PROFILE)"

integration-l2:
	@[ "$(APPLY)" = 1 ] || { echo 'Layer 2 integration requires APPLY=1 on an authorized isolated host' >&2; exit 2; }
	ISP_LAB_L2_PROFILE="$(PROFILE)" $(PYTHON) -m pytest tests/integration/test_vlan.py

.PHONY: pppoe-config check-pppoe pppoe-status integration-pppoe
AAA ?= 0
FULL_FIXTURE ?= 0
CAPACITY_FIXTURE ?= 0
POOL_TEST ?= 0
PAP_TEST ?= 0

pppoe-config:
	$(PYTHON) -m automation.render_pppoe --profile "$(PROFILE)" --inventory "$(INVENTORY)"

check-pppoe:
	$(PYTHON) -m automation.render_pppoe --check --inventory "$(INVENTORY)"

pppoe-status:
	$(PYTHON) -m automation.lifecycle pppoe-status --profile "$(PROFILE)"

integration-pppoe:
	@[ "$(APPLY)" = 1 ] && [ "$(AAA)" = 1 ] || { echo 'Requires APPLY=1 AAA=1 on an authorized isolated VM' >&2; exit 2; }
	ISP_PPP_PROFILE="$(PROFILE)" ISP_PPP_FULL="$(FULL_FIXTURE)" ISP_PPP_CAPACITY="$(CAPACITY_FIXTURE)" 	  ISP_PPP_POOL_TEST="$(POOL_TEST)" ISP_PPP_PAP_TEST="$(PAP_TEST)" $(PYTHON) -m pytest tests/integration/test_pppoe.py

.PHONY: aaa-config check-aaa db-migrate db-seed aaa-status subscriberctl integration-radius integration-accounting integration-coa
aaa-config:
	$(PYTHON) -m automation.render_radius --profile "$(PROFILE)" --inventory "$(INVENTORY)"

check-aaa:
	$(PYTHON) -m automation.render_radius --check --inventory "$(INVENTORY)"
	$(PYTHON) -m automation.subscriber_manager.check

db-migrate db-seed:
	@[ "$(APPLY)" = 1 ] || { echo 'Requires APPLY=1 and an owned configured lab' >&2; exit 2; }
	$(PYTHON) -m automation.lifecycle $@ --profile "$(PROFILE)" --apply

aaa-status:
	$(PYTHON) -m automation.lifecycle aaa-status --profile "$(PROFILE)"

subscriberctl:
	$(PYTHON) -m automation.subscriber_manager.cli --profile "$(PROFILE)" $(ARGS)

integration-radius integration-accounting integration-coa:
	@[ "$(APPLY)" = 1 ] || { echo 'Requires APPLY=1 on an authorized isolated lab' >&2; exit 2; }
	ISP_AAA_PROFILE="$(PROFILE)" $(PYTHON) -m pytest tests/integration/test_$(patsubst integration-%,%,$@).py


.PHONY: cgnat-config check-cgnat check-ipv4-routes nat-map cgnat-status nat-events nat-trace
.PHONY: configure-cgnat cgnat-sync integration-cgnat integration-cgnat-exhaustion

cgnat-config:
	$(PYTHON) -m automation.render_cgnat --profile "$(PROFILE)" --inventory "$(INVENTORY)"

check-cgnat:
	$(PYTHON) -m automation.render_cgnat --check --inventory "$(INVENTORY)"

check-ipv4-routes:
	$(PYTHON) -m automation.render_cgnat --check --routes-only --inventory "$(INVENTORY)"

nat-map: cgnat-config
	@printf '%s\n' "generated/cgnat/$(PROFILE)/mapping.json" "generated/cgnat/$(PROFILE)/mapping.csv"

configure-cgnat cgnat-sync:
	$(PYTHON) -m automation.lifecycle $@ --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

cgnat-status nat-events:
	$(PYTHON) -m automation.lifecycle $@ --profile "$(PROFILE)"

nat-trace:
	$(PYTHON) -m automation.lifecycle nat-trace --profile "$(PROFILE)" $(ARGS)

integration-cgnat integration-cgnat-exhaustion:
	@[ "$(APPLY)" = 1 ] || { echo 'Requires APPLY=1 on an authorized isolated lab' >&2; exit 2; }
	ISP_CGNAT_PROFILE="$(PROFILE)" ISP_CGNAT_CAPACITY="$(CAPACITY_FIXTURE)" ISP_CGNAT_EXHAUSTION="$(if $(filter integration-cgnat-exhaustion,$@),1,0)" $(PYTHON) -m pytest tests/integration/test_cgnat.py

.PHONY: ipv6-config check-ipv6 check-ipv6-routes configure-ipv6 ipv6-status pd-status pd-lookup integration-ipv6 integration-dual-stack

ipv6-config:
	$(PYTHON) -m automation.render_ipv6 --profile "$(PROFILE)" --inventory "$(INVENTORY)"

check-ipv6:
	$(PYTHON) -m automation.render_ipv6 --check --inventory "$(INVENTORY)"

check-ipv6-routes:
	$(PYTHON) -m automation.render_ipv6 --check --routes-only --inventory "$(INVENTORY)"

configure-ipv6:
	$(PYTHON) -m automation.lifecycle configure-ipv6 --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

ipv6-status pd-status:
	$(PYTHON) -m automation.lifecycle $@ --profile "$(PROFILE)"

pd-lookup:
	$(PYTHON) -m automation.lifecycle pd-lookup --profile "$(PROFILE)" $(ARGS)

integration-ipv6 integration-dual-stack:
	@[ "$(APPLY)" = 1 ] || { echo 'Requires APPLY=1 on an authorized isolated lab' >&2; exit 2; }
	ISP_IPV6_PROFILE="$(PROFILE)" ISP_IPV6_CAPACITY="$(CAPACITY_FIXTURE)" $(PYTHON) -m pytest tests/integration/$(if $(filter integration-ipv6,$@),test_ipv6_pd.py,test_dual_stack.py)

.PHONY: bgp-config qos-config check-bgp check-routing-policy check-qos configure-bgp bgp-status qos-status integration-bgp performance-qos

bgp-config:
	$(PYTHON) -m automation.render_bgp --profile "$(PROFILE)" --inventory "$(INVENTORY)"

qos-config:
	$(PYTHON) -m automation.render_qos --inventory "$(INVENTORY)"

check-bgp:
	$(PYTHON) -m automation.render_bgp --check --inventory "$(INVENTORY)"
	$(PYTHON) -m pytest -q tests/unit/test_bgp.py

check-routing-policy:
	$(PYTHON) -m pytest -q tests/unit/test_routing_policy.py

check-qos:
	$(PYTHON) -m automation.render_qos --check --inventory "$(INVENTORY)"
	$(PYTHON) -m pytest -q tests/unit/test_qos.py tests/unit/test_throughput.py

configure-bgp:
	$(PYTHON) -m automation.lifecycle $@ --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

bgp-status qos-status:
	$(PYTHON) -m automation.lifecycle $@ --profile "$(PROFILE)"

integration-bgp:
	@[ "$(APPLY)" = 1 ] || { echo 'Requires APPLY=1 on an authorized isolated lab' >&2; exit 2; }
	ISP_BGP_PROFILE="$(PROFILE)" $(PYTHON) -m pytest -q tests/integration/test_bgp.py

performance-qos:
	@[ "$(APPLY)" = 1 ] || { echo 'Requires APPLY=1 and an owned Stage 08 lab' >&2; exit 2; }
	ISP_QOS_PROFILE="$(PROFILE)" ISP_QOS_CAPACITY="$(CAPACITY_FIXTURE)" $(PYTHON) -m pytest -q tests/performance/test_qos.py

.PHONY: security-config check-security check-session-policy check-resilience check-supply-chain
.PHONY: security-status resilience-status failover failback reconcile-sessions
.PHONY: integration-security integration-resilience security-scan

RESILIENCE_PROFILE ?= $(if $(filter command line environment,$(origin PROFILE)),$(PROFILE),full)

security-config:
	$(PYTHON) -m automation.session_policy --profile "$(PROFILE)"

check-security:
	$(PYTHON) -m automation.session_policy --check

check-session-policy:
	$(PYTHON) -m pytest -q tests/unit/test_session_policy.py

check-resilience:
	$(PYTHON) -m pytest -q tests/unit/test_resilience.py

check-supply-chain:
	$(PYTHON) -m automation.security_gate check
	$(PYTHON) -m pytest -q tests/unit/test_security_gate.py

security-status:
	$(PYTHON) -m automation.session_policy --profile "$(PROFILE)" --status

resilience-status:
	$(PYTHON) -m automation.resilience status --profile "$(RESILIENCE_PROFILE)"

failover failback reconcile-sessions:
	PYTHON="$(PYTHON)" scripts/$@.sh --profile "$(RESILIENCE_PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

integration-security:
	@[ "$(APPLY)" = 1 ] || { echo 'Security integration requires APPLY=1'; exit 2; }
	ISP_STAGE09_SECURITY="$(PROFILE)" $(PYTHON) -m pytest tests/security

integration-resilience:
	@[ "$(APPLY)" = 1 ] && [ "$(RESILIENCE_PROFILE)" = full ] || { echo 'Resilience integration requires PROFILE=full APPLY=1'; exit 2; }
	ISP_STAGE09_RESILIENCE=full $(PYTHON) -m pytest tests/resilience

security-scan:
	$(PYTHON) -m automation.lifecycle build --scan --monitoring
	$(PYTHON) -m automation.security_gate release

.PHONY: monitoring-config check-monitoring check-metrics check-alerts check-dashboards check-logging \
        monitoring-status configure-monitoring stop-monitoring integration-monitoring

monitoring-config:
	$(PYTHON) -m automation.observability --profile "$(PROFILE)" --output "generated/monitoring/$(PROFILE)"

check-monitoring:
	$(PYTHON) -m pytest tests/unit/test_monitoring_policy.py
	$(PYTHON) -m pytest tests/integration/test_monitoring.py -k actual_snapshot_cycle

check-metrics:
	$(PYTHON) -m pytest tests/unit/test_metrics_contract.py tests/unit/test_exporters.py

check-alerts:
	@set -eu; \
	  tmp=$$(mktemp -d); \
	  trap 'rm -rf -- "$$tmp"' EXIT; \
	  $(PYTHON) -m automation.observability --profile full --output "$$tmp"; \
	  "$(PROMTOOL)" check config "$$tmp/prometheus.yml"; \
	  "$(PROMTOOL)" check rules monitoring/prometheus/alerts.yml monitoring/prometheus/recording-rules.yml; \
	  "$(PROMTOOL)" test rules monitoring/prometheus/tests/rules.yml

check-dashboards:
	$(PYTHON) -m pytest tests/unit/test_dashboards.py

check-logging:
	$(PYTHON) -m pytest tests/unit/test_log_pipeline.py tests/unit/test_nat_operational_mirror.py

monitoring-status:
	$(PYTHON) -m automation.lifecycle monitoring-status --profile "$(PROFILE)"

configure-monitoring:
	$(PYTHON) -m automation.lifecycle configure-monitoring --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

stop-monitoring:
	$(PYTHON) -m automation.lifecycle stop-monitoring --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

integration-monitoring:
	@[ "$(APPLY)" = 1 ] && [ "$(PROFILE)" = full ] || { echo 'Monitoring integration requires PROFILE=full APPLY=1'; exit 2; }
	ISP_MONITORING_FULL=1 ISP_MONITORING_EXERCISE="$(EXERCISE)" $(PYTHON) -m pytest tests/integration/test_monitoring.py -k '$(if $(filter 1,$(EXERCISE)),owned_full_exercise,owned_full_monitoring_readback)'

.PHONY: validate validate-static validate-unit validate-userspace validate-build validate-service-config \
        validate-smoke validate-full validate-security validate-resilience validate-performance validate-scale \
        collect-evidence report check-test-matrix check-evidence check-ci release-check
SUBSCRIBERS ?= 10
RUN_ID ?=
RELEASE_OUTPUT ?=
RETAIN_ON_FAILURE ?= 0

validate validate-static validate-unit validate-userspace validate-build validate-service-config:
	PYTHON="$(PYTHON)" scripts/validate.sh --mode "$(patsubst validate-%,%,$@)" --profile "$(PROFILE)" $(if $(filter 1,$(APPLY)),--apply)

validate-smoke validate-full validate-security validate-resilience validate-performance validate-scale:
	PYTHON="$(PYTHON)" scripts/validate.sh --mode "$(patsubst validate-%,%,$@)" --profile "$(if $(filter validate-scale,$@),full,$(PROFILE))" --subscribers "$(SUBSCRIBERS)" $(if $(filter 1,$(APPLY)),--apply) $(if $(filter 1,$(RETAIN_ON_FAILURE)),--retain-on-failure)

collect-evidence check-evidence:
	PYTHON="$(PYTHON)" scripts/collect-evidence.sh --run-id "$(RUN_ID)"

report:
	PYTHON="$(PYTHON)" scripts/report.sh --run-id "$(RUN_ID)"

check-test-matrix:
	$(PYTHON) -m automation.reporting.cli matrix

check-ci:
	$(PYTHON) -m automation.static_checks
	$(PYTHON) -m automation.reporting.workflow

release-check:
	$(PYTHON) -m automation.reporting.cli release-check $(foreach run,$(RUN_ID),--run-id "$(run)") $(if $(RELEASE_OUTPUT),--output "$(RELEASE_OUTPUT)")

.PHONY: release-manifest check-release
release-manifest:
	$(PYTHON) -m automation.release_candidate generate

check-release:
	$(PYTHON) -m automation.release_candidate verify
