.PHONY: help lint unit generate check-config

PYTHON ?= .venv/bin/python
INVENTORY ?= topology/inventory.yml

help:
	@printf '%s\n' \
	  'make lint          Check Python style and formatting' \
	  'make unit          Run Stage 01 tests' \
	  'make generate      Validate and render generated/inventory.json' \
	  'make check-config  Validate inventory and compare two independent renders'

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
