#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
exec "${PYTHON:-.venv/bin/python}" -m automation.reporting.cli evidence "$@"
