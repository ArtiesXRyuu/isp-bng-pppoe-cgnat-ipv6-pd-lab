#!/bin/bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd -- "$root"
exec "${PYTHON:-.venv/bin/python}" -m automation.resilience reconcile "$@"
