#!/bin/sh
set -eu
exec python3 -m automation.pd_client event "$@"
