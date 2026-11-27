#!/bin/sh
set -eu
# Containerlab adds veth interfaces after startup. The host configures and checks them separately.
exec /usr/bin/tini -- /usr/bin/sleep infinity
