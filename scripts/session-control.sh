#!/bin/bash
set -euo pipefail
case "${1:-}" in
  status|list|connect|disconnect|reconnect|test) command=$1; shift ;;
  *) echo 'Usage: session-control.sh status|list|connect|disconnect|reconnect|test [options]' >&2
     exit 2 ;;
esac
if [[ $command == list ]]; then command=status; fi
exec "$(dirname -- "${BASH_SOURCE[0]}")/run.sh" "pppoe-$command" "$@"
