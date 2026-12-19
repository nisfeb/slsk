#!/bin/bash
#  ui.sh: drive slsk through its /apps/slsk HTTP endpoints
#    ui.sh state            print the state json
#    ui.sh cmd '<json>'     send a command
#  Env: BASE (default http://localhost:8152), JAR (default /tmp/dur.jar)
set -euo pipefail
BASE=${BASE:-http://localhost:8152}
JAR=${JAR:-/tmp/dur.jar}
case "${1:-}" in
  state) curl -s -b "$JAR" "$BASE/apps/slsk/state" ;;
  cmd)   curl -s -o /dev/null -w "%{http_code}\n" -b "$JAR" -H 'Content-Type: application/json' -d "$2" "$BASE/apps/slsk/cmd" ;;
  *)     echo "usage: $0 state | cmd '<json>'" >&2; exit 2 ;;
esac
