#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

# An interrupted fetch might not have reached Compose yet.
if [[ ! -f "$override" || ! -f "$checkout/docker-compose.yml" ]]; then
    exit 0
fi

status=0
"${compose[@]}" logs --no-color --timestamps > "$oracle_dir/compose.log" 2>&1 || status=$?
"${compose[@]}" down -v --remove-orphans || status=$?
printf 'Oracle logs: %s/compose.log\n' "$oracle_dir"
exit "$status"
