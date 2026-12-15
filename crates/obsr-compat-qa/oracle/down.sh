#!/usr/bin/env bash
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/common.sh"

# An interrupted fetch might not have reached Compose yet.
if [[ ! -f "$override" || ! -f "$checkout/docker-compose.yml" ]]; then
    exit 0
fi

# Never export logs: a development server may log token responses or SQL binds.
"${compose[@]}" down -v --remove-orphans
