#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

number='(0|[1-9][0-9]*)'
if [[ ! "$GITHUB_REF_NAME" =~ ^v$number\.$number\.$number$ ]]; then
    echo '::error::Release tag must be vMAJOR.MINOR.PATCH without leading zeros.'
    exit 1
fi
version=${GITHUB_REF_NAME#v}
chart_version=$(yq -e '.appVersion' deploy/helm/obsr/Chart.yaml)
workspace_version=$(python3 - <<'PY'
import tomllib

with open("Cargo.toml", "rb") as manifest:
    print(tomllib.load(manifest)["workspace"]["package"]["version"])
PY
)
if ! [[ "$version" == "$chart_version" && "$version" == "$workspace_version" ]]; then
    echo '::error::Release version must match Chart appVersion and the Cargo workspace version.'
    exit 1
fi
printf '%s\n' "$version"
