#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
packages=()
while read -r digest stage filename; do
    if [[ $stage == "$1" ]]; then
        path=/lock-rpms/$filename
        printf '%s  %s\n' "$digest" "$path" | sha256sum --check --status
        packages+=("$path")
    fi
done </obsr-toolchain/toolchain.lock
extras=()
if [[ $1 == repack ]]; then
    extras=(file)
fi
zypper --non-interactive install --no-recommends --oldpackage "${packages[@]}" "${extras[@]}"
for path in "${packages[@]}"; do
    filename=${path##*/}
    rpm -q "${filename%.rpm}" >/dev/null
done
