#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

: "${1:?usage: bash prepare.sh /path/to/fixture-cache}"
fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
mkdir -p -- "$1"
cache=$(cd -- "$1" && pwd -P)
image=registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
repo=https://download.opensuse.org/distribution/leap/16.0/repo/oss
source_repo=https://download.opensuse.org/source/distribution/leap/16.0/repo/oss

verify() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

download() {
    local digest=$1 name=$2 version=$3 release=$4 arch=$5
    local filename=$name-$version-$release.$arch.rpm
    local base=$repo
    if [[ $arch == src ]]; then base=$source_repo; fi
    if ! verify "$digest" "$cache/$filename" 2>/dev/null; then
        local partial
        partial=$(mktemp "$cache/.rpm.XXXXXX")
        if ! curl --fail --location --silent --show-error --retry 2 --max-time 120 \
            "$base/$arch/$filename" --output "$partial" || ! verify "$digest" "$partial"; then
            rm -f -- "$partial"
            printf 'Could not download or verify %s\n' "$filename" >&2
            return 1
        fi
        mv -f -- "$partial" "$cache/$filename"
    fi
}

pending=()
while read -r digest name _epoch version release arch; do
    (download "$digest" "$name" "$version" "$release" "$arch") &
    pending+=("$!")
    if ((${#pending[@]} == 8)); then
        for pid in "${pending[@]}"; do wait "$pid"; done
        pending=()
    fi
done < <(cat -- "$fixture_dir/rpms.lock" "$fixture_dir/inspection-rpms.lock")
for pid in "${pending[@]}"; do wait "$pid"; done

if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker pull --platform linux/amd64 "$image"
fi
docker run --rm --pull=never --network none --read-only \
    --volume "$cache:/rpms:ro,Z" --entrypoint /bin/sh "$image" \
    -ec 'rpmkeys --checksig /rpms/*.rpm'
printf 'OBSR_LEAP_PATCH_FIXTURE=%q\n' "$cache"
