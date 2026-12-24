#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Source from a fixture driver.

toolchain_image() {
    local fixture=$1 stage=$2 repo cache fingerprint digest package_stage filename partial stem image
    repo=${OBSR_PESIGN_REPO:-https://mirrors.nju.edu.cn/opensuse/distribution/leap/16.0/repo/oss}
    cache=${OBSR_PESIGN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/obsr-pesign}
    fingerprint=$(
        { sha256sum <"$fixture/Containerfile"; sha256sum <"$fixture/toolchain.lock"
          sha256sum <"$fixture/install-locked.sh"; printf '%s\n' "$repo"; } | sha256sum
    )
    image=localhost/obsr-pesign-$stage:${fingerprint%% *}
    if podman image exists "$image"; then
        printf '%s\n' "$image"
        return
    fi
    mkdir -p -- "$cache"
    cache=$(realpath -- "$cache")
    while read -r digest package_stage filename; do
        case $package_stage in
            repack) ;;
            build) [[ $stage == build ]] || continue ;;
            *) continue ;;
        esac
        if ! printf '%s  %s\n' "$digest" "$cache/$filename" | sha256sum --check --status 2>/dev/null; then
            partial=$(mktemp "$cache/.rpm.XXXXXX")
            stem=${filename%.rpm}
            if ! curl --fail --location --silent --show-error --retry 2 --max-time 120 \
                "$repo/${stem##*.}/$filename" --output "$partial" ||
                ! printf '%s  %s\n' "$digest" "$partial" | sha256sum --check --status; then
                rm -f -- "$partial"
                printf 'Could not download or verify %s\n' "$filename" >&2
                return 1
            fi
            mv -f -- "$partial" "$cache/$filename"
        fi
    done <"$fixture/toolchain.lock"
    podman build --pull=missing --platform linux/amd64 --target "$stage" --tag "$image" \
        --build-arg "REPO=$repo" --volume "$cache:/lock-rpms:ro" "$fixture" >&2 || return
    printf '%s\n' "$image"
}

toolchain_evidence() {
    local stage=$1 image=$2
    printf '%s\t%s\t%s\n' "$stage" "$image" "$(podman image inspect --format '{{.Id}}' "$image")"
    podman run --rm --pull=never --network=none --read-only "$image" rpm -qa \
        --qf "$stage-rpm\t%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{SHA256HEADER}\n" |
        LC_ALL=C sort
}
