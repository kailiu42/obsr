#!/usr/bin/env bash
set -euo pipefail

vendor=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
version=0.7.42
commit=3256b93366b5b80d20dd200eb3eb013477aea48d
work=$(mktemp -d "$vendor/.libsolv-update.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

if [[ $# -gt 1 ]]; then
    printf 'usage: %s [upstream checkout]\n' "$0" >&2
    exit 2
fi

if [[ $# -eq 1 ]]; then
    source_checkout=$1
else
    source_checkout=$work/source
    git clone --depth 1 --branch "$version" \
        https://github.com/openSUSE/libsolv.git "$source_checkout"
fi

actual=$(git -C "$source_checkout" rev-parse "$version^{commit}")
if [[ "$actual" != "$commit" ]]; then
    printf 'libsolv tag %s resolves to %s, expected %s\n' "$version" "$actual" "$commit" >&2
    exit 1
fi

mkdir -- "$work/libsolv"
git -C "$source_checkout" archive "$commit" | tar -x -C "$work/libsolv"
if [[ -d "$vendor/patches" ]]; then
    shopt -s nullglob
    patches=("$vendor/patches"/*.patch)
    shopt -u nullglob
    for patch in "${patches[@]}"; do
        (cd -- "$work/libsolv" && GIT_CEILING_DIRECTORIES="$work" git apply "$patch")
    done
fi
if [[ -e "$vendor/libsolv" ]]; then
    mv -- "$vendor/libsolv" "$work/previous"
fi
if ! mv -- "$work/libsolv" "$vendor/libsolv"; then
    if [[ -e "$work/previous" ]]; then
        mv -- "$work/previous" "$vendor/libsolv"
    fi
    exit 1
fi
