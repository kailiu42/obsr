#!/usr/bin/env bash
set -euo pipefail

vendor=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
version=0.7.41
commit=fa356d93545033a9962dfa99c4685e6299932922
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
if [[ -e "$vendor/libsolv" ]]; then
    mv -- "$vendor/libsolv" "$work/previous"
fi
if ! mv -- "$work/libsolv" "$vendor/libsolv"; then
    if [[ -e "$work/previous" ]]; then
        mv -- "$work/previous" "$vendor/libsolv"
    fi
    exit 1
fi
