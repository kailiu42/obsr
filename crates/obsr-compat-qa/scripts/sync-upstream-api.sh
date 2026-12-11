#!/usr/bin/env bash
set -euo pipefail

if (( $# != 1 )); then
    echo "Usage: $0 /path/to/open-build-service" >&2
    exit 2
fi

crate_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
upstream_dir="$crate_dir/upstream"
api_dir="$upstream_dir/api"
pin=$(<"$upstream_dir/UPSTREAM_REF")
tree="$pin:docs/api/api"

# Read blobs from Git, not the working tree (which may have local changes or filters).
staging=$(mktemp -d)
trap 'rm -rf -- "$staging"' EXIT
git -C "$1" ls-tree --name-only -z "$tree" > "$staging/files"
git -C "$1" cat-file blob "$pin:COPYING" > "$staging/COPYING"
mkdir -- "$staging/api"
while IFS= read -r -d '' file; do
    case "$file" in
        *.rng|*.xsd|*.xml) git -C "$1" cat-file blob "$tree/$file" > "$staging/api/$file" ;;
    esac
done < "$staging/files"

shopt -s nullglob
files=("$staging/api/"*)
if (( ${#files[@]} == 0 )); then
    echo "No API XML or schemas found at $tree" >&2
    exit 1
fi
mkdir -p -- "$api_dir"
for file in "$api_dir/"*.{rng,xsd,xml}; do
    if [[ ! -e "$staging/api/${file##*/}" ]]; then
        rm -- "$file"
    fi
done
mv -- "${files[@]}" "$api_dir/"
mv -- "$staging/COPYING" "$upstream_dir/COPYING"
printf 'Vendored %s upstream API files from %s\n' "${#files[@]}" "$pin"
