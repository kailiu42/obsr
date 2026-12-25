#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

case "${1:-}" in
    kirkstone|scarthgap) release=$1 ;;
    *) echo "Usage: $0 kirkstone|scarthgap [--network=none]" >&2; exit 2 ;;
esac
[ "${2:---network=none}" = --network=none ] || exit 2
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$here/../.."
: "${YOCTO_OUTPUT:=$here/out}"
: "${YOCTO_TEST_MIRROR:?set to a seed mirror with the verified uninative archive for this release}"
manifest="$YOCTO_OUTPUT/$release/manifest.json"
image=$(jq -er '.oci.image' "$manifest")
config=$(jq -er '.oci.config_digest' "$manifest")
local_id=$(podman image inspect --format '{{.Id}}' "$image")
[ "${local_id#sha256:}" = "${config#sha256:}" ]

scratch=$(mktemp -d "${YOCTO_TEST_WORKDIR:-$here}/.contract.XXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
target=$(cargo metadata --locked --no-deps --format-version=1 | jq -er .target_directory)
model=$(jq -Rn --arg path "$PWD/crates/obsr-model" '$path')
validator=$(jq -Rn --arg path "$here/tests/validate_wire.rs" '$path')
cp Cargo.lock "$scratch/Cargo.lock"
cat > "$scratch/Cargo.toml" <<EOF
[workspace]
[package]
name = "obsr-yocto-validate-wire"
version = "0.1.0"
edition = "2024"

[[bin]]
name = "obsr-yocto-validate-wire"
path = $validator

[dependencies]
obsr-model = { path = $model }
serde_json = "1"
EOF
cargo build --offline --manifest-path "$scratch/Cargo.toml" --target-dir "$target" \
    --message-format=json > "$scratch/cargo.json"
validator=$(jq -ers \
    '[.[] | select(.reason == "compiler-artifact") | .executable | select(. != null)] | last' \
    "$scratch/cargo.json")
ln -s "$validator" "$scratch/validate-wire"
python3 "$here/tests/contract.py" "${config#sha256:}" "$scratch" "$YOCTO_TEST_MIRROR"
