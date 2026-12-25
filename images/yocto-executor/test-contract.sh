#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

case "${1:-}" in
    kirkstone|scarthgap) release=$1 ;;
    *) echo "Usage: $0 kirkstone|scarthgap [--network=none]" >&2; exit 2 ;;
esac
[ "${2:---network=none}" = --network=none ] || exit 2
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
: "${YOCTO_OUTPUT:=$here/out}"
: "${YOCTO_TEST_MIRROR:?set to a seed mirror with the verified uninative archive for this release}"
manifest="$(realpath -- "$YOCTO_OUTPUT")/$release/manifest.json"
mirror=$(realpath -- "$YOCTO_TEST_MIRROR")
config=$(jq -er '.oci.config_digest' "$manifest")
bitbake_commit=$(jq -er '.bitbake_commit' "$manifest")
(
    cd "$(dirname -- "$manifest")"
    jq -er '[.oci, .bitbake_snapshot, .guest.kernel, .guest.initramfs, .guest.rootfs][]
            | "\(.sha256)  \(.file)"' manifest.json | sha256sum -c
    podman load --input "$(jq -er .oci.file manifest.json)"
)

scratch=$(mktemp -d "${YOCTO_TEST_WORKDIR:-$here}/.contract.XXXXXX")
scratch=$(realpath -- "$scratch")
trap 'rm -rf -- "$scratch"' EXIT
mkdir "$scratch/bitbake"
tar -xf "$(dirname -- "$manifest")/$(jq -er .bitbake_snapshot.file "$manifest")" \
    -C "$scratch/bitbake"
cd "$here/../.."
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
python3 "$here/tests/contract.py" "${config#sha256:}" "$scratch" "$mirror" "$bitbake_commit"
