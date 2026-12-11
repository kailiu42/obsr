#!/usr/bin/env bash
# Generative differential test against Build.pm; arguments go to recipe-gen-diff.
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
crate=$(dirname -- "$oracle")
repo=$(cd -- "$crate/../.." && pwd)

SECONDS=0
if [[ -z ${ORACLE_IMAGE:-} && -z ${OBS_BUILD_CHECKOUT:-} ]]; then
    ORACLE_IMAGE=$("$oracle/run.sh" --build)
    export ORACLE_IMAGE
fi
image_seconds=$SECONDS
cargo build --manifest-path "$repo/Cargo.toml" --locked -p obsr-buildrecipe \
    --example recipe-gen-diff --target-dir "$repo/target"
echo "gen-diff: oracle image ${image_seconds}s, cargo build $((SECONDS - image_seconds))s" >&2
cd -- "$repo"
exec "$repo/target/debug/examples/recipe-gen-diff" --oracle-cmd "$oracle/run.sh --batch" "$@"
