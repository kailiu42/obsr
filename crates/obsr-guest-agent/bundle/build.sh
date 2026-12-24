#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
umask 077
export LC_ALL=C

fail() { printf '%s\n' "$*" >&2; exit 2; }
[[ $# == 4 && $1 == --arch && $3 == --out && -n $4 ]] ||
    fail "usage: $0 --arch {x86_64|aarch64} --out NEW_DIRECTORY"
arch=$2
case "$arch" in
    x86_64) platform=linux/amd64 ;;
    aarch64) platform=linux/arm64 ;;
    *) fail "unsupported runner architecture: $arch" ;;
esac
[[ $(uname -s) == Linux && $(uname -m) == "$arch" ]] ||
    fail "runner builds require a native Linux $arch host"
out=${4%/}
[[ -n $out && ! -e $out && ! -L $out ]] ||
    fail "output already exists: $out"

if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
    engine=docker
elif command -v podman >/dev/null; then
    engine=podman
else
    fail "a working Docker or Podman engine is required"
fi

here=$(cd -- "$(dirname -- "$0")" && pwd -P)
repo=$(cd -- "$here/../../.." && pwd -P)
bundle=crates/obsr-guest-agent/bundle
tmp=$(mktemp -d -- "$(dirname -- "$out")/.obsr-runner.XXXXXXXX")
tmp=$(cd -- "$tmp" && pwd -P)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -- "$tmp/context" "$tmp/result"
revision=$(git -C "$repo" rev-parse HEAD)

# Cargo resolves the whole workspace lock, but only these three crates need
# non-Rust inputs. Do not send ignored files or the rest of the checkout.
(
    cd -- "$repo"
    git ls-files -z -- \
        Cargo.toml Cargo.lock rust-toolchain.toml LICENSE \
        ':(glob)crates/*/Cargo.toml' ':(glob)crates/**/*.rs' \
        ':(glob)xtask/**/*.rs' xtask/Cargo.toml \
        ':(glob)crates/obsr-proto/proto/**/*.proto'
    printf '%s\0' "$bundle/Containerfile" "$bundle/assemble.py" \
        "$bundle/overlay.py" "$bundle/locks/$arch.json" "$bundle/locks/"*.asc
) | tar -C "$repo" --null -T - -cf - | tar -xf - -C "$tmp/context"
"$engine" build --platform "$platform" --iidfile "$tmp/image-id" \
    --build-arg "ARCH=$arch" --build-arg "REVISION=$revision" \
    -f "$tmp/context/$bundle/Containerfile" "$tmp/context"

# The only extra capability is for the isolated installroot and RPM probe.
# Neither phase can see host paths or the engine socket.
"$engine" run --rm --platform "$platform" --network=none --cap-drop=all \
    --cap-add=SYS_CHROOT --security-opt=no-new-privileges \
    "$( < "$tmp/image-id" )" |
    tar -xf - -C "$tmp/result" --no-same-owner --same-permissions

chmod 0755 "$tmp/result"
# Atomic no-replace, including when two builders target the same directory.
mv -T --no-clobber -- "$tmp/result" "$out"
[[ ! -e $tmp/result ]] || fail "output appeared during build: $out"
