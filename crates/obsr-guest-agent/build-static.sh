#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

fail() {
    printf 'cannot build static OBSR guest agent: %s\n' "$*" >&2
    exit 1
}

[[ $# == 2 && $2 == /* ]] || fail "usage: $0 <rust-target> <absolute-cache-directory>"
target=$1
cache=$2
case "$target" in
    x86_64-unknown-linux-gnu|x86_64-unknown-linux-musl) machine='Advanced Micro Devices X86-64' ;;
    aarch64-unknown-linux-gnu|aarch64-unknown-linux-musl) machine='AArch64' ;;
    *) fail "unsupported Rust target $target (expected x86_64 or aarch64 Linux GNU/musl)" ;;
esac
command -v readelf >/dev/null || fail "install binutils (readelf is needed to verify the guest ELF)"

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
export LC_ALL=C SOURCE_DATE_EPOCH=0 CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_DEBUG=0
# Do not inherit clippy or target flags from the enclosing Cargo command.
export RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER=''
flags=(-Ctarget-feature=+crt-static -Ctarget-cpu=generic
       "--remap-path-prefix=$PWD=/obsr"
       "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
       "--remap-path-prefix=$cache=/build")
case "$target" in
    *-musl)
        flags+=(-Clinker=rust-lld -Clinker-flavor=ld.lld -Clink-self-contained=yes)
        prerequisites="install the Rust std target with: rustup target add $target"
        ;;
    *-gnu)
        prerequisites="install the Rust std target $target and your distribution's static glibc development files"
        ;;
esac
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS=$(IFS=$'\x1f'; printf '%s' "${flags[*]}")
# The build directory also needs isolation when Cargo is configured to use a
# separate location for intermediates.
export CARGO_BUILD_BUILD_DIR="$cache"
"${CARGO:-cargo}" build --locked --release --package obsr-guest-agent --bin obsr-guest-agent \
    --target "$target" --target-dir "$cache" >&2 || fail "$prerequisites"

agent="$cache/$target/release/obsr-guest-agent"
elf=$(readelf --file-header --program-headers --dynamic --wide -- "$agent") ||
    fail "unable to inspect $agent"
[[ $elf =~ Class:[[:blank:]]+ELF64 &&
   $elf =~ Data:[[:blank:]]+2.s.complement,\ little\ endian &&
   $elf =~ Type:[[:blank:]]+(EXEC|DYN)[[:blank:]] &&
   $elf =~ Machine:[[:blank:]]+$machine$'\n' &&
   $elf =~ $'\n'[[:blank:]]+LOAD[[:blank:]] &&
   ! $elf =~ $'\n'[[:blank:]]+INTERP[[:blank:]] &&
   $elf != *"(NEEDED)"* ]] ||
    fail "$agent is not a fully static $target executable"
printf '%s\n' "$agent"
