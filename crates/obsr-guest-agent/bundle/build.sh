#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    printf 'usage: %s runner OUTPUT TOOL_ROOT GUEST_AGENT PROFILE MODPROBE MKFS_EXT4 NOTICES ED25519_KEY\n' "$0" >&2
    printf '       %s fallback OUTPUT ARCHITECTURE KERNEL INITRD NOTICES ED25519_KEY\n' "$0" >&2
    exit 2
}

fail() {
    printf '%s\n' "$1" >&2
    exit 2
}

require_inputs() {
    local input
    for input; do
        [[ -f "$input" && -s "$input" ]] || fail "required input is missing or empty: $input"
    done
}

describe() {
    local path=$1 hash
    hash=$(sha256sum < "$path")
    jq -cn --arg sha256 "${hash%% *}" --argjson bytes "$(stat -c %s -- "$path")" \
        '{sha256: $sha256, bytes: $bytes}'
}

# The manifest is signed as written; do not reserialize it after signing.
sign() {
    local key=$1 key_type
    key_type=$(openssl pkey -in "$key" -pubout -outform DER | od -An -tx1 -N12 | tr -d ' \n')
    [[ "$key_type" == 302a300506032b6570032100 ]] || fail 'an Ed25519 signing key is required'
    openssl pkeyutl -sign -rawin -inkey "$key" \
        -in "$bundle/manifest.json" -out "$bundle/manifest.ed25519"
    [[ $(stat -c %s -- "$bundle/manifest.ed25519") == 64 ]] ||
        fail 'the manifest requires a detached Ed25519 signature'
    chmod 0755 -- "$bundle"
    chmod 0644 -- "$bundle/manifest.json" "$bundle/manifest.ed25519"
    mv -T --no-clobber -- "$bundle" "$output"
    [[ ! -e "$bundle" ]] || fail "refusing to replace an existing boot directory: $output"
}

mode=${1-}
case "$mode" in
    runner) (( $# == 9 )) || usage ;;
    fallback) (( $# == 7 )) || usage ;;
    *) usage ;;
esac
output=$2
[[ ! -e "$output" && ! -L "$output" ]] || fail "output directory already exists: $output"
tmp=$(mktemp -d -- "$(dirname -- "$output")/.obsr-boot.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
bundle=$tmp/bundle
mkdir -- "$bundle"

if [[ "$mode" == runner ]]; then
    tool_root=$3 guest_agent=$4 profile=$5 modprobe=$6 mkfs_ext4=$7 notices=$8 key=$9
    [[ -d "$tool_root" ]] || fail "missing curated runner tooling root: $tool_root"
    require_inputs "$guest_agent" "$profile" "$modprobe" "$mkfs_ext4" "$notices" "$key"
    jq -cse '
        select(length == 1) | .[0]
        | select((keys == ["architecture", "bootstrap_id", "bootstrap_sha256", "id"])
            and (.architecture == "x86_64" or .architecture == "aarch64")
            and (.bootstrap_sha256 | test("^[0-9a-fA-F]{64}$"))
            and (.bootstrap_id | test("^[A-Za-z0-9_.:-]{1,255}$"))
            and (.id | test("^[A-Za-z0-9_.:-]{1,255}$")))
        | .bootstrap_sha256 |= ascii_downcase
    ' -- "$profile" > "$tmp/profile"
    architecture=$(jq -r .architecture "$tmp/profile")
    case "$architecture" in
        x86_64) machine='Advanced Micro Devices X86-64' ;;
        aarch64) machine=AArch64 ;;
    esac
    elf_header=$(readelf -hW -- "$guest_agent")
    elf_program=$(readelf -lW -- "$guest_agent")
    elf_dynamic=$(readelf -dW -- "$guest_agent")
    [[ "$elf_header" =~ Class:[[:space:]]+ELF64 && "$elf_header" =~ Machine:[[:space:]]+"$machine" &&
       "$elf_program" != *INTERP* && "$elf_dynamic" != *NEEDED* ]] ||
        fail "the runner must be a static Linux ELF64 executable for $architecture"
    python3 -- "$(dirname -- "$0")/overlay.py" "$tool_root" \
        "$guest_agent" "$tmp/profile" "$modprobe" "$mkfs_ext4" > "$bundle/runner.newc"
    chmod 0644 -- "$bundle/runner.newc"
    install -m 0644 -- "$notices" "$bundle/notices"
    jq -cn --slurpfile profile "$tmp/profile" --arg architecture "$architecture" \
        --argjson overlay "$(describe "$bundle/runner.newc")" \
        --argjson notices "$(describe "$bundle/notices")" \
        '{version: 2, role: "runner", architecture: $architecture, profile: $profile[0],
          protocol: {transport: "af-vsock-3lane-v1", major: 1, minor_min: 0, minor_max: 0},
          overlay: $overlay, notices: $notices}' > "$bundle/manifest.json"
else
    architecture=$3 kernel=$4 initrd=$5 notices=$6 key=$7
    case "$architecture" in
        x86_64) format=bzImage ;;
        aarch64) format=Image ;;
        *) fail "unsupported fallback architecture: $architecture" ;;
    esac
    require_inputs "$kernel" "$initrd" "$notices" "$key"
    install -m 0644 -- "$kernel" "$bundle/kernel"
    install -m 0644 -- "$initrd" "$bundle/initrd"
    install -m 0644 -- "$notices" "$bundle/notices"
    jq -cn --arg architecture "$architecture" --arg format "$format" \
        --argjson kernel "$(describe "$bundle/kernel")" \
        --argjson initrd "$(describe "$bundle/initrd")" \
        --argjson notices "$(describe "$bundle/notices")" \
        '{version: 2, role: "fallback", architecture: $architecture, format: $format,
          kernel: $kernel, initrd: $initrd, notices: $notices}' > "$bundle/manifest.json"
fi
sign "$key"
