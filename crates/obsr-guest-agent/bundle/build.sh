#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Package approved boot inputs. The operator supplies the curated runtime
# filesystem, kernel, matching modules when needed, firmware, notices and key.
set -euo pipefail
umask 077
export LC_ALL=C

if (( $# != 8 )); then
    printf 'usage: %s OUTPUT TOOL_ROOT GUEST_AGENT PROFILE KERNEL FIRMWARE NOTICES ED25519_KEY\n' "$0" >&2
    exit 2
fi
output=$1
tool_root=$2
guest_agent=$3
profile=$4
kernel=$5
firmware=$6
notices=$7
key=$8

for input in "$guest_agent" "$profile" "$kernel" "$firmware" "$notices" "$key"; do
    if [[ ! -f "$input" || ! -s "$input" ]]; then
        printf 'required input is missing or empty: %s\n' "$input" >&2
        exit 2
    fi
done
if [[ ! -d "$tool_root" || -e "$output" || -L "$output" ]]; then
    printf 'provide a curated tooling root and an output directory that does not exist\n' >&2
    exit 2
fi

tmp=$(mktemp -d -- "$(dirname -- "$output")/.obsr-bundle.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
root=$tmp/root
bundle=$tmp/bundle
mkdir -- "$root" "$bundle"
cp -a --reflink=auto -- "$tool_root/." "$root/"

for dir in proc sys dev buildroot etc etc/obsr; do
    if [[ -L "$root/$dir" || ( -e "$root/$dir" && ! -d "$root/$dir" ) ]]; then
        printf 'not a directory in the staged guest filesystem: /%s\n' "$dir" >&2
        exit 2
    fi
    mkdir -p -- "$root/$dir"
    chmod 0755 -- "$root/$dir"
done
for tool in /usr/sbin/mkfs.ext4 /usr/bin/rpm /usr/bin/rpmdb /usr/bin/chroot; do
    if [[ ! -x "$root$tool" ]]; then
        printf 'the staged guest filesystem requires %s\n' "$tool" >&2
        exit 2
    fi
done

jq -cse '
    select(length == 1) | .[0]
    | select((keys == ["architecture", "bootstrap_id", "bootstrap_sha256", "id"])
        and (.architecture == "x86_64" or .architecture == "aarch64")
        and (.bootstrap_sha256 | test("^[0-9a-fA-F]{64}$"))
        and (.bootstrap_id | test("^[A-Za-z0-9_.:-]{1,255}$"))
        and (.id | test("^[A-Za-z0-9_.:-]{1,255}$")))
' -- "$profile" > "$tmp/profile.json"
rm -f -- "$root/init" "$root/etc/obsr/profile.json"
install -m 0755 -- "$guest_agent" "$root/init"
install -m 0644 -- "$tmp/profile.json" "$root/etc/obsr/profile.json"
find "$root" -type f -perm /6000 -exec chmod a-s -- {} +

# The Linux initramfs loader accepts newc entries without a host device node.
# Generate the console entry separately so release packaging needs no CAP_MKNOD.
newc_empty_entry() {
    local name=$1 mode=$2 major=$3 minor=$4 i
    local namesize=$((${#name} + 1))
    local padding=$(( (4 - (110 + namesize) % 4) % 4 ))
    printf '070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x' \
        0 "$mode" 0 0 1 0 0 0 0 "$major" "$minor" "$namesize" 0
    printf '%s\0' "$name"
    for (( i=0; i<padding; i++ )); do printf '\0'; done
}
(
    cd -- "$root"
    find . ! -path ./dev/console -print0 | sort -z |
        cpio --null --quiet --create --format=newc --owner=0:0 --reproducible
    newc_empty_entry dev/console 0x2180 5 1
    newc_empty_entry 'TRAILER!!!' 0 0 0
) | gzip -n -c > "$bundle/initramfs"
install -m 0644 -- "$kernel" "$bundle/kernel"
install -m 0644 -- "$firmware" "$bundle/firmware"
install -m 0644 -- "$notices" "$bundle/notices"

describe() {
    local path=$1 hash
    hash=$(sha256sum < "$path")
    jq -cn --arg sha256 "${hash%% *}" --argjson bytes "$(stat -c %s -- "$path")" \
        '{sha256: $sha256, bytes: $bytes}'
}
case $(jq -r .architecture "$tmp/profile.json") in
    x86_64) machine=q35 ;;
    aarch64) machine=virt,gic-version=host ;;
esac
jq -cn --slurpfile profile "$tmp/profile.json" \
    --arg machine "$machine" \
    --argjson kernel "$(describe "$bundle/kernel")" \
    --argjson initramfs "$(describe "$bundle/initramfs")" \
    --argjson firmware "$(describe "$bundle/firmware")" \
    --argjson notices "$(describe "$bundle/notices")" \
    '{version: 1, profile: $profile[0],
      hardware: {machine: $machine, cpu: "host", block_device: "virtio-blk-pci",
                 vsock_device: "vhost-vsock-pci", firmware: "uefi"},
      protocol: {transport: "af-vsock-3lane-v1", major: 1, minor: 0},
      kernel: $kernel, initramfs: $initramfs, firmware: $firmware, notices: $notices}' \
    > "$bundle/manifest.json"
# RFC 8410's DER SubjectPublicKeyInfo prefix identifies a raw Ed25519 key.
key_type=$(openssl pkey -in "$key" -pubout -outform DER | od -An -tx1 -N12 | tr -d ' \n')
if [[ "$key_type" != 302a300506032b6570032100 ]]; then
    printf 'a release-approved Ed25519 signing key is required\n' >&2
    exit 2
fi
openssl pkeyutl -sign -rawin -inkey "$key" \
    -in "$bundle/manifest.json" -out "$bundle/manifest.ed25519"
if [[ $(stat -c %s -- "$bundle/manifest.ed25519") != 64 ]]; then
    printf 'the manifest requires a detached Ed25519 signature\n' >&2
    exit 2
fi

chmod 0755 -- "$bundle"
chmod 0644 -- "$bundle/initramfs" "$bundle/manifest.json" "$bundle/manifest.ed25519"
mv -T --no-clobber -- "$bundle" "$output"
if [[ -e "$bundle" ]]; then
    printf 'refusing to replace an existing guest bundle: %s\n' "$output" >&2
    exit 2
fi
