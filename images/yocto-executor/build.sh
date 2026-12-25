#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=releases.lock
source "$here/releases.lock"

usage() {
    printf 'Usage: %s [all|kirkstone|scarthgap] [output-dir]\n' "$0"
    printf 'Default output: %s/out. Set OBSR_BUILD_CA to override the host CA bundle.\n' "$here"
}
case ${1:-all} in
    all) releases=(kirkstone scarthgap) ;;
    kirkstone|scarthgap) releases=("$1") ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
esac
if (( $# > 2 )); then
    usage >&2
    exit 2
fi
if [[ $(uname -m) != x86_64 ]]; then
    printf 'The pinned OCI base and guest kernel require an x86_64 build host.\n' >&2
    exit 2
fi

ca=${OBSR_BUILD_CA:-}
if [[ -z $ca ]]; then
    for candidate in /etc/ssl/certs/ca-certificates.crt /etc/ssl/ca-bundle.pem /etc/pki/tls/certs/ca-bundle.crt; do
        if [[ -r $candidate ]]; then
            ca=$candidate
            break
        fi
    done
fi
if [[ ! -r $ca ]]; then
    printf 'Set OBSR_BUILD_CA to a readable CA bundle.\n' >&2
    exit 2
fi

output=${2:-"$here/out"}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)
for release in "${releases[@]}"; do
    if [[ -e $output/$release ]]; then
        printf 'Output already exists: %s/%s\n' "$output" "$release" >&2
        exit 2
    fi
done

build() (
    release=$1
    case "$release" in
        kirkstone) oe_core=$KIRKSTONE_OE_CORE; bitbake=$KIRKSTONE_BITBAKE ;;
        scarthgap) oe_core=$SCARTHGAP_OE_CORE; bitbake=$SCARTHGAP_BITBAKE ;;
    esac
    image=localhost/obsr-yocto-executor:$release
    work=$(mktemp -d "$output/.$release.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT

    args=(--platform linux/amd64 --pull=missing
        --secret "id=bootstrap-ca,src=$ca" \
        --build-arg "BASE_IMAGE=$BASE_IMAGE" --build-arg "APT_SNAPSHOT=$APT_SNAPSHOT" \
        --build-arg "KERNEL_ABI=$KERNEL_ABI" --build-arg "KERNEL_PACKAGE_VERSION=$KERNEL_PACKAGE_VERSION" \
        --build-arg "OE_CORE_REPOSITORY=$OE_CORE_REPOSITORY" --build-arg "OE_CORE_COMMIT=$oe_core" \
        --build-arg "BITBAKE_REPOSITORY=$BITBAKE_REPOSITORY" --build-arg "BITBAKE_COMMIT=$bitbake" \
        --build-arg "RELEASE=$release")
    podman build "${args[@]}" --iidfile "$work/image.id" --tag "$image" "$here"
    image_id=$(<"$work/image.id")
    podman save --format oci-archive --output "$work/image.oci.tar" "$image"
    rm -- "$work/image.id"
    podman build "${args[@]}" --target bitbake-snapshot \
        --output "type=local,dest=$work/snapshot" "$here"
    tar -C "$work/snapshot" -cf "$work/bitbake.tar" commit source
    rm -rf -- "$work/snapshot"

    # Read the very same merged OCI layers, in Podman's UID mapping. mke2fs -d
    # keeps numeric owners, symlinks, hardlinks and xattrs without starting OCI.
    namespace=()
    if (( EUID != 0 )); then
        namespace=(podman unshare)
    fi
    "${namespace[@]}" bash -eu -o pipefail -c '
        image=$1 out=$2 kernel=$3
        root=$(podman image mount "$image")
        trap '\''podman image unmount "$image" >/dev/null'\'' EXIT
        cp -L -- "$root/boot/vmlinuz-$kernel" "$out/vmlinuz-$kernel"
        cp -L -- "$root/boot/initrd.img-$kernel" "$out/initrd.img-$kernel"
        size=$(du -sk --apparent-size "$root")
        size=${size%%[[:space:]]*}
        # Allow for ext4 metadata and block rounding; this is a sparse image.
        truncate -s "$((size * 5 / 4 + 131072))K" "$out/rootfs.ext4"
        mke2fs -q -F -t ext4 -m 0 -O ^has_journal -L obsr-rootfs -d "$root" "$out/rootfs.ext4"
    ' obsr-export "$image_id" "$work" "$KERNEL_ABI"

    python3 - "$work" "$image" "$image_id" "$release" "$BASE_IMAGE" "$APT_SNAPSHOT" "$KERNEL_ABI" \
        "$KERNEL_PACKAGE_VERSION" "$oe_core" "$bitbake" <<'PY'
import hashlib
import json
import sys
import tarfile
from pathlib import Path

location, image, image_id, release, base, snapshot, kernel, kernel_package_version, oe_core, bitbake = sys.argv[1:]
out = Path(location)


def artifact(name):
    digest = hashlib.sha256()
    with (out / name).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return {"file": name, "sha256": digest.hexdigest()}


archive = "image.oci.tar"
with tarfile.open(out / archive, "r:") as oci:
    (descriptor,) = json.load(oci.extractfile("index.json"))["manifests"]
    digest = descriptor["digest"]
    algorithm, encoded = digest.split(":", 1)
    raw_manifest = oci.extractfile(f"blobs/sha256/{encoded}").read()
    if algorithm != "sha256" or hashlib.sha256(raw_manifest).hexdigest() != encoded:
        raise ValueError("OCI archive manifest digest does not match its index")
    config_digest = json.loads(raw_manifest)["config"]["digest"]
    if config_digest != f"sha256:{image_id.removeprefix('sha256:')}":
        raise ValueError("OCI archive config does not match the exported image")

manifest = {
    "schema_version": 1,
    "release": release,
    "platform": "linux/amd64",
    "base_image": base,
    "apt_snapshot": snapshot,
    "oe_core_commit": oe_core,
    "bitbake_commit": bitbake,
    "bitbake_snapshot": artifact("bitbake.tar"),
    "oci": {**artifact(archive), "image": image, "digest": digest, "config_digest": config_digest},
    "guest": {
        "kernel_abi": kernel,
        "kernel_package_version": kernel_package_version,
        "kernel": artifact(f"vmlinuz-{kernel}"),
        "initramfs": artifact(f"initrd.img-{kernel}"),
        "rootfs": artifact("rootfs.ext4"),
    },
}
(out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
PY
    chmod 0755 "$work"
    mv -T -- "$work" "$output/$release"
    printf 'Wrote %s/%s/manifest.json\n' "$output" "$release"
)

for release in "${releases[@]}"; do
    build "$release"
done
