#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 PROJECT_CERT OUTPUT" >&2; exit 2; }
fixture=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source-path=SCRIPTDIR
# shellcheck source=toolchain.sh
source "$fixture/toolchain.sh"

mkdir -p -- "$2"
output=$(realpath -- "$2")
[[ ! -e $output/rpms && ! -e $output/other && ! -e $output/toolchain.tsv ]] || {
    echo "round1 output already exists: $output" >&2; exit 1;
}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/SOURCES"
# Export only the public certificate, even if the supplied PEM is a bundle.
openssl x509 -in "$1" -out "$work/SOURCES/_projectcert.crt"
cp -- "$fixture"/{fixture.c,fixture-efi.c,Kbuild,pass.txt} "$work/SOURCES/"
cp -- "$fixture/obsr-pesign-fixture.spec" "$work/"

image=$(toolchain_image "$fixture" build)
# BRP invokes a separate rpm process to discover %_topdir.
podman run --rm --pull=never --network=none \
    --env SOURCE_DATE_EPOCH=1704067200 \
    --volume "$work:/usr/src/packages:rw,Z" "$image" rpmbuild \
    --define '_buildhost obsr-pesign' --define '_build_id_links none' \
    --target x86_64 -ba /usr/src/packages/obsr-pesign-fixture.spec

name=obsr-pesign-fixture
rpms=("$work/RPMS/x86_64/$name-1-1.x86_64.rpm"
      "$work/RPMS/noarch/$name-pass-1-1.noarch.rpm"
      "$work/SRPMS/$name-1-1.src.rpm")
other=("$work/OTHER/$name.cpio.rsasign"
       "$work/OTHER/pesign-repackage.spec"
       "$work/OTHER/pesign-repackage.changes")
for path in "${rpms[@]}" "${other[@]}"; do
    [[ -s $path ]] || { echo "first round did not produce $path" >&2; exit 1; }
done
{
    printf 'kind\tidentity\tsha256\n'
    printf 'oci-base\tregistry.opensuse.org/opensuse/leap\t%s\n' \
        "$(sed -n 's/^FROM registry.opensuse.org\/opensuse\/leap@sha256:\([^ ]*\).*/\1/p' "$fixture/Containerfile")"
    awk '!/^#/ { printf "lock-%s\t%s\t%s\n", $2, $3, $1 }' "$fixture/toolchain.lock"
    toolchain_evidence build "$image"
    podman run --rm --pull=never --network=none --read-only "$image" sha256sum \
        /usr/lib/rpm/brp-suse.d/brp-99-pesign \
        /usr/lib/rpm/pesign/pesign-repackage.spec.in |
        awk '{ printf "build-file\t%s\t%s\n", $2, $1 }'
} >"$output/toolchain.tsv"
mkdir "$output/rpms" "$output/other"
cp -- "${rpms[@]}" "$output/rpms/"
cp -- "${other[@]}" "$output/other/"
