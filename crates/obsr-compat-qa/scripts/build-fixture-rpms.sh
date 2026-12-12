#!/usr/bin/env bash
set -euo pipefail
umask 022

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
fixtures="$here/../scenarios/p1/data/buildinfo/fixtures"
out=${1:-$fixtures}
image=registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
repo=https://download.opensuse.org/distribution/leap/16.0/repo/oss
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/toolchain" "$work/rpms"

# Lock the rpmbuild toolchain as well as the image; never update packages from
# the current repository metadata.
while read -r sha artifact; do
    rpm="$work/toolchain/${artifact##*/}"
    curl --fail --silent --show-error --location --retry 3 "$repo/$artifact" -o "$rpm"
    printf '%s  %s\n' "$sha" "$rpm" | sha256sum --check --strict
done <<'PACKAGES'
68a37181d102540adb5937fe2e0e4c794c3f7ebc495952e3a06ee5b39762181d x86_64/diffutils-3.12-160000.2.2.x86_64.rpm
f5042a8630b0ba825b54f42b6c867dca794fc0e6a0320b3f045e674868f452a3 x86_64/file-5.46-160000.2.2.x86_64.rpm
88d5ac26a6684069a4528f9aacfc8a34c1941afadfda27c517b895729048d8cc noarch/file-magic-5.46-160000.2.2.noarch.rpm
3e96eab239edc06d567f61aa68888fa0a2e06c0b91760f5039e723305c0ac33f x86_64/findutils-4.10.0-160000.2.2.x86_64.rpm
7131271dbb69dace6f96dce6693d0747a108b14500e91a5d6d0c3469c50d7f68 x86_64/libarchive13-3.8.1-160000.2.2.x86_64.rpm
039554de3edf15777b80b167720a5823842ac3cf2cd1fdaa5cc4e2e9497fef15 x86_64/libdw1-0.192-160000.2.2.x86_64.rpm
108bc400c6b3bd496b9ef15d1262bc1ca6b8ac8e4ba9e154faf84a58fc17db3a x86_64/libelf1-0.192-160000.2.2.x86_64.rpm
3942214e9623d4a8d5e6b48d092c9600df848369783ca80474ac2258011f02a3 x86_64/libgomp1-15.1.1+git9973-160000.2.2.x86_64.rpm
6ee6157b738e225e0e9edebb69be25a14bcc1c910fc28e4ec953900fa783dd25 x86_64/liblz1-1.15-160000.2.2.x86_64.rpm
f56f0dd1c0466b0c1b674830b00aad5d5ef86f3123674df215f508a2d2093f2c x86_64/libmagic1-5.46-160000.2.2.x86_64.rpm
cf8e26831bb2a4ede707b566569eae9e141fefc2b50db7d46aa12baa315fbaef x86_64/librpmbuild10-4.20.1-160000.4.1.x86_64.rpm
a52b764e2e589b69d96cdcfed73b2fda4fe67711655c36ae8161d8662b619867 x86_64/rpm-build-4.20.1-160000.4.1.x86_64.rpm
PACKAGES

"${OBSR_COMPAT_ENGINE:-docker}" run --rm -i --platform linux/amd64 --network none \
    --volume "$fixtures:/specs:ro" --volume "$work:/work" \
    --entrypoint /bin/bash "$image" -se <<'BUILD'
# These specs only package text files; the compiler and distro postprocessing
# tools in rpm-build's dependency list are not needed.
rpm -i --nodeps /work/toolchain/*.rpm
export SOURCE_DATE_EPOCH=1704067200 LC_ALL=C TZ=UTC OMP_NUM_THREADS=1
for spec in /specs/*.spec; do
    rpmbuild -bb \
        --define '_topdir /tmp/build' \
        --define '_buildhost compat-fixture.invalid' \
        --define '_rpmformat 4' \
        --define '_binary_payload w9.gzdio' \
        --define 'use_source_date_epoch_as_buildtime 1' \
        --define 'build_mtime_policy clamp_to_source_date_epoch' \
        --define '__spec_install_post %{nil}' \
        "$spec"
done
install -m 0644 /tmp/build/RPMS/noarch/*.rpm /work/rpms/
BUILD

mkdir -p -- "$out"
install -m 0644 -- "$work/rpms/"*.rpm "$out/"
