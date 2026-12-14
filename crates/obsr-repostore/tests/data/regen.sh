#!/bin/sh
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1700000000
for version in 1 2; do
    rpmbuild -bb \
        --define "_topdir $work" \
        --define '_buildhost localhost' \
        --define 'use_source_date_epoch_as_buildtime 1' \
        --define 'clamp_mtime_to_source_date_epoch 1' \
        --define "fixture_version $version" \
        fixture.spec
    cp "$work/RPMS/noarch/obsr-repostore-fixture-$version-1.noarch.rpm" "./fixture-$version.rpm"
done

archive() {
    tar --format=ustar --mtime="@$SOURCE_DATE_EPOCH" \
        --owner=0 --group=0 --numeric-owner "$@"
}

mkdir "$work/deb" "$work/arch"
cat >"$work/deb/control" <<'EOF'
Package: obsr-fixture-deb
Source: deb-header-source (1:2.0~rc1-3)
Version: 1:2.0~rc1-3
Architecture: amd64
Multi-Arch: allowed
Maintainer: OBSR <test@example.invalid>
Description: OBSR Debian binary fixture
EOF
printf '2.0\n' >"$work/deb/debian-binary"
archive -C "$work/deb" -cf - control | gzip -n >"$work/deb/control.tar.gz"
archive -cf - -T /dev/null | gzip -n >"$work/deb/data.tar.gz"
rm -f fixture.deb
out=$PWD
(cd "$work/deb" && ar rcD "$out/fixture.deb" debian-binary control.tar.gz data.tar.gz)

arch_package() {
    filename=$1 name=$2 version=$3 arch=$4
    cat >"$work/arch/.PKGINFO" <<EOF
pkgname = $name
pkgbase = arch-header-base
pkgver = $version
pkgdesc = OBSR Arch binary fixture
builddate = $SOURCE_DATE_EPOCH
size = 0
arch = $arch
EOF
    if [ "$name" = obsr-fixture-arch ]; then
        printf '%s\n' 'depend = obsr-fixture-split' >>"$work/arch/.PKGINFO"
    fi
    archive -C "$work/arch" -cf "$work/arch.tar" .PKGINFO
    case "$filename" in
        *.gz) gzip -n -c "$work/arch.tar" >"$filename";;
        *.xz) xz -c "$work/arch.tar" >"$filename";;
        *.zst) zstd -q -c "$work/arch.tar" >"$filename";;
    esac
}
arch_package fixture-1.pkg.tar.gz obsr-fixture-arch 1.9-1 x86_64
arch_package fixture-2.pkg.tar.xz obsr-fixture-arch 1.10-2 x86_64
arch_package fixture-split.pkg.tar.zst obsr-fixture-split 1.10-2 any
