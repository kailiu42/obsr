#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu

case "${1:-}" in
    kirkstone)
        version=4.7
        checksum=5800d4e9a129d1be09cf548918d25f74e91a7c1193ae5239d5b0c9246c486d2c
        ;;
    scarthgap)
        version=5.1
        checksum=2b63a078c26535e0786e87f81ae69509df30f4dce40693004c527bd5e4ab2b85
        ;;
    *) echo "Usage: $0 kirkstone|scarthgap DOWNLOAD_MIRROR" >&2; exit 2 ;;
esac
mirror=${2:?missing DOWNLOAD_MIRROR}
directory="$mirror/uninative/$checksum"
mkdir -p -- "$directory"
name="x86_64-nativesdk-libc-$version.tar.xz"
if [ -f "$directory/$name" ]; then
    printf '%s  %s\n' "$checksum" "$directory/$name" | sha256sum -c
else
    temp=$(mktemp "$directory/.uninative.XXXXXX")
    trap 'rm -f -- "$temp"' EXIT
    curl --fail --show-error --silent --location --proto '=https' \
        "https://downloads.yoctoproject.org/releases/uninative/$version/$name" -o "$temp"
    printf '%s  %s\n' "$checksum" "$temp" | sha256sum -c
    chmod 0444 "$temp"
    mv -- "$temp" "$directory/$name"
fi
