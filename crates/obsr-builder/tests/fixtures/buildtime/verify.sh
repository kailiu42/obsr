#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Verify both RPMs and write only the compressed source archive to stdout.
set -euo pipefail

fmt=$1 binary=$2 srpm=$3
fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
top=fixture-1.2 member=module/payload
case "$fmt" in
    gz) top=fixture; compression=-z ;;
    xz) member=payload; compression=-J ;;
    zst) compression=--zstd ;;
    *) exit 2 ;;
esac
archive="$top.tar.$fmt"
payload=/usr/share/obsr-buildtime-fixture/payload
rpm -qp --qf '[%{FILENAMES} %{FILEMODES:perms}\n]' "$binary" |
    cmp - <(printf '%s -rwxr-xr-x\n' "$payload")
rpm2cpio "$binary" | cpio --quiet -i --to-stdout ".$payload" |
    cmp - "$fixture_dir/payload"

test "$(rpm -qp --qf '%{NAME}:%{SOURCEPACKAGE}' "$srpm")" = 'obsr-buildtime-fixture:1'
files=$(rpm -qlp "$srpm")
if awk '/\.tar$/ { found=1 } END { exit !found }' <<< "$files"; then
    echo 'the SRPM contains an uncompressed intermediate tar' >&2
    exit 1
fi
rpm2cpio "$srpm" | cpio --quiet -i --to-stdout "$archive" "./$archive" > "$tmp/source"
tar "$compression" -xOf "$tmp/source" "$top/$member" | cmp - "$fixture_dir/payload"
cat -- "$tmp/source"
