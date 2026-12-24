#!/usr/bin/env bash
set -euo pipefail

seed=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
qa=$(cd -- "$seed/../../../crates/obsr-compat-qa/e2e" && pwd)
oracle=$seed/../../../crates/obsr-buildrecipe/oracle/concatconfigs.pl
image=$(sed -n 's/^leap = "\(.*\)"$/\1/p' "$qa/images.toml")
engine=${CONTAINER_ENGINE:-docker}
out=$(mktemp -d "$seed/.refresh-lock.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT

slfo=SUSE:SLFO:1.2
backports=openSUSE:Backports:SLE-16.0
leap=openSUSE:Leap:16.0
mkdir -- "$out/config"
for project in "$slfo" "$backports" "$leap"; do
    curl --disable --fail --silent --show-error --proto '=https' \
        "https://api.opensuse.org/public/source/$project/_config" \
        --output "$out/config/$project.conf"
    [[ -s "$out/config/$project.conf" ]]
done
printf '%s\n' "$leap/standard" build.opensuse.org https://download.opensuse.org/repositories \
    "$leap/standard" "$backports/standard" "$slfo/standard" > "$out/config/case"
perl "$oracle" "$out/config" > "$out/effective.prjconf"

# Expand the setup script in the container, not in the caller's shell.
# shellcheck disable=SC2016
"$engine" run --rm --platform linux/amd64 \
    -v "$seed:/seed:ro" -v "$qa/fixtures/base/keys:/keys:ro" -v "$out:/out:rw" \
    "$image" bash -euc '
        rpmkeys --import /keys/*.asc
        mkdir -p /tmp/repos /tmp/services
        zypp=(zypper --non-interactive --reposd-dir /tmp/repos --servicesd-dir /tmp/services)
        "${zypp[@]}" addrepo https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/x86_64/ leap
        "${zypp[@]}" refresh
        "${zypp[@]}" install --no-recommends \
            build cpio libsolv-tools perl-IO-Compress perl-libwww-perl perl-XML-Parser zstd
        rpm -q build libsolv-tools >&2
        exec perl -I /usr/lib/build /seed/refresh-lock.pl /out/effective.prjconf /out
    '

mv -- "$out/config/$slfo.conf" "$seed/slfo.prjconf"
mv -- "$out/config/$backports.conf" "$seed/backports.prjconf"
mv -- "$out/config/$leap.conf" "$seed/prjconf"
mv -- "$out/base.lock" "$out/sources.lock" "$seed/"
