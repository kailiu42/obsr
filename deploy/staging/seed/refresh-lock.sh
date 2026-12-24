#!/usr/bin/env bash
set -euo pipefail

seed=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
qa=$(cd -- "$seed/../../../crates/obsr-compat-qa/e2e" && pwd)
image=$(sed -n 's/^leap = "\(.*\)"$/\1/p' "$qa/images.toml")
engine=${CONTAINER_ENGINE:-docker}
out=$(mktemp -d "$seed/.refresh-lock.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT

curl --disable --fail --silent --show-error --proto '=https' \
    https://api.opensuse.org/public/build/openSUSE:Leap:16.0/standard/_buildconfig \
    --output "$out/prjconf"
[[ -s "$out/prjconf" ]]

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
            build cpio perl-IO-Compress perl-libwww-perl perl-XML-Parser zstd
        rpm -q build >&2
        exec perl -I /usr/lib/build /seed/refresh-lock.pl /out/prjconf /out
    '

mv -- "$out/base.lock" "$out/sources.lock" "$out/prjconf" "$seed/"
