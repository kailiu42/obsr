#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

: "${1:?usage: bash prepare.sh /path/to/buildtime-fixture-cache}"
fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
mkdir -p -- "$1"
cache=$(cd -- "$1" && pwd -P)
image=registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
repo=https://download.opensuse.org/distribution/leap/16.0/repo/oss
tmp=$(mktemp -d "$cache/.prepare.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT

verify() {
    printf '%s  %s\n' "$1" "$2" | sha256sum --check --status
}

rpms=()
while read -r digest name _epoch version release arch; do
    rpm=$name-$version-$release.$arch.rpm
    if ! verify "$digest" "$cache/$rpm" 2>/dev/null; then
        curl --fail --location --silent --show-error --retry 2 --max-time 120 \
            "$repo/$arch/$rpm" --output "$tmp/$rpm"
        if ! verify "$digest" "$tmp/$rpm"; then
            printf 'Bad digest for %s\n' "$rpm" >&2
            exit 1
        fi
        mv -f -- "$tmp/$rpm" "$cache/$rpm"
    fi
    rpms+=("/rpms/$rpm")
done < "$fixture_dir/rpms.lock"
docker run --rm --pull=never --network none --read-only \
    --volume "$cache:/rpms:ro,Z" --entrypoint /usr/bin/rpmkeys "$image" \
    --checksig "${rpms[@]}"

mkdir -m 0755 "$tmp/fixture-1.2"
mkdir -m 0755 "$tmp/fixture-1.2/module"
install -m 0755 "$fixture_dir/payload" "$tmp/fixture-1.2/module/payload"
touch -h -d @1700000000 "$tmp/fixture-1.2/module/payload" \
    "$tmp/fixture-1.2/module" "$tmp/fixture-1.2"
(
    cd "$tmp"
    printf '%s\n' fixture-1.2 fixture-1.2/module fixture-1.2/module/payload |
        cpio --quiet -o -H newc --reproducible --owner=0:0
) > "$tmp/fixture-1.2.obscpio"

for fmt in zst xz gz; do
    sources="$cache/$fmt"
    mkdir -p "$sources"
    cp -- "$tmp/fixture-1.2.obscpio" "$sources/"
    printf 'name: fixture\nversion: 1.2\nmtime: 1700000000\n' > "$sources/fixture.obsinfo"
    tar_args='' top=fixture-1.2 member=module/payload
    case "$fmt" in
        xz) tar_args='<param name="subdir">module</param>'; member=payload ;;
        gz) tar_args='<param name="obsinfo">fixture.obsinfo</param><param name="filename">fixture</param><param name="versionprefix">9</param>'; top=fixture ;;
    esac
    cat > "$sources/_service" <<EOF
<services>
  <service name="obs_scm" mode="manual"/>
  <service name="tar" mode="buildtime">$tar_args</service>
  <service name="recompress" mode="buildtime">
    <param name="file">*.tar</param>
    <param name="compression">$fmt</param>
  </service>
</services>
EOF
    sed -e "s|@TOP@|$top|g" -e "s|@FORMAT@|$fmt|g" -e "s|@MEMBER@|$member|g" \
        "$fixture_dir/fixture.spec.in" > "$sources/fixture.spec"
done
printf 'OBSR_BUILDTIME_FIXTURE=%q\n' "$cache"
