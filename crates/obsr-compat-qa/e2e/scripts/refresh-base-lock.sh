#!/usr/bin/env bash
set -euo pipefail

base=$(cd "$(dirname "$0")/../fixtures/base" && pwd)
engine=${CONTAINER_ENGINE:-docker}
image=registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 777 "$tmp"

"$engine" run --rm -v "$tmp:/out" -v "$base/keys:/keys:ro" "$image" sh -ec '
  mkdir -p /target
  rpm --root /target --initdb
  for key in /keys/*.asc; do rpm --root /target --import "$key"; done
  zypper --root /target -n ar -f https://download.opensuse.org/distribution/leap/16.0/repo/oss/ oss
  zypper --root /target -n --gpg-auto-import-keys refresh
  zypper --root /target -n install --download-only --no-recommends \
    rpm-build bash coreutils gzip make sed grep gawk tar xz diffutils findutils patch which perl-base hostname \
    kernel-obs-build e2fsprogs libext2fs2 libcom_err2 libz1
  {
    printf "# NEVRA\trepository path\tsha256\n"
    for file in /target/var/cache/zypp/packages/oss/*/*.rpm; do
      rpmkeys --root /target --checksig "$file" >&2
      nevra=$(rpm -qp --qf "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}" "$file")
      arch=${nevra##*.}
      sum=$(sha256sum "$file")
      printf "%s\t%s/%s.rpm\t%s\n" "$nevra" "$arch" "$nevra" "${sum%% *}"
    done | LC_ALL=C sort
  } > /out/rpms.lock
'
cp "$tmp/rpms.lock" "$base/rpms.lock"
