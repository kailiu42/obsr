#!/usr/bin/env bash
set -euo pipefail

inventory=$1
repo=https://downloadcontent.opensuse.org/repositories/openSUSE:/Tools/16.0
# openSUSE:Tools OBS Project: FCAD AFC8 1273 B9E7 F184 F2B0 8266 59A9 013E 5B65
key_sha256=cd995054b1ae0e9662b61ad41b7bb926d48e72a5acf38812160351f5606b5c23
target=/target
share=$target/usr/share/obsr/source-services
licenses=$target/usr/share/licenses/obsr/source-services
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/rpmdb" "$share/source"

zypper --non-interactive install --no-recommends --download-as-needed cpio curl findutils

fetch() {
  local path=$1 hash=$2 output=$3
  curl --disable --fail --silent --show-error --location --retry 2 \
    --proto '=https' --proto-redir '=https' "$repo/$path" --output "$output"
  printf '%s  %s\n' "$hash" "$output" | sha256sum --check --strict
}

check_signature() {
  local result
  result=$(LC_ALL=C rpmkeys --dbpath "$work/rpmdb" --checksig --verbose "$1")
  printf '%s\n' "$result"
  grep -Eiq 'signature, key ID 013e5b65: OK$' <<< "$result"
}

fetch repodata/repomd.xml.key "$key_sha256" "$work/tools.key"
rpmkeys --dbpath "$work/rpmdb" --import "$work/tools.key"
printf 'repository\tkey_sha256\tkey_fingerprint\n%s\t%s\t%s\n' \
  "$repo" "$key_sha256" FCADAFC81273B9E7F184F2B0826659A9013E5B65 > "$share/repository.tsv"
install -m644 "$inventory" "$share/rpms.tsv"

rpms=()
{
  read -r _header
  while IFS=$'\t' read -r package version release license binary_hash source source_hash _upstream; do
    rpm=$package-$version-$release.noarch.rpm
    binary=$work/$rpm
    fetch "noarch/$rpm" "$binary_hash" "$binary"
    check_signature "$binary"
    metadata=$(rpm --dbpath "$work/rpmdb" -qp \
      --qf '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{LICENSE}\t%{SOURCERPM}' "$binary")
    expected=$(printf '%s\t%s\t%s\tnoarch\t%s\t%s' "$package" "$version" "$release" "$license" "$source")
    [[ $metadata == "$expected" ]]
    if [[ ! -f $share/source/$source ]]; then
      fetch "src/$source" "$source_hash" "$share/source/$source"
      check_signature "$share/source/$source"
    else
      printf '%s  %s\n' "$source_hash" "$share/source/$source" | sha256sum --check --strict
    fi
    if [[ $package == obs-service-verify_file ]]; then
      # BCI excludes RPM documentation from installroot; extract this notice
      # directly from the already verified package.
      rpm2cpio "$binary" | cpio --quiet --extract --to-stdout \
        './usr/share/doc/packages/obs-service-verify_file/LICENSE.txt' > "$licenses/verify_file-MIT.txt"
      test -s "$licenses/verify_file-MIT.txt"
    fi
    rpms+=("$binary")
  done
} < "$inventory"

rpmkeys --root "$target" --import "$work/tools.key"
# Include undeclared program dependencies too, e.g. for .obscpio extraction
# and set_version's Python version-conversion support.
zypper --non-interactive --installroot "$target" install --no-recommends --download-as-needed \
  "${rpms[@]}" bash bzip2 ca-certificates-mozilla coreutils-single cpio diffutils findutils \
  git-core grep gzip perl-YAML-LibYAML python313-packaging sed tar unzip xz zstd
zypper --installroot "$target" clean --all
# The RPM posttransaction CA hook expects /proc/self/fd, unavailable in
# installroot during the build. Install the pinned BCI builder's public roots.
install -Dm644 /etc/ssl/ca-bundle.pem "$target/var/lib/ca-certificates/ca-bundle.pem"
printf '%s\n' 'obsr:x:10001:10001:OBSR:/nonexistent:/sbin/nologin' >> "$target/etc/passwd"
printf '%s\n' 'obsr:x:10001:' >> "$target/etc/group"
find "$target" -type f -perm /6000 -exec chmod a-s {} +
