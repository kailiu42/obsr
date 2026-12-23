#!/usr/bin/env bash
set -euo pipefail

inventory=$1
repository_inventory=$2
target_arch=$(rpm --eval '%{_arch}')
target=/target
share=$target/usr/share/obsr/source-services
licenses=$target/usr/share/licenses/obsr/source-services
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/rpmdb" "$work/keys" "$share/source"

zypper --non-interactive install --no-recommends --download-as-needed cpio curl findutils tar xz

fetch() {
  local url=$1 hash=$2 output=$3
  curl --disable --fail --silent --show-error --location --retry 2 \
    --proto '=https' --proto-redir '=https' "$url" --output "$output"
  printf '%s  %s\n' "$hash" "$output" | sha256sum --check --strict
}

check_signature() {
  local result key_id=${2: -8}
  result=$(LC_ALL=C rpmkeys --dbpath "$work/rpmdb" --checksig --verbose "$1")
  printf '%s\n' "$result"
  grep -Eiq "signature, key ID $key_id: OK$" <<< "$result"
}

printf 'repository\tkey_sha256\tkey_fingerprint\n' > "$share/repository.tsv"
install -m644 "$inventory" "$share/rpms.tsv"

declare -A urls=() key_hashes=() fingerprints=()
{
  read -r _header
  while IFS=$'\t' read -r repository url key_hash fingerprint; do
    urls[$repository]=$url
    key_hashes[$repository]=$key_hash
    fingerprints[$repository]=$fingerprint
  done
} < "$repository_inventory"

rpms=()
{
  read -r _header
  while IFS=$'\t' read -r package version release license binary_hash source source_hash _upstream repository arch; do
    [[ $arch == noarch || $arch == "$target_arch" ]] || continue
    repo=${urls[$repository]}
    key_hash=${key_hashes[$repository]}
    fingerprint=${fingerprints[$repository]}
    key=$work/keys/$repository.asc
    if [[ ! -f $key ]]; then
      fetch "$repo/repodata/repomd.xml.key" "$key_hash" "$key"
      rpmkeys --dbpath "$work/rpmdb" --import "$key"
      printf '%s\t%s\t%s\n' "$repo" "$key_hash" "$fingerprint" >> "$share/repository.tsv"
    fi
    rpm=$package-$version-$release.$arch.rpm
    binary=$work/$rpm
    fetch "$repo/$arch/$rpm" "$binary_hash" "$binary"
    check_signature "$binary" "$fingerprint"
    metadata=$(rpm --dbpath "$work/rpmdb" -qp \
      --qf '%{NAME}\t%{VERSION}\t%{RELEASE}\t%{ARCH}\t%{LICENSE}\t%{SOURCERPM}' "$binary")
    expected=$(printf '%s\t%s\t%s\t%s\t%s\t%s' "$package" "$version" "$release" "$arch" "$license" "$source")
    [[ $metadata == "$expected" ]]
    if [[ ! -f $share/source/$source ]]; then
      fetch "$repo/src/$source" "$source_hash" "$share/source/$source"
      check_signature "$share/source/$source" "$fingerprint"
    else
      printf '%s  %s\n' "$source_hash" "$share/source/$source" | sha256sum --check --strict
    fi
    # Extract notices from verified packages: BCI excludes documentation and
    # the bridge only ships its license in the corresponding source RPM.
    case $package in
      obs-service-verify_file)
        rpm2cpio "$binary" | cpio --quiet --extract --to-stdout \
          './usr/share/doc/packages/obs-service-verify_file/LICENSE.txt' > "$licenses/verify_file-MIT.txt"
        test -s "$licenses/verify_file-MIT.txt"
        ;;
      obs-scm-bridge)
        rpm2cpio "$share/source/$source" | cpio --quiet --extract --to-stdout "./$package-$version.tar.xz" \
          | tar -xJO "$package-$version/LICENSE" > "$licenses/obs-scm-bridge-GPL-2.0.txt"
        test -s "$licenses/obs-scm-bridge-GPL-2.0.txt"
        ;;
      git-lfs)
        rpm2cpio "$binary" | cpio --quiet --extract --to-stdout \
          './usr/share/licenses/git-lfs/LICENSE.md' > "$licenses/git-lfs-MIT.txt"
        test -s "$licenses/git-lfs-MIT.txt"
        ;;
    esac
    rpms+=("$binary")
  done
} < "$inventory"

rpmkeys --root "$target" --import "$work"/keys/*.asc
# Include undeclared program dependencies too, e.g. for .obscpio extraction
# and set_version's Python version-conversion support.
zypper --non-interactive --installroot "$target" install --no-recommends --download-as-needed \
  "${rpms[@]}" bash bzip2 ca-certificates-mozilla coreutils-single cpio diffutils findutils \
  git-core grep gzip libgcc_s1 perl-YAML-LibYAML python313-PyYAML python313-packaging sed tar unzip xz zstd
zypper --installroot "$target" clean --all
# The RPM posttransaction CA hook expects /proc/self/fd, unavailable in
# installroot during the build. Install the pinned BCI builder's public roots.
install -Dm644 /etc/ssl/ca-bundle.pem "$target/var/lib/ca-certificates/ca-bundle.pem"
printf '%s\n' 'obsr:x:10001:10001:OBSR:/nonexistent:/sbin/nologin' >> "$target/etc/passwd"
printf '%s\n' 'obsr:x:10001:' >> "$target/etc/group"
find "$target" -type f -perm /6000 -exec chmod a-s {} +
