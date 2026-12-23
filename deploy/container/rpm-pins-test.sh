#!/usr/bin/env bash
set -euo pipefail

fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cp -- "${BASH_SOURCE[0]%/*}/rpm-pins.sh" "$fixture/"
mkdir "$fixture/source-services" "$fixture/bin"

# The exported function handles requests. If a caller bypasses the function,
# fail rather than running the real curl.
cat > "$fixture/bin/curl" <<'EOF'
#!/usr/bin/env bash
printf 'bypassed curl mock\n' >> "$curl_log"
exit 97
EOF
chmod +x "$fixture/bin/curl"
export PATH="$fixture/bin:$PATH"
export LC_ALL=C

worker_repo=https://fixture-worker.opensuse.org/repositories/openSUSE:/Tools/16.1
source_base=https://fixture-services.opensuse.org/repositories/openSUSE:/Tools
source_repo=$source_base/16.0
bridge_repo=$source_base/16.1
lfs_repo=https://fixture-services.opensuse.org/repositories/openSUSE:/Backports:/SLE-16.1/standard
worker_version=20261221-bp161.1.1
source_version=20261221
source_release=bp160.1.1
source_nvr=$source_version-$source_release
source_rpm=build-$source_nvr.src.rpm

worker_key_url=$worker_repo/repodata/repomd.xml.key
worker_build_url=$worker_repo/noarch/build-$worker_version.noarch.rpm
worker_mkbaselibs_url=$worker_repo/noarch/build-mkbaselibs-$worker_version.noarch.rpm
source_key_url=$source_repo/repodata/repomd.xml.key
source_build_url=$source_repo/noarch/build-$source_nvr.noarch.rpm
source_mkbaselibs_url=$source_repo/noarch/build-mkbaselibs-$source_nvr.noarch.rpm
source_rpm_url=$source_repo/src/$source_rpm
bridge_key_url=$bridge_repo/repodata/repomd.xml.key
bridge_nvr=obs-scm-bridge-0.8.2-bp161.1.1
bridge_binary_url=$bridge_repo/noarch/$bridge_nvr.noarch.rpm
bridge_source_url=$bridge_repo/src/$bridge_nvr.src.rpm
lfs_key_url=$lfs_repo/repodata/repomd.xml.key
lfs_nvr=git-lfs-3.7.1-bp161.1.4
lfs_arm_url=$lfs_repo/aarch64/$lfs_nvr.aarch64.rpm
lfs_x86_url=$lfs_repo/x86_64/$lfs_nvr.x86_64.rpm
lfs_source_url=$lfs_repo/src/$lfs_nvr.src.rpm
worker_mirror_url=https://mirror.invalid/missing/build.rpm
source_mirror_url=https://mirror.invalid/changed/build.src.rpm

digest() {
  local sum
  sum=$(printf '%s\n' "$1" | sha256sum)
  printf '%s' "${sum%% *}"
}

key_digest=$(digest 'repository key')
worker_build_digest=$(digest 'worker build')
worker_mkbaselibs_digest=$(digest 'worker build-mkbaselibs')
source_build_digest=$(digest 'services build')
source_mkbaselibs_digest=$(digest 'services build-mkbaselibs')
source_digest=$(digest 'shared source RPM')
bridge_binary_digest=$(digest 'bridge binary')
bridge_source_digest=$(digest 'bridge source')
lfs_key_digest=$(digest 'backports repository key')
lfs_arm_digest=$(digest 'LFS arm64 binary')
lfs_x86_digest=$(digest 'LFS amd64 binary')
lfs_source_digest=$(digest 'LFS source')
changed_digest=$(digest 'changed source RPM')

write_worker() {
  local row continuation=" \\"
  {
    printf '%s\n' 'FROM bci-base AS worker-obs-build' "RUN set -eu;$continuation"
    printf '    repo=%s;%s\n' "$worker_repo" "$continuation"
    printf '    version=%s;%s\n' "$worker_version" "$continuation"
    cat <<'EOF'
    tmp=$(mktemp -d); \
    trap 'rm -rf "$tmp"' EXIT; \
    cd "$tmp"; \
    curl -fsSLo tools.key "$repo/repodata/repomd.xml.key"; \
    curl -fsSLo build.rpm "$repo/noarch/build-$version.noarch.rpm"; \
    curl -fsSLo build-mkbaselibs.rpm "$repo/noarch/build-mkbaselibs-$version.noarch.rpm"; \
    printf '%s\n' \
EOF
    for row; do
      printf "        '%s'%s\n" "$row" "$continuation"
    done
    cat <<'EOF'
        | sha256sum --check --strict; \
    rpmkeys --import tools.key; \
    rpmkeys --checksig --verbose build.rpm build-mkbaselibs.rpm
EOF
  } > "$fixture/Containerfile"
}

write_inventory() {
  printf '%s\n' "$@" > "$fixture/source-services/rpms.tsv"
}

worker_rows=(
  "$key_digest  tools.key"
  "$worker_build_digest  build.rpm"
  "$worker_mkbaselibs_digest  build-mkbaselibs.rpm"
)
header=$'package\tversion\trelease\tlicense\tbinary_sha256\tsource_rpm\tsource_sha256\tupstream\trepository\tarch'
inventory_row() {
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
    "$1" "$source_version" "$source_release" 'GPL-2.0-only OR GPL-3.0-only' \
    "$2" "$source_rpm" "$3" 'https://example.invalid/obs-build' tools-16.0 noarch
}
build_row=$(inventory_row build "$source_build_digest" "$source_digest")
mkbaselibs_row=$(inventory_row build-mkbaselibs "$source_mkbaselibs_digest" "$source_digest")
bridge_row=$(printf 'obs-scm-bridge\t0.8.2\tbp161.1.1\tGPL-2.0-or-later\t%s\t%s\t%s\t%s\ttools-16.1\tnoarch' \
  "$bridge_binary_digest" "$bridge_nvr.src.rpm" "$bridge_source_digest" 'https://example.invalid/obs-scm-bridge')

lfs_row() {
  printf 'git-lfs\t3.7.1\tbp161.1.4\tMIT\t%s\t%s\t%s\thttps://example.invalid/git-lfs\tbackports-16.1\t%s' \
    "$1" "$lfs_nvr.src.rpm" "$lfs_source_digest" "$2"
}
lfs_arm_row=$(lfs_row "$lfs_arm_digest" aarch64)
lfs_x86_row=$(lfs_row "$lfs_x86_digest" x86_64)

{
  printf 'repository\turl\tkey_sha256\tkey_fingerprint\n'
  printf '%s\t%s\t%s\t%s\n' \
    tools-16.0 "$source_repo" "$key_digest" FCADAFC81273B9E7F184F2B0826659A9013E5B65 \
    tools-16.1 "$bridge_repo" "$key_digest" FCADAFC81273B9E7F184F2B0826659A9013E5B65 \
    backports-16.1 "$lfs_repo" "$lfs_key_digest" BF3F9A67D3A2FF98A73F5E07488C583D287A0027
} > "$fixture/source-services/repositories.tsv"

curl() {
  local output='' format='' url body effective
  while (( $# )); do
    case $1 in
      --output) output=$2; shift 2 ;;
      --write-out) format=$2; shift 2 ;;
      --) shift; break ;;
      *) shift ;;
    esac
  done
  if [[ $# -ne 1 || -z $output || $format != '%{http_code} %{url_effective}' ]]; then
    printf 'invalid curl request\n' >> "$curl_log"
    return 97
  fi
  url=$1
  printf '%s\n' "$url" >> "$curl_log"
  effective=$url
  case $url in
    "$worker_key_url"|"$source_key_url"|"$bridge_key_url") body='repository key' ;;
    "$bridge_binary_url") body='bridge binary' ;;
    "$bridge_source_url") body='bridge source' ;;
    "$lfs_key_url") body='backports repository key' ;;
    "$lfs_arm_url") body='LFS arm64 binary' ;;
    "$lfs_x86_url") body='LFS amd64 binary' ;;
    "$lfs_source_url") body='LFS source' ;;
    "$worker_build_url")
      if [[ $curl_scenario == unavailable-and-changed ]]; then
        printf '404 %s' "$worker_mirror_url"
        return 22
      fi
      if [[ $curl_scenario == timeout ]]; then
        printf '000 %s' "$worker_mirror_url"
        return 28
      fi
      body='worker build'
      ;;
    "$worker_mkbaselibs_url") body='worker build-mkbaselibs' ;;
    "$source_build_url") body='services build' ;;
    "$source_mkbaselibs_url") body='services build-mkbaselibs' ;;
    "$source_rpm_url")
      if [[ $curl_scenario == unavailable-and-changed ]]; then
        body='changed source RPM'
        effective=$source_mirror_url
      else
        body='shared source RPM'
      fi
      ;;
    *)
      printf 'Unexpected URL in curl mock: %s\n' "$url" >&2
      return 97
      ;;
  esac
  printf '%s\n' "$body" > "$output"
  printf '200 %s' "$effective"
}

export curl_log="$fixture/curl.log" curl_scenario=valid
export worker_key_url worker_build_url worker_mkbaselibs_url
export source_key_url source_build_url source_mkbaselibs_url source_rpm_url
export bridge_key_url bridge_binary_url bridge_source_url
export lfs_key_url lfs_arm_url lfs_x86_url lfs_source_url
export worker_mirror_url source_mirror_url
export -f curl

fail() {
  printf '%s\n' "$1" >&2
  if [[ -s $fixture/error ]]; then
    cat "$fixture/error" >&2
  fi
  exit 1
}

assert_downloads() {
  # Keep duplicate requests in the comparison, including the shared source RPM.
  diff -u "$fixture/expected-urls" <(sort "$curl_log") ||
    fail "Unexpected downloads: $curl_scenario"
}

assert_annotation() {
  local line detail
  while IFS= read -r line; do
    [[ $line == '::error::'* ]] || continue
    for detail; do
      [[ $line == *"$detail"* ]] || continue 2
    done
    return 0
  done < "$fixture/error"
  fail "Missing error annotation containing: $*"
}

assert_rejected() {
  local mode=$1 name=$2
  : > "$curl_log"
  if bash "$fixture/rpm-pins.sh" "$mode" > "$fixture/output" 2> "$fixture/error" ||
    [[ ! -s $fixture/error || -s $curl_log ]] ||
    [[ $mode == list && -s $fixture/output ]]; then
    fail "Expected $mode to reject $name before downloading"
  fi
}

write_worker "${worker_rows[@]}"
write_inventory "$header" "$build_row" "$mkbaselibs_row" "$bridge_row" "$lfs_arm_row" "$lfs_x86_row"
{
  printf 'worker\t%s\t%s\n' \
    "$key_digest" "$worker_key_url" \
    "$worker_build_digest" "$worker_build_url" \
    "$worker_mkbaselibs_digest" "$worker_mkbaselibs_url"
  printf 'source-services\t%s\t%s\n' \
    "$key_digest" "$source_key_url" \
    "$source_build_digest" "$source_build_url" \
    "$source_mkbaselibs_digest" "$source_mkbaselibs_url" \
    "$source_digest" "$source_rpm_url" \
    "$key_digest" "$bridge_key_url" \
    "$bridge_binary_digest" "$bridge_binary_url" \
    "$bridge_source_digest" "$bridge_source_url" \
    "$lfs_key_digest" "$lfs_key_url" \
    "$lfs_arm_digest" "$lfs_arm_url" \
    "$lfs_x86_digest" "$lfs_x86_url" \
    "$lfs_source_digest" "$lfs_source_url"
} | sort > "$fixture/expected"
cut -f3 "$fixture/expected" | sort > "$fixture/expected-urls"

: > "$curl_log"
bash "$fixture/rpm-pins.sh" list > "$fixture/output" 2> "$fixture/error" ||
  fail 'Expected the valid inventory to list'
diff -u "$fixture/expected" <(sort "$fixture/output") || fail 'Unexpected pin inventory'
[[ ! -s $curl_log ]] || fail 'list must not download'

bash "$fixture/rpm-pins.sh" check > "$fixture/output" 2> "$fixture/error" ||
  fail 'Expected all valid pins to pass'
assert_downloads

curl_scenario=unavailable-and-changed
: > "$curl_log"
if bash "$fixture/rpm-pins.sh" check > "$fixture/output" 2> "$fixture/error"; then
  fail 'Expected simultaneous unavailable and changed pins to fail'
fi
assert_annotation worker "$worker_build_url" 404 "$worker_mirror_url"
assert_annotation source-services "$source_rpm_url" "$source_digest" "$changed_digest" "$source_mirror_url"
assert_downloads

curl_scenario='timeout'
: > "$curl_log"
if bash "$fixture/rpm-pins.sh" check > "$fixture/output" 2> "$fixture/error"; then
  fail 'Expected a curl timeout to fail'
fi
assert_annotation worker "$worker_build_url" 28 "$worker_mirror_url"
assert_downloads

write_inventory "$header" "$build_row" "$(inventory_row build-mkbaselibs "$source_mkbaselibs_digest" "$changed_digest")"
assert_rejected list 'conflicting digests for a shared source RPM'
assert_rejected check 'conflicting digests for a shared source RPM'
assert_annotation source-services conflicting "$source_rpm_url"

write_inventory "$header" "$build_row" "$mkbaselibs_row"
write_worker "${worker_rows[@]:0:2}"
assert_rejected list 'a worker download with no digest'
write_worker "${worker_rows[@]}" "$changed_digest  extra.rpm"
assert_rejected list 'an extra worker digest with no download'
write_worker "${worker_rows[@]:0:2}" 'not-a-digest  build-mkbaselibs.rpm'
assert_rejected list 'an invalid worker digest'
write_worker "${worker_rows[@]}"

: > "$fixture/source-services/rpms.tsv"
assert_rejected list 'a zero-byte inventory'
write_inventory "$header"
assert_rejected list 'an inventory with only a header'
write_inventory "${header/binary_sha256/checksum}" "$build_row"
assert_rejected list 'an invalid inventory header'
write_inventory "$header" "${build_row%$'\t'*}"
assert_rejected list 'a truncated inventory row'
write_inventory "$header" "${build_row/"$source_digest"/not-a-digest}"
assert_rejected list 'an invalid source digest'
write_inventory "$header" "${bridge_row/tools-16.1/unknown}"
assert_rejected list 'an unknown repository'
write_inventory "$header" "${lfs_arm_row%$'\t'*}"$'\t../aarch64'
assert_rejected list 'an invalid RPM architecture'

printf 'RPM pin fixtures passed.\n'
