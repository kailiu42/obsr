#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

annotate() {
  local message=$1
  message=${message//%/%25}
  message=${message//$'\r'/%0D}
  message=${message//$'\n'/%0A}
  printf '::error::%s\n' "$message" >&2
}

fail() {
  annotate "$1"
  exit 1
}

dir=${BASH_SOURCE[0]%/*}
mode=${1:-}
case "$mode:$#" in
  list:1|check:1) ;;
  *) fail 'Usage: rpm-pins.sh list | check' ;;
esac

repo_base_pattern='https://([a-z0-9-]+\.)*opensuse\.org/repositories/openSUSE:/Tools'
distribution_pattern='[0-9]+(\.[0-9]+)+'
repo_pattern="^$repo_base_pattern/$distribution_pattern$"
backports_pattern="^https://([a-z0-9-]+\.)*opensuse\.org/repositories/openSUSE:/Backports:/SLE-$distribution_pattern/standard$"
component='[A-Za-z0-9_+~^][A-Za-z0-9._+~^-]*'
digest='[0-9a-f]{64}'
declare -A hashes images
urls=()

add_pin() {
  local image=$1 hash=$2 url=$3
  [[ $hash =~ ^$digest$ ]] || fail "$image: invalid SHA-256 for $url"
  if [[ ${hashes[$url]+present} ]]; then
    [[ ${hashes[$url]} == "$hash" ]] ||
      fail "$image: conflicting SHA-256 pins for $url"
    return
  fi
  hashes[$url]=$hash
  images[$url]=$image
  urls+=("$url")
}

read_worker() {
  local line state=outside repo='' version='' name path
  local from='^[[:blank:]]*[Ff][Rr][Oo][Mm][[:blank:]]+'
  local trimmed='^[[:blank:]]*(.*[^[:blank:]])[[:blank:]]*$'
  # Match recipe text literally; never evaluate the shell fragments.
  # shellcheck disable=SC2016
  local download='^curl -fsSLo ([^[:blank:]]+) "\$repo/([^"]+)";$'
  local checksum="^'($digest)  ($component)'$"
  # shellcheck disable=SC2016
  local version_token='$version'
  local continuation=" \\"
  local -a downloads=()
  local -A paths=() checksums=()

  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line =~ $from ]]; then
      if [[ $line == 'FROM bci-base AS worker-obs-build' ]]; then
        [[ $state == outside ]] || fail 'worker: duplicate worker-obs-build stage in Containerfile'
        state=repo
      elif [[ $state == repo || $state == downloads || $state == checksums ]]; then
        fail 'worker: incomplete RPM pin block in Containerfile'
      fi
      continue
    fi

    case $state in outside|complete) continue ;; esac
    [[ $line =~ $trimmed ]] || continue
    line=${BASH_REMATCH[1]}
    if [[ $state == repo ]]; then
      [[ $line == repo=* ]] || continue
    fi
    [[ $line == *"$continuation" ]] || fail "worker: expected a continued pin line: $line"
    line=${line%"$continuation"}

    case $state in
      repo)
        repo=${line#repo=}
        repo=${repo%;}
        [[ $line == *';' && $repo =~ $repo_pattern ]] ||
          fail "worker: invalid openSUSE:Tools repository: $line"
        state=downloads
        ;;
      downloads)
        if [[ $line == version=* ]]; then
          [[ -z $version ]] || fail 'worker: duplicate version assignment'
          version=${line#version=}
          version=${version%;}
          [[ $line == *';' && $version =~ ^$component$ ]] ||
            fail "worker: invalid RPM version: $line"
        elif [[ $line =~ $download ]]; then
          name=${BASH_REMATCH[1]}
          path=${BASH_REMATCH[2]}
          [[ -n $version && $name =~ ^$component$ && ! ${paths[$name]+present} ]] ||
            fail "worker: invalid or duplicate download: $line"
          path=${path//"$version_token"/"$version"}
          [[ $path =~ ^(noarch/$component\.noarch\.rpm|repodata/repomd\.xml\.key)$ ]] ||
            fail "worker: unsupported download path: $path"
          paths[$name]=$path
          downloads+=("$name")
        else
          # shellcheck disable=SC2016
          case "$line" in
            'tmp=$(mktemp -d);'|'trap '\''rm -rf "$tmp"'\'' EXIT;'|'cd "$tmp";') ;;
            "printf '%s\\n'") state=checksums ;;
            *) fail "worker: unrecognized RPM pin line: $line" ;;
          esac
        fi
        ;;
      checksums)
        if [[ $line == '| sha256sum --check --strict;' ]]; then
          state=complete
        elif [[ $line =~ $checksum ]]; then
          name=${BASH_REMATCH[2]}
          [[ ${paths[$name]+present} && ! ${checksums[$name]+present} ]] ||
            fail "worker: unexpected or duplicate SHA-256 for $name"
          checksums[$name]=${BASH_REMATCH[1]}
        else
          fail "worker: invalid SHA-256 entry: $line"
        fi
        ;;
    esac
  done < "$dir/Containerfile"

  [[ $state == complete && ${#downloads[@]} -gt 0 ]] ||
    fail 'worker: missing or empty RPM pin block in Containerfile'
  for name in "${downloads[@]}"; do
    [[ ${checksums[$name]+present} ]] || fail "worker: missing SHA-256 for $name"
    add_pin worker "${checksums[$name]}" "$repo/${paths[$name]}"
  done
}

read_source_services() {
  local source_dir=$dir/source-services
  local line repo repository key_hash fingerprint package version release binary_hash source source_hash arch
  local header=$'package\tversion\trelease\tlicense\tbinary_sha256\tsource_rpm\tsource_sha256\tupstream\trepository\tarch'
  local field=$'([^\t\r]+)' tab=$'\t' row line_number=1
  local -A packages=() repositories=() key_hashes=()
  row="^$field$tab$field$tab$field$tab$field$"

  {
    IFS= read -r line || fail 'source-services: repositories.tsv is empty'
    [[ $line == $'repository\turl\tkey_sha256\tkey_fingerprint' ]] ||
      fail 'source-services: invalid repositories.tsv header'
    while IFS= read -r line || [[ -n $line ]]; do
      [[ $line =~ $row ]] || fail 'source-services: invalid repository row'
      repository=${BASH_REMATCH[1]}
      repo=${BASH_REMATCH[2]}
      key_hash=${BASH_REMATCH[3]}
      fingerprint=${BASH_REMATCH[4]}
      [[ $repository =~ ^$component$ && ! ${repositories[$repository]+present} &&
        $key_hash =~ ^$digest$ && $fingerprint =~ ^[A-F0-9]{40}$ ]] ||
        fail "source-services: invalid or duplicate repository pin: $repository"
      [[ $repo =~ $repo_pattern || $repo =~ $backports_pattern ]] ||
        fail "source-services: unsupported repository URL: $repo"
      repositories[$repository]=$repo
      key_hashes[$repository]=$key_hash
    done
  } < "$source_dir/repositories.tsv"

  row="^$field$tab$field$tab$field$tab$field$tab$field$tab$field$tab$field$tab$field$tab$field$tab$field$"
  {
    IFS= read -r line || fail 'source-services: rpms.tsv is empty'
    [[ $line == "$header" ]] || fail 'source-services: invalid rpms.tsv header'
    while IFS= read -r line || [[ -n $line ]]; do
      line_number=$((line_number + 1))
      [[ $line =~ $row ]] || fail "source-services: expected 10 nonempty fields at rpms.tsv:$line_number"
      package=${BASH_REMATCH[1]}
      version=${BASH_REMATCH[2]}
      release=${BASH_REMATCH[3]}
      binary_hash=${BASH_REMATCH[5]}
      source=${BASH_REMATCH[6]}
      source_hash=${BASH_REMATCH[7]}
      repository=${BASH_REMATCH[9]}
      arch=${BASH_REMATCH[10]}
      [[ $repository =~ ^$component$ && ${repositories[$repository]+present} ]] ||
        fail "source-services: unknown repository at rpms.tsv:$line_number"
      [[ $arch =~ ^(noarch|x86_64|aarch64)$ ]] ||
        fail "source-services: invalid architecture at rpms.tsv:$line_number"
      [[ $package =~ ^$component$ && $version =~ ^$component$ &&
        $release =~ ^$component$ && $source =~ ^$component\.src\.rpm$ ]] ||
        fail "source-services: invalid RPM name at rpms.tsv:$line_number"
      [[ ! ${packages[$package:$arch]+present} ]] ||
        fail "source-services: duplicate package $package ($arch) at rpms.tsv:$line_number"
      packages[$package:$arch]=1
      repo=${repositories[$repository]}
      add_pin source-services "${key_hashes[$repository]}" "$repo/repodata/repomd.xml.key"
      add_pin source-services "$binary_hash" "$repo/$arch/$package-$version-$release.$arch.rpm"
      add_pin source-services "$source_hash" "$repo/src/$source"
    done
  } < "$source_dir/rpms.tsv"
  (( line_number > 1 )) || fail 'source-services: rpms.tsv contains no RPM pins'
}

read_worker
read_source_services

if [[ $mode == list ]]; then
  for url in "${urls[@]}"; do
    printf '%s\t%s\t%s\n' "${images[$url]}" "${hashes[$url]}" "$url"
  done
  exit 0
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
status=0
for url in "${urls[@]}"; do
  label="${images[$url]}: ${url##*/} ($url)"
  expected=${hashes[$url]}
  : > "$work/download"
  rc=0
  response=$(curl --disable --fail --silent --show-error --location --retry 2 \
    --proto '=https' --proto-redir '=https' --connect-timeout 5 --max-time 20 \
    --retry-max-time 20 --output "$work/download" \
    --write-out '%{http_code} %{url_effective}' -- "$url") || rc=$?
  http=${response%% *}
  final_url=${response#* }
  if (( rc != 0 )) || [[ $http != 2[0-9][0-9] ]]; then
    annotate "$label: download failed (HTTP ${http:-000}, curl exit $rc; final URL: ${final_url:-unavailable})"
    status=1
    continue
  fi
  actual=$(sha256sum < "$work/download")
  actual=${actual%% *}
  if [[ $actual != "$expected" ]]; then
    annotate "$label: SHA-256 mismatch: expected $expected, actual $actual (final URL: $final_url)"
    status=1
  else
    printf '%s: SHA-256 OK\n' "$label"
  fi
done
exit "$status"
