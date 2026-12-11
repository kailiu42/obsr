#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

containerfile="${BASH_SOURCE[0]%/*}/Containerfile"
mode=${1:-}
case "$mode:$#" in
  labels:1) ;;
  freshness:2)
    [[ $2 =~ ^[1-9][0-9]{0,5}$ ]] || fail 'Expected a positive number of days.'
    ;;
  *) fail 'Usage: bci-pins.sh labels | freshness <days>' ;;
esac

from='^[[:blank:]]*[Ff][Rr][Oo][Mm][[:blank:]]+'
pin='^FROM (registry\.suse\.com/bci/bci-(base|micro):([[:alnum:]_][[:alnum:]_.-]{0,127}))@(sha256:[0-9a-f]{64}) AS (bci-base|micro)$'
declare -A refs digests tags
while IFS= read -r line || [[ -n $line ]]; do
  [[ $line =~ $from && ${line,,} == *registry.suse.com/* ]] || continue
  [[ $line =~ $pin ]] || fail 'Expected a literal SUSE BCI FROM pin with a SHA-256 digest.'
  kind=${BASH_REMATCH[2]}
  case "$kind:${BASH_REMATCH[5]}" in
    base:bci-base|micro:micro) ;;
    *) fail "Unexpected stage for bci-$kind." ;;
  esac
  [[ ! ${refs[$kind]+present} ]] || fail "Duplicate bci-$kind FROM pin."
  refs[$kind]=${BASH_REMATCH[1]}
  tags[$kind]=${BASH_REMATCH[3]}
  digests[$kind]=${BASH_REMATCH[4]}
done < "$containerfile"

[[ ${refs[base]+present} && ${refs[micro]+present} ]] ||
  fail 'Expected both bci-base and bci-micro FROM pins.'
[[ ${tags[base]} == "${tags[micro]}" ]] || fail 'BCI tags must match.'

if [[ $mode == labels ]]; then
  printf 'org.opencontainers.image.base.name=%s\norg.opencontainers.image.base.digest=%s\n' \
    "${refs[micro]}" "${digests[micro]}"
  exit 0
fi

cutoff=$(date -u -d "$2 days ago" +%s)
status=0
for kind in base micro; do
  ref=${refs[$kind]}
  pinned=${digests[$kind]}
  manifest=$(docker buildx imagetools inspect --format '{{json .Manifest}}' "$ref")
  current=$(jq -er 'select(.manifests | type == "array") |
    .digest | select(test("^sha256:[a-f0-9]{64}$"))' <<< "$manifest") ||
    fail "Expected an image index for $ref."
  printf '%s: pinned=%s current=%s\n' "$ref" "$pinned" "$current"
  [[ $current != "$pinned" ]] || continue

  index=$(docker buildx imagetools inspect --raw "$ref@$current")
  for arch in amd64 arm64; do
    child=$(jq -er --arg arch "$arch" '
      [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch) | .digest]
      | select(length == 1) | .[0] | select(test("^sha256:[a-f0-9]{64}$"))
    ' <<< "$index") || fail "Expected one linux/$arch manifest in $ref@$current."
    config=$(docker buildx imagetools inspect --format '{{json .Image}}' "$ref@$child")
    created=$(jq -er '.created | select(type == "string" and length > 0)' <<< "$config") ||
      fail "Missing linux/$arch creation time for $ref@$current."
    timestamp=$(date -u -d "$created" +%s)
    if (( timestamp < cutoff )); then
      printf '::error::%s linux/%s: pin %s is behind current index %s, whose image was built %s (more than %s days ago).\n' \
        "$ref" "$arch" "$pinned" "$current" "$created" "$2" >&2
      status=1
    fi
  done
done
exit "$status"
