#!/usr/bin/env bash
set -euo pipefail

fail() {
  printf '::error::%s\n' "$*" >&2
  exit 1
}

containerfile="${BASH_SOURCE[0]%/*}/Containerfile"
mode=${1:-}
case "$mode:$#" in
  labels:1|refresh:1) ;;
  freshness:2)
    [[ $2 =~ ^[1-9][0-9]{0,5}$ ]] || fail 'Expected a positive number of days.'
    ;;
  *) fail 'Usage: bci-pins.sh labels | freshness <days> | refresh' ;;
esac

from='^[[:blank:]]*[Ff][Rr][Oo][Mm][[:blank:]]+'
pin='^FROM (registry\.suse\.com/bci/bci-(base|micro):([[:alnum:]_][[:alnum:]_.-]{0,127}))@(sha256:[0-9a-f]{64}) AS (bci-base|micro)$'
declare -A refs digests tags pin_lines
line_number=0
while IFS= read -r line || [[ -n $line ]]; do
  line_number=$((line_number + 1))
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
  pin_lines[$kind]=$line_number
done < "$containerfile"

[[ ${refs[base]+present} && ${refs[micro]+present} ]] ||
  fail 'Expected both bci-base and bci-micro FROM pins.'
[[ ${tags[base]} == "${tags[micro]}" ]] || fail 'BCI tags must match.'

if [[ $mode == labels ]]; then
  printf 'org.opencontainers.image.base.name=%s\norg.opencontainers.image.base.digest=%s\n' \
    "${refs[micro]}" "${digests[micro]}"
  exit 0
fi

current_index_digest() {
  local ref=$1 manifest
  manifest=$(docker buildx imagetools inspect --format '{{json .Manifest}}' "$ref") ||
    fail "Could not inspect $ref."
  jq -ser 'select(length == 1) | .[0] | select(.manifests | type == "array") |
    .digest | strings | select(test("\\Asha256:[a-f0-9]{64}\\z"))' <<< "$manifest" ||
    fail "Expected an image index for $ref."
}

if [[ $mode == refresh ]]; then
  edits=()
  for kind in base micro; do
    current=$(current_index_digest "${refs[$kind]}") || exit 1
    pinned=${digests[$kind]}
    if [[ $current != "$pinned" ]]; then
      edits+=(-e "${pin_lines[$kind]}s/@$pinned /@$current /")
    fi
  done
  if ((${#edits[@]})); then
    sed -i "${edits[@]}" -- "$containerfile" || fail "Could not update $containerfile."
  fi
  exit 0
fi

image_labels() {
  local repository=$1 image=$2 index=$3 child config
  child=$(jq -er '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest]
    | select(length == 1) | .[0] | select(test("^sha256:[a-f0-9]{64}$"))
  ' <<< "$index") || fail "Expected one linux/amd64 manifest in $image."
  config=$(docker buildx imagetools inspect --format '{{json .Image}}' "$repository@$child") ||
    fail "Could not inspect linux/amd64 image for $image."
  jq -ec '.config.Labels | select(type == "object")' <<< "$config" ||
    fail "Missing linux/amd64 image labels for $image."
}

creation_time() {
  local labels=$1 key=$2 image=$3 created timestamp
  if ! created=$(jq -er --arg key "$key" '
      .[$key] | strings |
      select(test("\\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]+)?Z\\z"))
    ' <<< "$labels") ||
    ! timestamp=$(date -u -d "$created" "$time_format") ||
    [[ $timestamp < 1970-01-01T00:00:00.000000001Z ]]; then
    fail "Invalid linux/amd64 creation time label $key for $image."
  fi
  printf '%s\n' "$timestamp"
}

# UTC timestamps with fixed-width fractional seconds sort chronologically.
export LC_ALL=C
time_format='+%Y-%m-%dT%H:%M:%S.%NZ'
now=$(date -u "$time_format") || fail 'Could not read the current time.'
cutoff=$(date -u -d "$now $2 days ago" "$time_format") || fail 'Could not calculate the freshness cutoff.'
status=0
for kind in base micro; do
  ref=${refs[$kind]}
  pinned=${digests[$kind]}
  current=$(current_index_digest "$ref") || exit 1
  printf '%s: pinned=%s current=%s\n' "$ref" "$pinned" "$current"
  [[ $current != "$pinned" ]] || continue

  repository=${ref%:*}
  listing=$(skopeo list-tags "docker://$repository") || fail "Could not list tags for $repository."
  versions=$(jq -r --arg prefix "${tags[$kind]}-" '
    .Tags | if type == "array" then .[] else error("expected a Tags array") end |
    select(startswith($prefix) and (ltrimstr($prefix) | test("\\A[0-9]+([.][0-9]+)*\\z")))
  ' <<< "$listing" | sort -V) || fail "Could not parse version tags for $repository."
  pinned_image="$repository@$pinned"
  pinned_index=$(docker buildx imagetools inspect --raw "$pinned_image") ||
    fail "Could not inspect $pinned_image."
  label_prefix="com.suse.bci.$kind"
  labels=$(image_labels "$repository" "$pinned_image" "$pinned_index") || exit 1
  version=$(jq -er --arg key "$label_prefix.version" '.[$key] | strings | select(length > 0)' <<< "$labels") ||
    fail "Missing linux/amd64 version label $label_prefix.version for $pinned_image."
  pinned_time=$(creation_time "$labels" "$label_prefix.created" "$pinned_image") || exit 1

  next=
  previous=
  while IFS= read -r candidate; do
    if [[ $previous == "$version" ]]; then
      next=$candidate
      break
    fi
    previous=$candidate
  done <<< "$versions"
  [[ -n $next ]] ||
    fail "No successor tag for linux/amd64 pinned version $(printf '%q' "$version") in $repository (pin $pinned, current $current)."

  successor_image="$repository:$next"
  successor_index=$(docker buildx imagetools inspect --raw "$successor_image") ||
    fail "Could not inspect $successor_image."
  labels=$(image_labels "$repository" "$successor_image" "$successor_index") || exit 1
  created=$(creation_time "$labels" "$label_prefix.created" "$successor_image") || exit 1
  if [[ $created < "$pinned_time" || $created == "$pinned_time" || $created > "$now" ]]; then
    fail "Untrustworthy linux/amd64 creation time $created for $successor_image: expected a build after $pinned_time and no later than $now."
  fi
  if [[ $created < "$cutoff" ]]; then
    printf '::error::%s linux/amd64: pin %s is behind current index %s; first newer version %s was built %s (more than %s days ago).\n' \
      "$ref" "$pinned" "$current" "$next" "$created" "$2" >&2
    status=1
  fi
done
exit "$status"
