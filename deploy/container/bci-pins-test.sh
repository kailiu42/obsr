#!/usr/bin/env bash
set -euo pipefail

fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
cp -- "${BASH_SOURCE[0]%/*}/bci-pins.sh" "$fixture/"
printf -v base_digest '%064d' 1
printf -v micro_digest '%064d' 2
base="FROM registry.suse.com/bci/bci-base:16.1@sha256:$base_digest AS bci-base"
micro="FROM registry.suse.com/bci/bci-micro:16.1@sha256:$micro_digest AS micro"

write_fixture() {
  printf '%s\n' "$@" > "$fixture/Containerfile"
}

assert_pin_rejected() {
  local name=$1 output
  shift
  write_fixture "$@"
  if output=$(bash "$fixture/bci-pins.sh" labels 2>"$fixture/error") ||
    [[ -n $output ]] || ! grep -q '^::error::' "$fixture/error"; then
    printf 'Expected rejection without labels: %s\n' "$name" >&2
    exit 1
  fi
}

write_fixture "$micro" "$base" 'FROM bci-base AS builder'
expected=$(printf 'org.opencontainers.image.base.name=registry.suse.com/bci/bci-micro:16.1\norg.opencontainers.image.base.digest=sha256:%s' "$micro_digest")
actual=$(bash "$fixture/bci-pins.sh" labels)
if [[ $actual != "$expected" ]]; then
  printf 'Unexpected labels:\n%s\n' "$actual" >&2
  exit 1
fi

assert_pin_rejected 'missing pin' "$base"
assert_pin_rejected 'duplicate pin' "$base" "$micro" "$base"
assert_pin_rejected 'mismatched tags' "$base" "${micro/:16.1@/:16.2@}"
assert_pin_rejected 'malformed digest' "$base" "${micro/"$micro_digest"/not-a-digest}"
assert_pin_rejected 'extra SUSE FROM' "$base" "$micro" 'FROM registry.suse.com/bci/bci-init:16.1 AS extra'
printf 'BCI pin fixtures: 6 passed.\n'

# Freeze only the clock; cutoff and timestamp parsing still use GNU date.
date() {
  if [[ $# == 2 && $1 == -u && $2 == '+%Y-%m-%dT%H:%M:%S.%NZ' ]]; then
    printf '%s\n' '2026-01-29T00:00:00.123456789Z'
  else
    command date "$@"
  fi
}

mock_index() {
  printf '{'
  if [[ -n ${2:-} ]]; then
    printf '"digest":"sha256:%s",' "$2"
  fi
  printf '"manifests":[{"platform":{"os":"linux","architecture":"amd64"},"digest":"sha256:%064d"}' "$1"
  if [[ ${3:-} == multiarch ]]; then
    # No config fixture exists for this child; freshness must ignore it.
    printf ',{"platform":{"os":"linux","architecture":"arm64"},"digest":"sha256:%064d"}' 7
  fi
  printf ']}\n'
}

mock_config() {
  local kind=$1 version=$2 created=$3 separator=
  printf '{"created":"1970-01-01T00:00:00Z","config":{"Labels":{'
  if [[ -n $version ]]; then
    printf '"com.suse.bci.%s.version":"%s"' "$kind" "$version"
    separator=,
  fi
  if [[ -n $created ]]; then
    printf '%s"com.suse.bci.%s.created":"%s"' "$separator" "$kind" "$created"
  fi
  printf '}}}\n'
}

docker() {
  if [[ ${*: -1} == "$docker_failure" ]]; then
    printf 'Registry inspect failed.\n' >&2
    return 2
  fi
  case "$*" in
    "buildx imagetools inspect --format {{json .Manifest}} $base_ref")
      if [[ $registry_base_digest == "$base_digest" ]]; then
        mock_index 6 "$registry_base_digest"
      else
        mock_index 4 "$registry_base_digest"
      fi
      ;;
    "buildx imagetools inspect --format {{json .Manifest}} $micro_ref")
      if [[ $registry_micro_digest == "$micro_digest" ]]; then
        mock_index 12 "$registry_micro_digest"
      else
        mock_index 14 "$registry_micro_digest"
      fi
      ;;
    "buildx imagetools inspect --raw $base_repo@sha256:$base_digest") mock_index 6 '' multiarch ;;
    "buildx imagetools inspect --raw $base_repo:16.1-19.10") mock_index 8 '' multiarch ;;
    "buildx imagetools inspect --raw $base_repo:16.1-19.11") mock_index 10 ;;
    "buildx imagetools inspect --raw $base_repo:16.1-19.20") mock_index 4 ;;
    "buildx imagetools inspect --raw $micro_repo@sha256:$micro_digest") mock_index 12 ;;
    "buildx imagetools inspect --raw $micro_repo:16.1-21.5") mock_index 14 ;;
    "buildx imagetools inspect --format {{json .Image}} $base_repo@sha256:$latest_amd64")
      mock_config base 16.1-19.20 2026-01-28T18:00:00Z
      ;;
    "buildx imagetools inspect --format {{json .Image}} $base_repo@sha256:$pinned_amd64")
      mock_config base "$pinned_version" "$pinned_created"
      ;;
    "buildx imagetools inspect --format {{json .Image}} $base_repo@sha256:$next_amd64")
      mock_config base 16.1-19.10 "$amd64_created"
      ;;
    "buildx imagetools inspect --format {{json .Image}} $base_repo@sha256:$later_amd64")
      mock_config base 16.1-19.11 2026-01-27T00:00:00Z
      ;;
    "buildx imagetools inspect --format {{json .Image}} $micro_repo@sha256:$micro_pinned_amd64")
      mock_config micro 16.1-21.1 2025-12-01T00:00:00Z
      ;;
    "buildx imagetools inspect --format {{json .Image}} $micro_repo@sha256:$micro_next_amd64")
      mock_config micro 16.1-21.5 2026-01-28T00:00:00Z
      ;;
    *) printf 'Unexpected Docker command: %s\n' "$*" >&2; return 2 ;;
  esac
}

skopeo() {
  printf '%s\n' "$*" >> "$list_log"
  case "$*" in
    "list-tags docker://$base_repo")
      [[ $skopeo_failure == 0 ]] || return 2
      printf '%s\n' "$base_tags"
      ;;
    "list-tags docker://$micro_repo")
      printf '%s\n' '{"Tags":["16.1-21.5","16.1-21.1","16.1"]}'
      ;;
    *) printf 'Unexpected skopeo command: %s\n' "$*" >&2; return 2 ;;
  esac
}

base_repo=registry.suse.com/bci/bci-base
micro_repo=registry.suse.com/bci/bci-micro
base_ref=$base_repo:16.1
micro_ref=$micro_repo:16.1
printf -v registry_base_digest '%064d' 3
printf -v latest_amd64 '%064d' 4
printf -v pinned_amd64 '%064d' 6
printf -v next_amd64 '%064d' 8
printf -v micro_current_digest '%064d' 9
printf -v later_amd64 '%064d' 10
printf -v micro_pinned_amd64 '%064d' 12
printf -v micro_next_amd64 '%064d' 14
export base_repo micro_repo base_ref micro_ref base_digest micro_digest registry_base_digest
export latest_amd64 pinned_amd64 next_amd64 later_amd64 micro_pinned_amd64 micro_next_amd64
export registry_micro_digest=$micro_digest
export pinned_version=16.1-19.9 pinned_created=2025-12-01T00:00:00Z
export amd64_created=2026-01-26T00:00:00Z
export base_tags='{"Tags":["16.1-19.20","16.1-19.9.sig","16_1-19.10","16.1-19.11","16.1","16x1-19.10","16.1-19.9","16.1-19.10"]}'
export docker_failure='' skopeo_failure=0 list_log=$fixture/list-tags
export -f date mock_index mock_config docker skopeo

freshness_count=0
assert_freshness() {
  local name=$1 status=0 output part
  shift
  : > "$list_log"
  output=$(bash "$fixture/bci-pins.sh" freshness 14 2>"$fixture/error") || status=$?
  error=$(<"$fixture/error")
  if [[ $# == 0 ]]; then
    if [[ $status == 0 && ! -s $fixture/error &&
      $output == *"$base_ref: pinned=sha256:$base_digest current=sha256:$registry_base_digest"* &&
      $output == *"$micro_ref: pinned=sha256:$micro_digest current=sha256:$registry_micro_digest"* ]]; then
      freshness_count=$((freshness_count + 1))
      return
    fi
  elif [[ $status == 1 && $error == *'::error::'* ]]; then
    for part; do
      [[ $error == *"$part"* ]] || break
      shift
    done
    if [[ $# == 0 ]]; then
      freshness_count=$((freshness_count + 1))
      return
    fi
  fi
  printf 'Unexpected freshness result: %s (exit %s)\n%s\n%s\n' "$name" "$status" "$output" "$error" >&2
  exit 1
}

assert_listed() {
  local actual
  actual=$(<"$list_log")
  if [[ $actual == "$1" ]]; then
    return
  fi
  printf 'Unexpected tag listing calls:\n%s\n' "$actual" >&2
  exit 1
}

assert_overdue() {
  local version=$1 created=$2 expected
  expected="::error::$base_ref linux/amd64: pin sha256:$base_digest is behind current index sha256:$registry_base_digest;"
  expected+=" first newer version $version was built $created (more than 14 days ago)."
  assert_freshness "amd64 overdue (first newer version $version)" "$expected"
  if [[ $error != "$expected" ]]; then
    printf 'Expected exactly one freshness error:\n%s\n' "$error" >&2
    exit 1
  fi
}

write_fixture "$base" "$micro"
registry_base_digest=$base_digest assert_freshness 'both pins match the current index'
assert_listed ''

assert_freshness 'first newer versions are fresh even though the pin is old'
assert_listed "list-tags docker://$base_repo"
registry_micro_digest=$micro_current_digest assert_freshness 'both repositories have fresh successors'
printf -v both_listed 'list-tags docker://%s\nlist-tags docker://%s' "$base_repo" "$micro_repo"
assert_listed "$both_listed"

cutoff=2026-01-15T00:00:00.123456789Z
before_cutoff=2026-01-15T00:00:00.123456788Z
amd64_created=$cutoff assert_freshness 'the amd64 successor is exactly 14 days old'
amd64_created=$before_cutoff assert_overdue 16.1-19.10 "$before_cutoff"

pinned_version='' assert_freshness 'missing pin version label' \
  'Missing linux/amd64 version label' "$base_repo"
pinned_version=16.1-19.8 assert_freshness 'pin version absent from tags' \
  'No successor tag for linux/amd64 pinned version 16.1-19.8' "$base_repo"
base_tags='{"Tags":["16.1-19.9","16_1-19.10","16x1-19.10","16.1-19.10.sig"]}' \
  assert_freshness 'only nonliteral or suffixed successor tags' \
    'No successor tag for linux/amd64 pinned version 16.1-19.9' "$base_repo"

pinned_created='' assert_freshness 'missing pin creation label' \
  'Invalid linux/amd64 creation time label' "$base_repo"
for invalid in '' 'not a timestamp' 2026-02-30T00:00:00Z 2026-01-28T00:00:00+00:00 1970-01-01T00:00:00Z; do
  amd64_created=$invalid assert_freshness "invalid amd64 successor creation label: ${invalid:-missing}" \
    'Invalid linux/amd64 creation time label' "$base_repo"
done
pinned_created=1970-01-01T00:00:00Z assert_freshness 'epoch pin creation label' \
  'Invalid linux/amd64 creation time label' "$base_repo"
for untrustworthy in 2025-11-30T00:00:00Z "$pinned_created" 2026-01-29T00:00:00.123456790Z; do
  amd64_created=$untrustworthy assert_freshness "untrustworthy successor creation time: $untrustworthy" \
    'Untrustworthy linux/amd64 creation time' "$base_repo"
done

for ref in "$base_ref" "$base_repo@sha256:$base_digest" "$base_repo:16.1-19.10" "$base_repo@sha256:$next_amd64"; do
  docker_failure=$ref assert_freshness "cannot inspect $ref" 'Could not inspect' "$base_repo"
done
skopeo_failure=1 assert_freshness 'cannot list tags' 'Could not list tags' "$base_repo"
base_tags='not JSON' assert_freshness 'malformed tag list JSON' 'Could not parse version tags' "$base_repo"
base_tags='{"Tags":"16.1-19.9"}' assert_freshness 'tag list is not an array' 'Could not parse version tags' "$base_repo"

printf 'BCI freshness fixtures: %s passed.\n' "$freshness_count"

refresh_count=0
assert_refresh() {
  local name=$1 expected_error=$2 status=0 error
  shift 2
  bash "$fixture/bci-pins.sh" refresh 2>"$fixture/error" || status=$?
  error=$(<"$fixture/error")
  if [[ -z $expected_error && $status == 0 && -z $error ||
    -n $expected_error && $status == 1 && $error == *"::error::$expected_error"* ]] &&
    diff -u <(printf '%s\n' "$@") "$fixture/Containerfile"; then
    refresh_count=$((refresh_count + 1))
    return
  fi
  printf 'Unexpected refresh result: %s (exit %s)\n%s\n' "$name" "$status" "$error" >&2
  exit 1
}

updated_base=${base/"$base_digest"/"$registry_base_digest"}
updated_micro=${micro/"$micro_digest"/"$micro_current_digest"}
unchanged="# $base"
builder='FROM bci-base AS builder'
write_fixture "$micro" "$unchanged" "$base" "$builder"
registry_micro_digest=$micro_current_digest assert_refresh 'both pins changed' '' \
  "$updated_micro" "$unchanged" "$updated_base" "$builder"
registry_micro_digest=$micro_current_digest assert_refresh 'current pins are unchanged on rerun' '' \
  "$updated_micro" "$unchanged" "$updated_base" "$builder"

write_fixture "$base" "$builder" "$micro" "$unchanged"
assert_refresh 'only the base pin changed' '' "$updated_base" "$builder" "$micro" "$unchanged"

write_fixture "$base" "$micro"
docker_failure=$micro_ref assert_refresh 'second inspection failed' \
  "Could not inspect $micro_ref." "$base" "$micro"
registry_micro_digest=invalid assert_refresh 'second index has an invalid digest' \
  "Expected an image index for $micro_ref." "$base" "$micro"

printf 'BCI refresh fixtures: %s passed.\n' "$refresh_count"
