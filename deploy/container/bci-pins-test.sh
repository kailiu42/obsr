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

# Freeze the cutoff and serve different child images for the pin and the
# current index so testing the wrong digest changes the CLI result.
date() {
  if [[ $* == '-u -d 14 days ago +%s' ]]; then
    command date -u -d '2026-01-15T00:00:00Z' +%s
  else
    command date "$@"
  fi
}

mock_index() {
  printf '{"manifests":[{"platform":{"os":"linux","architecture":"amd64"},"digest":"sha256:%064d"},' "$1"
  printf '{"platform":{"os":"linux","architecture":"arm64"},"digest":"sha256:%064d"}]}\n' "$2"
}

docker() {
  case "$*" in
    "buildx imagetools inspect --format {{json .Manifest}} $base_ref")
      printf '{"digest":"sha256:%s","manifests":[]}\n' "$registry_base_digest"
      ;;
    "buildx imagetools inspect --format {{json .Manifest}} $micro_ref")
      printf '{"digest":"sha256:%s","manifests":[]}\n' "$micro_digest"
      ;;
    "buildx imagetools inspect --raw $base_ref@sha256:$base_digest") mock_index 6 7 ;;
    "buildx imagetools inspect --raw $base_ref@sha256:$current_digest") mock_index 4 5 ;;
    "buildx imagetools inspect --format {{json .Image}} $base_ref@sha256:$amd64_digest")
      printf '{"created":"2026-01-29T00:00:00Z"}\n'
      ;;
    "buildx imagetools inspect --format {{json .Image}} $base_ref@sha256:$arm64_digest")
      printf '{"created":"%s"}\n' "$arm64_created"
      ;;
    "buildx imagetools inspect --format {{json .Image}} $base_ref@sha256:$old_amd64_digest" | \
    "buildx imagetools inspect --format {{json .Image}} $base_ref@sha256:$old_arm64_digest")
      printf '{"created":"2025-12-01T00:00:00Z"}\n'
      ;;
    *) printf 'Unexpected Docker command: %s\n' "$*" >&2; return 2 ;;
  esac
}

base_ref=registry.suse.com/bci/bci-base:16.1
micro_ref=registry.suse.com/bci/bci-micro:16.1
printf -v current_digest '%064d' 3
printf -v amd64_digest '%064d' 4
printf -v arm64_digest '%064d' 5
printf -v old_amd64_digest '%064d' 6
printf -v old_arm64_digest '%064d' 7
export base_ref micro_ref base_digest micro_digest current_digest
export amd64_digest arm64_digest old_amd64_digest old_arm64_digest
export -f date mock_index docker

write_fixture "$base" "$micro"
export registry_base_digest=$current_digest
export arm64_created=2026-01-28T00:00:00Z
summary="$base_ref: pinned=sha256:$base_digest current=sha256:$current_digest"
if ! output=$(bash "$fixture/bci-pins.sh" freshness 14 2>"$fixture/error") ||
  [[ $output != *"$summary"* || -s $fixture/error ]]; then
  printf 'Expected a newly published index to pass despite an old pin.\n%s\n' "$output" >&2
  cat "$fixture/error" >&2
  exit 1
fi

arm64_created=2026-01-14T23:59:59Z
status=0
bash "$fixture/bci-pins.sh" freshness 14 > /dev/null 2>"$fixture/error" || status=$?
error=$(<"$fixture/error")
if [[ $status -ne 1 ||
  $error != "::error::$base_ref linux/arm64:"*"sha256:$base_digest"*"sha256:$current_digest"*"$arm64_created"* ||
  $error == *$'\n'* ]]; then
  printf 'Expected one freshness error for the overdue arm64 image (exit %s).\n%s\n' "$status" "$error" >&2
  exit 1
fi

registry_base_digest=$base_digest
if ! bash "$fixture/bci-pins.sh" freshness 14 > /dev/null 2>"$fixture/error" ||
  [[ -s $fixture/error ]]; then
  printf 'Expected matching pins to pass regardless of image age.\n' >&2
  cat "$fixture/error" >&2
  exit 1
fi
printf 'BCI freshness fixtures: 3 passed.\n'
