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
