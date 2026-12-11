#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ( $1 != docker && $1 != podman ) ]]; then
  printf 'Usage: %s <docker|podman> <image> <binary>\n' "$0" >&2
  exit 2
fi

engine=$1 image=$2 binary=$3
reference=${image%%@*}
case "${reference##*/}" in
  *:latest | *:) printf 'Do not use an empty tag or :latest: %s\n' "$image" >&2; exit 2 ;;
  *:*) ;;
  *) if [[ $image != *@sha256:* ]]; then
       printf 'Use an explicit tag or digest: %s\n' "$image" >&2
       exit 2
     fi ;;
esac

user=$("$engine" image inspect --format '{{.Config.User}}' "$image")
if [[ $user != 10001:10001 ]]; then
  printf 'Expected image USER 10001:10001, got %s\n' "$user" >&2
  exit 1
fi
license=$("$engine" image inspect --format '{{index .Config.Labels "org.opencontainers.image.licenses"}}' "$image")
if [[ $license != GPL-3.0-or-later ]]; then
  printf 'Expected OCI license GPL-3.0-or-later, got %s\n' "$license" >&2
  exit 1
fi

entrypoint=$("$engine" image inspect --format '{{json .Config.Entrypoint}}' "$image")
if [[ $entrypoint != "[\"/usr/bin/$binary\"]" ]]; then
  printf 'Expected entrypoint /usr/bin/%s, got %s\n' "$binary" "$entrypoint" >&2
  exit 1
fi
help_text=$("$engine" run --rm --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --network=none "$image" --help)
printf '%s\n' "$help_text"
[[ $help_text == *"Usage: $binary"* ]]
