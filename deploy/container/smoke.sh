#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 || ( $1 != docker && $1 != podman ) ]]; then
  printf 'Usage: %s <docker|podman> <image> <obsr-target>\n' "$0" >&2
  exit 2
fi

engine=$1 image=$2 target=$3
command=("$target")
if [[ $target == obsr-publisher ]]; then
  command=(obsr-backend publisher)
fi
binary=${command[0]}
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
expected_user=10001:10001
if [[ $binary == obsr-worker ]]; then
  expected_user=0:0
fi
if [[ $user != "$expected_user" ]]; then
  printf 'Expected image USER %s, got %s\n' "$expected_user" "$user" >&2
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
run=("$engine" run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network=none)
if [[ $target == obsr-publisher ]]; then
  "${run[@]}" --entrypoint /usr/bin/createrepo_c "$image" --version
fi
help_text=$("${run[@]}" "$image" "${command[@]:1}" --help)
printf '%s\n' "$help_text"
[[ $help_text == *"Usage: ${command[*]}"* ]]
