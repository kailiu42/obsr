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
elif [[ $target == obsr-pod-worker ]]; then
  command=(obsr-worker)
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
expected_license=GPL-3.0-or-later
if [[ $target == obsr-source-services ]]; then
  expected_license='GPL-2.0-or-later AND GPL-2.0-only AND MIT'
fi
if [[ $license != "$expected_license" ]]; then
  printf 'Expected OCI license %s, got %s\n' "$expected_license" "$license" >&2
  exit 1
fi

entrypoint=$("$engine" image inspect --format '{{json .Config.Entrypoint}}' "$image")
if [[ $target == obsr-source-services ]]; then
  cmd=$("$engine" image inspect --format '{{json .Config.Cmd}}' "$image")
  if [[ ! $entrypoint =~ ^(null|\[\])$ || ! $cmd =~ ^(null|\[\])$ ]]; then
    printf 'Expected no default program, got entrypoint %s and command %s\n' "$entrypoint" "$cmd" >&2
    exit 1
  fi
  exec bash "${BASH_SOURCE[0]%/*}/source-services/smoke.sh" "$engine" "$image"
fi
binary_dir=/usr/bin
if [[ $target == obsr-pod-worker ]]; then
  binary_dir=/usr/local/bin
fi
if [[ $entrypoint != "[\"$binary_dir/$binary\"]" ]]; then
  printf 'Expected entrypoint %s/%s, got %s\n' "$binary_dir" "$binary" "$entrypoint" >&2
  exit 1
fi
run=("$engine" run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges --network=none)
if [[ $target == obsr-publisher ]]; then
  "${run[@]}" --entrypoint /usr/bin/createrepo_c "$image" --version
elif [[ $target == obsr-pod-worker ]]; then
  "${run[@]}" --entrypoint /bin/sh "$image" -ec \
    'test -x /usr/lib/build/build && command -v unshare'
elif [[ $target == obsr-mcp ]]; then
  "${run[@]}" --entrypoint /bin/sh "$image" -ec \
    'cd /usr/share/licenses/obsr; test -s GPL-3.0.txt; cat THIRD-PARTY-LICENSES.html' |
    awk '/<li>rmcp / { found = 1 }
         END { if (!found) { print "Missing rmcp license notice" > "/dev/stderr"; exit 1 } }'
fi
help_text=$("${run[@]}" "$image" "${command[@]:1}" --help)
printf '%s\n' "$help_text"
[[ $help_text == *"Usage: ${command[*]}"* ]]
