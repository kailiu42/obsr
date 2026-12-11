#!/usr/bin/env bash
set -euo pipefail

engine=${CONTAINER_ENGINE:-docker}
userns=()
if [[ "${engine##*/}" == podman ]]; then
    userns+=(--userns=keep-id)
fi
exec "$engine" run \
    --rm --interactive --network none \
    "${userns[@]}" \
    --user "$(id -u):$(id -g)" \
    --volume "${OBSR_SOLV_WORKDIR:?missing oracle workspace}:/work" \
    "${OBSR_SOLV_IMAGE:-obsr-bssolv-oracle}" "$@"
