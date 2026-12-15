#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive

if [[ $# != 3 || $1 != https://* || ! $2 =~ ^(v1|v2|restricted)$ || ! $3 =~ ^(direct|detached)$ ]]; then
    echo 'Usage: verify-apt.sh HTTPS_URL {v1|v2|restricted} {direct|detached}' >&2
    exit 2
fi
# shellcheck source=/dev/null
. /etc/os-release
[[ $ID:$VERSION_ID:$(dpkg --print-architecture) == debian:12:amd64 ]]

# Bootstrap only the verifier tools from the image's authenticated Debian sources.
# Every project-client invocation below has its own source list and cache.
if ! command -v python3 >/dev/null || ! command -v gpg >/dev/null ||
    ! command -v gpg-agent >/dev/null || ! command -v dpkg-source >/dev/null; then
    bootstrap_log=$(mktemp)
    trap 'rm -f -- "$bootstrap_log"' EXIT
    if ! (apt-get -o APT::Update::Error-Mode=any update &&
        apt-get -y --no-install-recommends install python3 gnupg dpkg-dev) \
        >"$bootstrap_log" 2>&1; then
        cat "$bootstrap_log" >&2
        exit 1
    fi
    rm -f -- "$bootstrap_log"
    trap - EXIT
fi

exec python3 "$(dirname -- "$0")/verify-apt.py" "$@"
