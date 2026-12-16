#!/usr/bin/env bash
set -euo pipefail

recommends=(--no-install-recommends)
if [[ ${1:-} == --install-recommends ]]; then
  recommends=()
  shift
fi
if (( $# == 0 )); then
  echo '::error::Usage: apt-install.sh [--install-recommends] <package>...' >&2
  exit 1
fi

sources=${OBSR_APT_SOURCES:-/etc/apt/sources.list.d/ubuntu.sources}
if [[ ! -f $sources || ! -r $sources ]]; then
  printf '::error::Cannot read Ubuntu APT sources: %s\n' "$sources" >&2
  exit 1
fi

empty_sources=$(mktemp -d)
trap 'rmdir -- "$empty_sources"' EXIT

# Exclude runner-provided third-party sources from the refresh without
# deleting their existing indexes or changing signature verification.
sudo apt-get update --error-on=any \
  -o Acquire::Retries=3 \
  -o "Dir::Etc::SourceList=$sources" \
  -o "Dir::Etc::SourceParts=$empty_sources" \
  -o APT::Get::List-Cleanup=0
sudo apt-get install -y "${recommends[@]}" -- "$@"
