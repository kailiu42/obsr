#!/usr/bin/env bash
set -euo pipefail

manifest=${1:-$(dirname -- "${BASH_SOURCE[0]}")/../test-images.txt}
attempts=${OBSR_PULL_ATTEMPTS:-4}
backoff=${OBSR_PULL_BACKOFF:-5}
if ! [[ $attempts =~ ^[1-9][0-9]*$ && $backoff =~ ^(0|[1-9][0-9]*)$ ]]; then
  echo '::error::Expected positive OBSR_PULL_ATTEMPTS and nonnegative OBSR_PULL_BACKOFF in seconds' >&2
  exit 1
fi

if ! docker info >/dev/null; then
  echo '::error::Docker unavailable' >&2
  exit 1
fi

while read -r image || [[ -n $image ]]; do
  [[ -z $image || $image == '#'* ]] && continue
  delay=$backoff
  for ((attempt = 1; ; attempt++)); do
    if docker pull "$image"; then
      break
    fi
    echo "::warning::Failed to pull $image (attempt $attempt/$attempts)" >&2
    if ((attempt >= attempts)); then
      echo "::error::Failed to pull $image after $attempts attempts" >&2
      exit 1
    fi
    sleep "$delay"
    delay=$((delay * 3))
  done
done < "$manifest"
