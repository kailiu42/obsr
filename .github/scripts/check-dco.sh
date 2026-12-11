#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 || -z $1 || -z $2 ]]; then
  printf 'Usage: %s <base-sha> <head-sha>\n' "$0" >&2
  exit 2
fi

export LC_ALL=C  # Fold ASCII case only.
commits=$(git rev-list --end-of-options "$1..$2" --)
signoff_pattern='^[^<>]*<([^<>]+)>[[:space:]]*$'
failed=0

while IFS= read -r commit && [[ -n $commit ]]; do
  # The final dot preserves the newline for a present but empty trailer.
  metadata=$(git show --no-patch --no-notes --no-show-signature \
    --format='format:%ae%n%(trailers:key=Signed-off-by,valueonly,unfold)%x2e' "$commit" --)
  author=${metadata%%$'\n'*}
  trailers=${metadata#*$'\n'}
  trailers=${trailers%.}

  if [[ -z $author ]]; then
    printf '::error::Commit %s has an empty author email\n' "$commit"
  elif [[ -z $trailers ]]; then
    printf '::error::Commit %s is missing a Signed-off-by trailer\n' "$commit"
  else
    author=${author,,}
    matched=0
    while IFS= read -r trailer; do
      if [[ $trailer =~ $signoff_pattern && ${BASH_REMATCH[1],,} == "$author" ]]; then
        matched=1
        break
      fi
    done <<< "${trailers%$'\n'}"
    if (( matched )); then
      continue
    fi
    printf '::error::Commit %s has no Signed-off-by email matching its author email\n' "$commit"
  fi
  failed=1
done <<< "$commits"

exit "$failed"
