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
    --format='format:%ae%n%ce%n%(trailers:key=Signed-off-by,valueonly,unfold)%x2e' "$commit" --)
  author=${metadata%%$'\n'*}
  trailers=${metadata#*$'\n'}
  committer=${trailers%%$'\n'*}
  trailers=${trailers#*$'\n'}
  trailers=${trailers%.}

  if [[ -z $author ]]; then
    printf '::error::Commit %s has an empty author email\n' "$commit"
  elif [[ -z $trailers ]]; then
    printf '::error::Commit %s is missing a Signed-off-by trailer\n' "$commit"
  else
    folded_author=${author,,}
    alias_matched=0
    while IFS= read -r trailer; do
      if [[ ! $trailer =~ $signoff_pattern ]]; then
        continue
      fi
      email=${BASH_REMATCH[1]}
      if [[ ${email,,} == "$folded_author" ]]; then
        continue 2
      fi
      if [[ $email == support@github.com &&
        ${DCO_PR_AUTHOR_ID-} == 49699333 &&
        $author == '49699333+dependabot[bot]@users.noreply.github.com' &&
        $committer == noreply@github.com ]]; then
        alias_matched=1
      fi
    done <<< "${trailers%$'\n'}"
    if (( alias_matched )); then
      printf '::notice::Commit %s uses the Dependabot Signed-off-by alias support@github.com\n' "$commit"
      continue
    fi
    printf '::error::Commit %s has no Signed-off-by email matching its author email\n' "$commit"
  fi
  failed=1
done <<< "$commits"

exit "$failed"
