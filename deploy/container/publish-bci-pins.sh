#!/usr/bin/env bash
set -euo pipefail

path=deploy/container/Containerfile
branch=automation/bci-pins
ref=refs/heads/$branch
title='container: refresh SUSE BCI image pins'
slug=${APP_SLUG:?Expected the GitHub App slug}
bot="${slug}[bot]"
repo=${GITHUB_REPOSITORY:?Expected the GitHub repository}

prs=$(gh pr list --repo "$repo" --head "$branch" --base main \
  --state open --json author,isCrossRepository --limit 2)
if ! jq -e --arg login "app/$slug" '
    length == 0 or (length == 1 and (.[0] |
      .author.is_bot == true and .author.login == $login and .isCrossRepository == false))
    ' \
    <<< "$prs" >/dev/null; then
  echo '::error::BCI update branch already has a pull request not owned by this App.' >&2
  exit 1
fi

bot_id=$(gh api "users/$bot" --jq .id)
email="$bot_id+$bot@users.noreply.github.com"
listing=$(git ls-remote origin "$ref")
remote=${listing%%$'\t'*}
if [[ -n $remote ]]; then
  git fetch --no-tags origin "$ref"
  if [[ $(git rev-parse FETCH_HEAD) != "$remote" ||
        $(git log -1 --format=%ae FETCH_HEAD) != "$email" ]]; then
    echo '::error::BCI update branch changed or is not owned by this App.' >&2
    exit 1
  fi
fi

# Replace only the reserved bot branch, and only if it still has the tip read
# above. Preserve an identical PR so scheduled reruns do not retrigger CI.
if [[ -z $remote ]] || ! git diff --quiet "$remote" -- "$path"; then
  git -c "user.name=$bot" -c "user.email=$email" \
    commit --signoff -m "$title" -- "$path"
  git -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
    push --force-with-lease="$ref:$remote" origin "HEAD:$ref"
fi

if [[ $(jq 'length' <<< "$prs") == 0 ]]; then
  gh pr create --repo "$repo" --base main --head "$branch" --title "$title" \
    --body 'Refresh the pinned SUSE BCI image indexes for the current tag. Review both pins and the image smoke checks before merging.'
fi
