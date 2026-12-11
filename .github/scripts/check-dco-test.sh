#!/usr/bin/env bash
set -euo pipefail

checker=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/check-dco.sh
repo=$(mktemp -d)
trap 'rm -rf -- "$repo"' EXIT

# Do not inherit a caller's repository or configuration into the fixture.
git_env=$(git rev-parse --local-env-vars)
while IFS= read -r name; do
  unset "$name"
done <<< "$git_env"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME='DCO Test' GIT_AUTHOR_EMAIL=author@example.test
export GIT_COMMITTER_NAME='DCO Committer' GIT_COMMITTER_EMAIL=committer@example.test
export GIT_AUTHOR_DATE='2000-01-01T00:00:00Z'
export GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE

cd -- "$repo"
git init --quiet --bare --template=
tree=$(git mktree </dev/null)
base=$(git commit-tree "$tree" -m 'Unsigned commit outside the PR range')

signed=$(git commit-tree "$tree" -p "$base" -m 'Valid sign-off' \
  -m 'Signed-off-by: DCO Test <author@example.test>')
folded=$(git commit-tree "$tree" -p "$signed" -m 'Multiple sign-offs with one folded match' \
  -m $'Signed-off-by: Reviewer <reviewer@example.test>\nSigned-off-by: DCO Test\n <AUTHOR@EXAMPLE.TEST>')
bash "$checker" "$base" "$folded"

# Write the empty email directly so the fixture doesn't depend on porcelain
# accepting an empty author identity.
empty_author=$(
  git cat-file commit "$signed" |
    sed 's/^author DCO Test <author@example\.test>/author DCO Test <>/' |
    git hash-object -t commit -w --stdin
)
empty_trailer=$(git commit-tree "$tree" -p "$empty_author" -m 'Empty sign-off' \
  -m 'Signed-off-by:')
mismatch=$(git commit-tree "$tree" -p "$folded" -m 'Mismatched sign-off' \
  -m 'Signed-off-by: DCO Test <author@example.test.invalid>')
merge=$(git commit-tree "$tree" -p "$empty_trailer" -p "$mismatch" -m 'Unsigned merge' \
  -m 'Signed-off-by: DCO Test <author@example.test>' \
  -m 'The sign-off above is in the body, not a trailer.')

status=0
output=$(bash "$checker" "$base" "$merge" 2>&1) || status=$?
if [[ $status != 1 ]]; then
  printf 'Expected DCO failures (exit 1), got exit %s:\n%s\n' "$status" "$output" >&2
  exit 1
fi
for expected in \
  "::error::Commit $empty_author has an empty author email" \
  "::error::Commit $empty_trailer has no Signed-off-by email matching its author email" \
  "::error::Commit $mismatch has no Signed-off-by email matching its author email" \
  "::error::Commit $merge is missing a Signed-off-by trailer"; do
  if ! grep -Fxq -- "$expected" <<< "$output"; then
    printf 'Missing expected DCO error: %s\nActual output:\n%s\n' "$expected" "$output" >&2
    exit 1
  fi
done

printf 'DCO self-test passed\n'
