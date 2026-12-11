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
unset DCO_PR_AUTHOR_ID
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

expect_dco_result() {
  local expected_status=$1 head=$2 expected_output=$3 status=0 output
  output=$(bash "$checker" "$base" "$head" 2>&1) || status=$?
  if [[ $status != "$expected_status" || $output != "$expected_output" ]]; then
    printf 'DCO check for %s returned exit %s (expected %s).\nExpected output:\n%s\nActual output:\n%s\n' \
      "$head" "$status" "$expected_status" "$expected_output" "$output" >&2
    exit 1
  fi
}

expect_alias_rejected() {
  expect_dco_result 1 "$1" "::error::Commit $1 has no Signed-off-by email matching its author email"
}

dependabot_email='49699333+dependabot[bot]@users.noreply.github.com'
alias_trailer='Signed-off-by: dependabot[bot] <support@github.com>'
bot_alias=$(GIT_AUTHOR_EMAIL="$dependabot_email" GIT_COMMITTER_EMAIL=noreply@github.com \
  git commit-tree "$tree" -p "$base" -m 'GitHub Dependabot sign-off' -m "$alias_trailer")
alias_notice="::notice::Commit $bot_alias uses the Dependabot Signed-off-by alias support@github.com"
DCO_PR_AUTHOR_ID=49699333 expect_dco_result 0 "$bot_alias" "$alias_notice"
expect_alias_rejected "$bot_alias"
DCO_PR_AUTHOR_ID=12345 expect_alias_rejected "$bot_alias"

wrong_committer=$(GIT_AUTHOR_EMAIL="$dependabot_email" \
  git commit-tree "$tree" -p "$base" -m 'Wrong bot committer' -m "$alias_trailer")
DCO_PR_AUTHOR_ID=49699333 expect_alias_rejected "$wrong_committer"
wrong_author=$(GIT_COMMITTER_EMAIL=noreply@github.com \
  git commit-tree "$tree" -p "$base" -m 'Wrong bot author' -m "$alias_trailer")
DCO_PR_AUTHOR_ID=49699333 expect_alias_rejected "$wrong_author"

bot_unsigned=$(GIT_AUTHOR_EMAIL="$dependabot_email" GIT_COMMITTER_EMAIL=noreply@github.com \
  git commit-tree "$tree" -p "$base" -m 'Unsigned Dependabot commit')
DCO_PR_AUTHOR_ID=49699333 expect_dco_result 1 "$bot_unsigned" \
  "::error::Commit $bot_unsigned is missing a Signed-off-by trailer"
human_unsigned=$(git commit-tree "$tree" -p "$bot_alias" -m 'Unsigned human commit on bot PR')
DCO_PR_AUTHOR_ID=49699333 expect_dco_result 1 "$human_unsigned" \
  "::error::Commit $human_unsigned is missing a Signed-off-by trailer"$'\n'"$alias_notice"

bot_direct=$(GIT_AUTHOR_EMAIL="$dependabot_email" GIT_COMMITTER_EMAIL=noreply@github.com \
  git commit-tree "$tree" -p "$base" -m 'Dependabot sign-off matching the author' \
    -m "$alias_trailer"$'\n'"Signed-off-by: dependabot[bot] <$dependabot_email>")
DCO_PR_AUTHOR_ID=49699333 expect_dco_result 0 "$bot_direct" ''

printf 'DCO self-test passed\n'
