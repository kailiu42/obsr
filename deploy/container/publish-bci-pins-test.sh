#!/usr/bin/env bash
set -euo pipefail

scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export APP_SLUG=bci-refresh GITHUB_REPOSITORY=kailiu42/obsr
export PRS="$work/prs" CREATED="$work/created"
mkdir "$work/bin"
export PATH="$work/bin:$PATH"

cat > "$work/bin/gh" <<'EOF'
#!/usr/bin/env bash
set -eu
case "$1 $2" in
  'pr list') cat "$PRS" ;;
  'api users/bci-refresh[bot]') echo 4242 ;;
  'pr create') echo created >> "$CREATED" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$work/bin/gh"

git init --quiet --bare "$work/origin"
git init --quiet --initial-branch=main "$work/local"
cd "$work/local"
git config user.name 'Test Maintainer'
git config user.email 'maintainer@example.invalid'
git remote add origin "$work/origin"
path=deploy/container/Containerfile
mkdir -p "${path%/*}"
printf 'original\n' > "$path"
git add -- "$path"
git commit --quiet -m initial
git push --quiet origin main
git switch --quiet --detach main

ref=refs/heads/automation/bci-pins
publish() { bash "$scripts/publish-bci-pins.sh"; }
tip() { git --git-dir="$work/origin" rev-parse "$ref"; }
assert_one_pr() { [[ $(cat "$CREATED") == created ]]; }

printf '[]\n' > "$PRS"
printf 'first proposal\n' > "$path"
publish
first=$(tip)
assert_one_pr
dco="$scripts/../../.github/scripts/check-dco.sh"
bash "$dco" main "$first"

# gh serializes a GitHub App author as app/<slug>, not <slug>[bot].
printf '[{"author":{"is_bot":true,"login":"app/bci-refresh"},"isCrossRepository":false}]\n' > "$PRS"
git switch --quiet --detach main
printf 'first proposal\n' > "$path"
publish
[[ $(tip) == "$first" ]]
assert_one_pr

printf 'second proposal\n' > "$path"
publish
second=$(tip)
[[ $second != "$first" ]]
[[ $(git --git-dir="$work/origin" show "$second:$path") == 'second proposal' ]]
assert_one_pr
bash "$dco" main "$second"

git switch --quiet --detach main
printf 'unpublished proposal\n' > "$path"
reject_pr() {
  printf '%s\n' "$1" > "$PRS"
  if publish > "$work/rejected" 2>&1; then
    echo 'Accepted a PR that does not belong to the App in this repository.' >&2
    exit 1
  fi
  grep -q 'not owned by this App' "$work/rejected"
  [[ $(tip) == "$second" ]]
  assert_one_pr
}
reject_pr '[{"author":{"is_bot":true,"login":"app/other-bot"},"isCrossRepository":false}]'
reject_pr '[{"author":{"is_bot":false,"login":"app/bci-refresh"},"isCrossRepository":false}]'
reject_pr '[{"author":{"is_bot":true,"login":"app/bci-refresh"},"isCrossRepository":true}]'
echo 'BCI publish fixtures: 6 passed.'
