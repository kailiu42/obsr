#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export PATH="$tmp:$PATH" CALLS="$tmp/calls" OBSR_APT_SOURCES="$tmp/ubuntu test.sources"
touch -- "$OBSR_APT_SOURCES"

cat > "$tmp/sudo" <<'SUDO'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == apt-get ]]
exec "$@"
SUDO

cat > "$tmp/apt-get" <<'APT'
#!/usr/bin/env bash
set -euo pipefail
for arg; do
  case $arg in
    Dir::Etc::SourceParts=*)
      dir=${arg#*=}
      [[ -d $dir ]]
      shopt -s nullglob dotglob
      entries=("$dir"/*)
      (( ${#entries[@]} == 0 ))
      arg='Dir::Etc::SourceParts=<empty-directory>'
      ;;
  esac
  printf '%s\n' "$arg" >> "$CALLS"
done
if [[ $1 == update ]]; then
  exit "$UPDATE_STATUS"
fi
APT
chmod +x "$tmp/sudo" "$tmp/apt-get"

check() {
  local expected_status=$1 update_status=$2 status=0
  shift 2
  : > "$CALLS"
  UPDATE_STATUS=$update_status bash .github/scripts/apt-install.sh "$@" \
    > "$tmp/log" 2>&1 || status=$?
  if [[ $status != "$expected_status" ]]; then
    printf 'Expected exit %s, got %s\n' "$expected_status" "$status" >&2
    cat "$tmp/log" >&2
    exit 1
  fi
}

update=(update --error-on=any -o Acquire::Retries=3
  -o "Dir::Etc::SourceList=$OBSR_APT_SOURCES"
  -o 'Dir::Etc::SourceParts=<empty-directory>' -o APT::Get::List-Cleanup=0)

check 0 0 cmake libclang-dev
diff -u <(printf '%s\n' "${update[@]}" install -y --no-install-recommends -- cmake libclang-dev) "$CALLS"

check 0 0 --install-recommends libxml2-utils:amd64 'jq=1.7'
diff -u <(printf '%s\n' "${update[@]}" install -y -- libxml2-utils:amd64 'jq=1.7') "$CALLS"

check 100 100 cmake
diff -u <(printf '%s\n' "${update[@]}") "$CALLS"

check 1 0
grep -q '^::error::Usage:' "$tmp/log"
diff -u /dev/null "$CALLS"

check 1 0 --install-recommends
grep -q '^::error::Usage:' "$tmp/log"
diff -u /dev/null "$CALLS"

rm -- "$OBSR_APT_SOURCES"
check 1 0 cmake
grep -q '^::error::Cannot read Ubuntu APT sources:' "$tmp/log"
diff -u /dev/null "$CALLS"

echo 'APT install checks passed'
