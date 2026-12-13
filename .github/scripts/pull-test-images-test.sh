#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export PATH="$tmp:$PATH" CALLS="$tmp/calls" OBSR_PULL_BACKOFF=0 OBSR_PULL_ATTEMPTS=3
cat > "$tmp/docker" <<'DOCKER'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >> "$CALLS"
case $1 in
  info) exit "${INFO_STATUS:-0}" ;;
  pull)
    if [[ $2 == postgres:17 ]]; then
      count=$(grep -Fxc 'pull postgres:17' "$CALLS")
      if ((count <= FAILURES)); then
        echo "stream interrupted on pull $count" >&2
        exit 1
      fi
    fi ;;
  *) exit 2 ;;
esac
DOCKER
chmod +x "$tmp/docker"
printf '# fixtures\n\npostgres:17\nvalkey/valkey:8.1\n' > "$tmp/images"

check() {
  local status=0
  : > "$CALLS"
  FAILURES=$1 INFO_STATUS=$2 bash .github/scripts/pull-test-images.sh "$tmp/images" \
    > "$tmp/log" 2>&1 || status=$?
  if [[ $status != "$3" ]] || ! diff -u <(printf '%s\n' "${@:4}") "$CALLS"; then
    cat "$tmp/log" >&2
    exit 1
  fi
}

pg='pull postgres:17'
valkey='pull valkey/valkey:8.1'
check 0 0 0 info "$pg" "$valkey"
check 2 0 0 info "$pg" "$pg" "$pg" "$valkey"
[[ $(grep -c '^::warning::' "$tmp/log") == 2 ]]
check 4 0 1 info "$pg" "$pg" "$pg"
grep -q '^::error::.*postgres:17' "$tmp/log"
grep -q 'stream interrupted on pull 3' "$tmp/log"
check 0 1 1 info
grep -q '^::error::Docker unavailable' "$tmp/log"

# GenericImage arguments and signing fixture tuples store the two parts separately.
while read -r image || [[ -n $image ]]; do
  [[ -z $image || $image == '#'* ]] && continue
  name=${image%%:*}
  tag=${image#*:}
  if ! grep -rF --include='*.rs' -h -A1 "\"$name\"," crates | grep -F "\"$tag\"" >/dev/null; then
    echo "::error::No Rust fixture found for $image" >&2
    exit 1
  fi
done < .github/test-images.txt
echo 'Test image pull checks passed'
