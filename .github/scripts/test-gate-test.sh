#!/usr/bin/env bash
set -euo pipefail

gate="$(dirname -- "${BASH_SOURCE[0]}")/test-gate.jq"
full='{
  "changes":{"result":"success","outputs":{"rust_tests":"true"}},
  "test-api":{"result":"success"},
  "test-backend":{"result":"success"},
  "test-db":{"result":"success"},
  "test-rest":{"result":"success"},
  "test-storage":{"result":"success"},
  "test-ui-contracts":{"result":"skipped"}
}'
light=$(jq '
  with_entries(
    if .key == "changes" then .value.outputs.rust_tests = "false"
    elif .key == "test-ui-contracts" then .value.result = "success"
    else .value.result = "skipped"
    end
  )
' <<< "$full")

expect() {
  local expected=$1 event=$2 input=$3 actual
  actual=$(jq --arg event "$event" -f "$gate" <<< "$input")
  if [[ "$actual" != "$expected" ]]; then
    printf 'Expected %s, got %s for %s:\n%s\n' "$expected" "$actual" "$event" "$input" >&2
    return 1
  fi
}

expect true pull_request "$full"
expect true pull_request "$light"
expect false push "$light"
expect false pull_request "$(jq '.changes.outputs.rust_tests = "false"' <<< "$full")"

for fallback in \
  '.changes |= {"result":"skipped"}' \
  '.changes.result = "failure"' \
  '.changes.result = "cancelled"' \
  'del(.changes.outputs.rust_tests)' \
  '.changes.outputs.rust_tests = false' \
  '.changes.outputs.rust_tests = "unknown"'; do
  expect true pull_request "$(jq "$fallback" <<< "$full")"
  expect false pull_request "$(jq "$fallback" <<< "$light")"
done
for event in push schedule workflow_dispatch; do
  expect true "$event" "$(jq '.changes |= {"result":"skipped"}' <<< "$full")"
done

for job in test-api test-backend test-db test-rest test-storage test-ui-contracts; do
  expect false pull_request "$(jq --arg job "$job" 'del(.[$job])' <<< "$full")"
  for status in failure cancelled; do
    for input in "$full" "$light"; do
      expect false pull_request "$(jq --arg job "$job" --arg status "$status" \
        '.[$job].result = $status' <<< "$input")"
    done
  done
  expect false pull_request "$(jq --arg job "$job" '
    .[$job].result |= if . == "success" then "skipped" else "success" end
  ' <<< "$full")"
  expect false pull_request "$(jq --arg job "$job" '
    .[$job].result |= if . == "success" then "skipped" else "success" end
  ' <<< "$light")"
done

expect false pull_request "$(jq 'del(.changes)' <<< "$full")"
expect false pull_request "$(jq '.unexpected = {"result":"success"}' <<< "$full")"
echo 'Test shard gate cases passed'
