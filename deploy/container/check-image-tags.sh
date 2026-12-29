#!/usr/bin/env bash
# Print the existing OBSR targets and their digests. With --report-missing,
# report unused tags as "target missing" instead of omitting them.
set -euo pipefail

namespace=$1
tag=$2
registry=https://ghcr.io
accept='application/vnd.oci.image.index.v1+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.docker.distribution.manifest.v2+json'
request=(curl --silent --show-error --connect-timeout 10 --max-time 30)
credentials=()
if [[ -n "${GHCR_TOKEN:-}" ]]; then
  credentials=(--user "$GITHUB_ACTOR:$GHCR_TOKEN")
fi

body=$(mktemp)
trap 'rm -f "$body"' EXIT

fail() {
  printf '%s\n' "$*" >&2
  exit 1
}

for target in admin backend publisher api mcp webui service-runner source-services planner; do
  repository="$namespace/obsr-$target"
  if ! token=$("${request[@]}" --fail --get "${credentials[@]}" \
    --data-urlencode 'service=ghcr.io' --data-urlencode "scope=repository:$repository:pull" \
    "$registry/token" | jq -er '(.token // .access_token) | select(type == "string" and length > 0)'); then
    fail "Cannot get pull access to $repository; check package visibility and registry permissions."
  fi
  auth=(--header "Authorization: Bearer $token")

  if [[ -z "${GHCR_TOKEN:-}" ]]; then
    # A registry can hide unauthorized packages behind a 404. Prove public
    # access before accepting a missing manifest, without listing every tag.
    status=$("${request[@]}" "${auth[@]}" --output "$body" --write-out '%{http_code}' \
      "$registry/v2/$repository/tags/list?n=1") ||
      fail "Could not check public access to $repository."
    if [[ "$status" != 200 ]] || ! jq -e --arg repository "$repository" \
      '.name == $repository and (.tags | type == "array")' "$body" > /dev/null; then
      fail "Cannot verify public access to $repository (HTTP $status); make the package public before releasing."
    fi
  fi

  result=$("${request[@]}" "${auth[@]}" --header "Accept: $accept" \
    --output "$body" --write-out '%{http_code} %header{docker-content-digest}' \
    "$registry/v2/$repository/manifests/$tag") ||
    fail "Could not check $repository:$tag."
  read -r status digest <<< "$result"
  case "$status" in
    200)
      [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || fail "Missing or invalid digest for $repository:$tag."
      printf '%s %s\n' "$target" "$digest"
      ;;
    404)
      jq -e '.errors | length > 0 and all(.code == "MANIFEST_UNKNOWN")' "$body" > /dev/null ||
        fail "Could not confirm that $repository:$tag is unused."
      if [[ ${3:-} == --report-missing ]]; then
        printf '%s missing\n' "$target"
      fi
      ;;
    *)
      fail "Could not check $repository:$tag (HTTP $status)."
      ;;
  esac
done
