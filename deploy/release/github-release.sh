#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

release_ids() {
    gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
        --jq '.[]' | jq -r --arg tag "$GITHUB_REF_NAME" 'select(.tag_name == $tag) | .id'
}

check_unused() {
    local ids
    ids=$(release_ids)
    if [[ -n "$ids" ]]; then
        echo "::error::A release or draft already exists for $GITHUB_REF_NAME." >&2
        exit 1
    fi
}

check_tag() {
    local refs commit
    refs=$(git -C "$GITHUB_WORKSPACE" ls-remote --exit-code origin "$GITHUB_REF" "$GITHUB_REF^{}")
    # For an annotated tag compare the peeled commit, not the tag object.
    commit=$(awk -v ref="$GITHUB_REF" '
        $2 == ref { tag = $1 }
        $2 == ref "^{}" { peeled = $1 }
        END { print (peeled ? peeled : tag) }
    ' <<< "$refs")
    if [[ "$commit" != "$GITHUB_SHA" ]]; then
        echo "::error::$GITHUB_REF no longer points to the build commit." >&2
        exit 1
    fi
}

case "${1:-}" in
    prepare)
        if [[ "$GITHUB_REF_PROTECTED" != true ]]; then
            echo '::error::Configure and enforce a version tag ruleset before publishing.' >&2
            exit 1
        fi
        check_tag
        git merge-base --is-ancestor "$GITHUB_SHA" origin/main
        check_unused
        ;;
    publish)
        cd -- "$2"
        check_tag
        check_unused
        gh release create "$GITHUB_REF_NAME" ./* --repo "$GITHUB_REPOSITORY" \
            --draft --verify-tag --notes-from-tag
        id=$(release_ids)
        if [[ ! "$id" =~ ^[0-9]+$ ]]; then
            echo "::error::Expected exactly one release draft for $GITHUB_REF_NAME." >&2
            exit 1
        fi
        expected=$(sha256sum -- * | awk '{print $2, "sha256:" $1, "uploaded"}' | sort)
        actual=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases/$id/assets?per_page=100" \
            --jq '.[] | [.name, .digest, .state] | join(" ")' | sort)
        if [[ "$actual" != "$expected" ]]; then
            echo '::error::Draft asset inventory or digest differs from the verified release set.' >&2
            exit 1
        fi
        draft=$(gh api "repos/$GITHUB_REPOSITORY/releases/$id" --jq .draft)
        [[ "$draft" == true && "$(release_ids)" == "$id" ]]
        check_tag
        gh api --method PATCH "repos/$GITHUB_REPOSITORY/releases/$id" -F draft=false |
            jq -er --arg tag "$GITHUB_REF_NAME" 'select(.draft == false and .tag_name == $tag) | .html_url'
        ;;
    *) echo 'usage: github-release.sh prepare | publish PACKAGE_DIRECTORY' >&2; exit 2 ;;
esac
