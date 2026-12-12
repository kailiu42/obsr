#!/usr/bin/env bash
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
fixtures=$(cd -- "$oracle/../tests/fixtures/upstream/commitinfo" && pwd)
obs_commit=d0db5019b21101973cd2024a11ad0dc3c11525c8
read -r build_tag build_commit < "$oracle/../../obsr-buildrecipe/oracle/OBS_BUILD_REF"
[[ $# == 0 ]] || { echo "Usage: $0" >&2; exit 2; }

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
if [[ -n ${OBS_CHECKOUT:-} || -n ${OBS_BUILD_CHECKOUT:-} ]]; then
    # Explicit local opt-in. Run only with trusted fixtures.
    : "${OBS_CHECKOUT:?Set both OBS_CHECKOUT and OBS_BUILD_CHECKOUT}"
    : "${OBS_BUILD_CHECKOUT:?Set both OBS_CHECKOUT and OBS_BUILD_CHECKOUT}"
    obs=$(cd -- "$OBS_CHECKOUT" && pwd)
    build=$(cd -- "$OBS_BUILD_CHECKOUT" && pwd)
    assert_checkout() {
        local path=$1 commit=$2
        if [[ $(git -C "$path" rev-parse HEAD) != "$commit" ||
              -n $(git -C "$path" status --porcelain --untracked-files=all) ]]; then
            echo "$path must be an unchanged checkout of $commit" >&2
            exit 1
        fi
    }
    assert_checkout "$obs" "$obs_commit"
    assert_checkout "$build" "$build_commit"
    if [[ $(git -C "$build" rev-parse --verify "refs/tags/$build_tag^{commit}") != "$build_commit" ]]; then
        echo "$build must have the pinned $build_tag tag" >&2
        exit 1
    fi
    backend="$obs/src/backend"
    runner=(env -i "PATH=$PATH" LC_ALL=C PERL_HASH_SEED=0 PERL_PERTURB_KEYS=0
        perl -I "$build" -I "$backend" "$oracle/commitinfo.pl" "$backend" "$fixtures")
    echo "Using host Perl; OBS $obs_commit; obs-build $build_tag ($build_commit)" >&2
else
    if [[ -n ${CONTAINER_RUNTIME:-} ]]; then
        runtime=$CONTAINER_RUNTIME
    elif command -v docker >/dev/null; then
        runtime=docker
    else
        runtime=podman
    fi
    "$runtime" build --file "$oracle/Containerfile" --iidfile "$tmp/image" \
        --build-arg "OBS_COMMIT=$obs_commit" --build-arg "OBS_BUILD_TAG=$build_tag" \
        --build-arg "OBS_BUILD_COMMIT=$build_commit" "$oracle" >&2
    image=$(< "$tmp/image")
    runner=("$runtime" run --rm --pull=never --network=none --read-only --cap-drop=ALL
        --security-opt=no-new-privileges --pids-limit=32 --memory=512m --cpus=1
        --tmpfs /tmp:rw,noexec,nosuid,nodev,mode=1777,size=16m
        --mount "type=bind,source=$fixtures,target=/fixtures,readonly" "$image")
    echo "Using $runtime; OBS $obs_commit; obs-build $build_tag ($build_commit)" >&2
fi

shopt -s nullglob
inputs=("$fixtures"/*/input.json)
(( ${#inputs[@]} > 0 )) || { echo "No cases found under $fixtures" >&2; exit 1; }
for input in "${inputs[@]}"; do
    case_dir=${input%/input.json}
    case_name=${case_dir##*/}
    "${runner[@]}" "$case_name" > "$tmp/$case_name.json"
done
# Do not replace any expected files until every case has run successfully.
for input in "${inputs[@]}"; do
    case_dir=${input%/input.json}
    case_name=${case_dir##*/}
    if ! cmp -s -- "$tmp/$case_name.json" "$case_dir/expected.json"; then
        install -m 0644 -- "$tmp/$case_name.json" "$case_dir/expected.json"
    fi
    printf 'Generated %s\n' "$case_name"
done
