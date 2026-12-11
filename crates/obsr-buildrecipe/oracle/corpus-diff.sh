#!/usr/bin/env bash
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
crate=$(dirname -- "$oracle")
repo=$(cd -- "$crate/../.." && pwd)
out=$repo/target/recipe-oracle
kind=
case_dir=
while (($#)); do
    case $1 in
        --out) out=$2; shift 2 ;;
        --case) kind=$2; case_dir=$3; shift 3 ;;
        *) echo "Usage: $0 [--out DIR] [--case KIND CASE_DIR]" >&2; exit 2 ;;
    esac
done
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd)
run_dir=$(mktemp -d "$out/run.XXXXXX")
report=$out/report.md
read -r tag commit < "$oracle/OBS_BUILD_REF"
printf '# Recipe oracle run\n\nobs-build `%s` (`%s`)\n\n' "$tag" "$commit" > "$report"

SECONDS=0
if [[ -z ${ORACLE_IMAGE:-} ]]; then
    ORACLE_IMAGE=$("$oracle/run.sh" --build)
    export ORACLE_IMAGE
fi
cargo build --manifest-path "$repo/Cargo.toml" --locked -p obsr-buildrecipe \
    --example recipe-dump --example recipe-diff --target-dir "$repo/target"
bin=$repo/target/debug/examples

mkdir -- "$run_dir"/{perl,rust}
failures=0
compare_case() {
    local kind=$1 path=$2 id
    id=$(basename -- "${path%/}")
    mkdir -p -- "$run_dir"/{perl,rust}/"$kind"
    if "$oracle/run.sh" "$kind" "$path" > "$run_dir/perl/$kind/$id.json" &&
        "$bin/recipe-dump" "$kind" "$path" > "$run_dir/rust/$kind/$id.json"; then
        return
    fi
    rm -f -- "$run_dir"/{perl,rust}/"$kind/$id.json"
    failures=$((failures + 1))
    printf -- '- Runner failure: `%s/%s`\n' "$kind" "$id" >> "$report"
}

if [[ -n $kind ]]; then
    compare_case "$kind" "$case_dir"
else
    if ! "$crate/corpus/fetch.sh" > "$run_dir/cases"; then
        printf 'Corpus fetch failed. See runner logs for the failed source.\n' >> "$report"
        exit 1
    fi
    while IFS= read -r case_dir; do
        compare_case prjconf "$case_dir"
    done < "$run_dir/cases"
    for case_dir in "$oracle"/limits/*/*/; do
        kind=$(basename -- "$(dirname -- "${case_dir%/}")")
        compare_case "$kind" "$case_dir"
    done
fi

status=0
"$bin/recipe-diff" "$run_dir/perl" "$run_dir/rust" \
    --known-differences "$crate/known-differences.toml" --report "$run_dir/diff.md" \
    --samples "$run_dir/samples" ||
    status=$?
if [[ -f $run_dir/diff.md ]]; then
    printf '\n' >> "$report"
    cat -- "$run_dir/diff.md" >> "$report"
fi
printf '\nElapsed: %ss. Runner failures: %s.\n' "$SECONDS" "$failures" >> "$report"
cat -- "$report"
if ((failures > 0)); then
    exit 1
fi
exit "$status"
