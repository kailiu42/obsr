#!/usr/bin/env bash
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
crate=$(dirname -- "$oracle")
repo=$(cd -- "$crate/../.." && pwd)
out=$repo/target/recipe-oracle
kind=
case_dir=
shard=1/1
jobs=1
usage() {
    echo "Usage: $0 [--out DIR] [--kind prjconf|spec|macros|expand] [--shard INDEX/TOTAL] [--jobs N (spec workers)]" >&2
    echo "       $0 [--out DIR] --case KIND CASE_DIR" >&2
    exit 2
}
while (($#)); do
    case $1 in
        --out) (($# >= 2)) || usage; out=$2; shift 2 ;;
        --kind) (($# >= 2)) && [[ -z $kind ]] || usage; kind=$2; shift 2 ;;
        --shard) (($# >= 2)) || usage; shard=$2; shift 2 ;;
        --jobs) (($# >= 2)) || usage; jobs=$2; shift 2 ;;
        --case)
            (($# >= 3)) && [[ -z $kind && -n $2 && -n $3 ]] || usage
            kind=$2; case_dir=$3; shift 3 ;;
        *) usage ;;
    esac
done
case $kind in ''|prjconf|spec|macros|expand) ;; *) usage ;; esac
[[ $jobs =~ ^[1-9][0-9]{0,5}$ && $shard =~ ^([1-9][0-9]{0,8})/([1-9][0-9]{0,8})$ ]] || usage
((BASH_REMATCH[1] <= BASH_REMATCH[2])) || usage
[[ -z $case_dir || $shard == 1/1 ]] || usage
if [[ $kind == spec && -z $case_dir && -n ${OBS_BUILD_CHECKOUT:-} ]]; then
    echo "The rolling spec corpus requires the container oracle, not OBS_BUILD_CHECKOUT." >&2
    exit 2
fi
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
mkdir -p -- "$run_dir/batch"/{requests,perl,rust}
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

spec_request() {
    local path=$1 id
    id=$(basename -- "${path%/}")
    python3 "$oracle/case-input.py" spec "$path" |
        python3 -c 'import json, sys; print(json.dumps(dict(json.load(sys.stdin), id=sys.argv[1])))' "$id"
}

spec_worker() {
    local path=$1 name status=0
    name=$(basename -- "$path")
    if ! cat -- "$run_dir/config-sets" "$path" |
        "$oracle/run.sh" --spec-batch > "$run_dir/batch/perl/$name"; then
        echo "Perl spec runner failure: $name" >&2
        status=1
    fi
    if ! cat -- "$run_dir/config-sets" "$path" |
        "$bin/recipe-dump" --spec-batch > "$run_dir/batch/rust/$name"; then
        echo "Rust spec runner failure: $name" >&2
        status=1
    fi
    return "$status"
}

fetch_failed() {
    printf '%s\n' "Corpus fetch failed. See runner logs for the failed source." | tee -a "$report" >&2
    exit 1
}

if [[ $kind == spec ]]; then
    requests=$run_dir/spec.ndjson
    : > "$run_dir/config-sets"
    if [[ -n $case_dir ]]; then
        spec_request "$case_dir" > "$requests"
    else
        "$crate/corpus/fetch.sh" --kind spec --shard "$shard" --jobs "$jobs" \
            --lock "$run_dir/spec-lock.json" --config-sets "$run_dir/config-sets" > "$requests" ||
            fetch_failed
        if [[ $shard == 1/* ]]; then
            for case_dir in "$oracle"/limits/spec/*/; do
                spec_request "$case_dir" >> "$requests"
            done
        fi
        printf 'Spec snapshot lock: `%s`\n\n' "$run_dir/spec-lock.json" >> "$report"
        python3 -c '
import json, sys
with open(sys.argv[1]) as source:
    lock = json.load(source)
for label, snapshot in [("Factory package list", lock["factory"]),
                        ("Rawhide archive", lock["rawhide"]), *lock["configs"].items()]:
    print("- {}: `{}`".format(label, snapshot["sha256"]))
print("\nShard: {}. Prepared cases: {}.".format(lock["shard"], lock["cases"]))
' "$run_dir/spec-lock.json" >> "$report"
    fi
    if [[ ! -s $requests ]]; then
        printf '\nNo spec requests selected for shard %s.\n' "$shard" | tee -a "$report" >&2
        exit 1
    fi
    split -n "r/$jobs" -d -a 6 --elide-empty-files --additional-suffix=.ndjson -- \
        "$requests" "$run_dir/batch/requests/"
    rm -- "$requests"
    workers=()
    for requests in "$run_dir"/batch/requests/*.ndjson; do
        spec_worker "$requests" &
        workers+=("$!")
    done
    for worker in "${workers[@]}"; do
        if ! wait "$worker"; then
            failures=$((failures + 1))
        fi
    done
elif [[ -n $case_dir ]]; then
    compare_case "$kind" "$case_dir"
else
    if [[ -z $kind || $kind == prjconf ]]; then
        "$crate/corpus/fetch.sh" --shard "$shard" > "$run_dir/cases" || fetch_failed
        while IFS= read -r case_dir; do
            compare_case prjconf "$case_dir"
        done < "$run_dir/cases"
    fi
    for limits_kind in macros expand; do
        if [[ $shard == 1/* && ( -z $kind || $kind == "$limits_kind" ) ]]; then
            for case_dir in "$oracle"/limits/"$limits_kind"/*/; do
                compare_case "$limits_kind" "$case_dir"
            done
        fi
    done
fi

diff_args=()
if [[ $kind == spec ]]; then
    diff_args+=(--spec-batches "$run_dir/batch")
fi
status=0
"$bin/recipe-diff" "$run_dir/perl" "$run_dir/rust" \
    --known-differences "$crate/known-differences.toml" --report "$run_dir/diff.md" \
    --samples "$run_dir/samples" "${diff_args[@]}" ||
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
