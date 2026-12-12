#!/usr/bin/env bash
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
crate=$(dirname -- "$oracle")
repo=$(cd -- "$crate/../.." && pwd)
out=$repo/target/recipe-oracle
cache=$repo/target/recipe-corpus-cache
family=
limit=
kind=
case_dir=
shard=1/1
jobs=1
usage() {
    echo "Usage: $0 [--out DIR] [--kind prjconf|spec|macros|expand] [--shard INDEX/TOTAL] [--jobs N (spec workers)]" >&2
    echo "       $0 [--out DIR] --case KIND CASE_DIR" >&2
    echo "       $0 [--out DIR] --recipes debian-dsc|debian-control|arch|alpine|versions [--cache DIR] [--limit COUNT]" >&2
    exit 2
}
while (($#)); do
    case $1 in
        --out) (($# >= 2)) || usage; out=$2; shift 2 ;;
        --kind) (($# >= 2)) && [[ -z $kind ]] || usage; kind=$2; shift 2 ;;
        --shard) (($# >= 2)) || usage; shard=$2; shift 2 ;;
        --jobs) (($# >= 2)) || usage; jobs=$2; shift 2 ;;
        --recipes) (($# >= 2)) && [[ -z $family ]] || usage; family=$2; shift 2 ;;
        --cache) (($# >= 2)) || usage; cache=$2; shift 2 ;;
        --limit) (($# >= 2)) || usage; limit=$2; shift 2 ;;
        --case)
            (($# >= 3)) && [[ -z $kind && -n $2 && -n $3 ]] || usage
            kind=$2; case_dir=$3; shift 3 ;;
        *) usage ;;
    esac
done
case $kind in ''|prjconf|spec|macros|expand|recipe|version|rich) ;; *) usage ;; esac
case $family in ''|debian-dsc|debian-control|arch|alpine|versions) ;; *) usage ;; esac
[[ -z $family || ( -z $kind && $shard == 1/1 ) ]] || usage
[[ -z $limit || ( -n $family && $limit =~ ^[1-9][0-9]{0,8}$ ) ]] || usage
[[ $jobs =~ ^[1-9][0-9]{0,5}$ && $shard =~ ^([1-9][0-9]{0,8})/([1-9][0-9]{0,8})$ ]] || usage
((BASH_REMATCH[1] <= BASH_REMATCH[2])) || usage
[[ -z $case_dir || $shard == 1/1 ]] || usage
if [[ ( -n $family || ( $kind == spec && -z $case_dir ) ) && -n ${OBS_BUILD_CHECKOUT:-} ]]; then
    echo "The corpus requires the container oracle, not OBS_BUILD_CHECKOUT." >&2
    exit 2
fi
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd)
run_dir=$(mktemp -d "$out/run.XXXXXX")
report=$out/report.md
read -r tag commit < "$oracle/OBS_BUILD_REF"
printf '# Recipe oracle run\n\nobs-build `%s` (`%s`)\n\n' "$tag" "$commit" > "$report"
if [[ -n $family ]]; then
    printf 'Corpus: `%s`.\n' "$family" >> "$report"
    if [[ -n $limit ]]; then
        printf 'Sample only: at most %s inputs per source family.\n' "$limit" >> "$report"
    fi
    # One oracle container parses a whole shard.
    export ORACLE_TIMEOUT=${ORACLE_TIMEOUT:-20m}
    export ORACLE_MEMORY=${ORACLE_MEMORY:-1024m}
fi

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
timeouts=0
usage_file=$run_dir/usage.ndjson
compare_case() {
    local kind=$1 path=$2 id status=0
    id=$(basename -- "${path%/}")
    mkdir -p -- "$run_dir"/{perl,rust}/"$kind"
    local stage=$run_dir/stage-$id
    mkdir -p -- "$stage"
    "$oracle/run.sh" "$kind" "$path" > "$stage/perl.json" || status=$?
    if ((status == 124)); then
        timeouts=$((timeouts + 1))
        printf -- '- Oracle timeout: `%s/%s`\n' "$kind" "$id" >> "$report"
        rm -rf -- "$stage"
        return
    fi
    if ((status == 0)) && "$bin/recipe-dump" "$kind" "$path" > "$stage/rust.json"; then
        if [[ ! -f $path/recipe-ids.json ]]; then
            mv -- "$stage/perl.json" "$run_dir/perl/$kind/$id.json"
            mv -- "$stage/rust.json" "$run_dir/rust/$kind/$id.json"
            rmdir -- "$stage"
            return
        fi
        # Both parsers run once per shard; results are compared per recipe.
        mkdir -p -- "$stage"/{perl,rust}
        if python3 -B "$crate/corpus/recipes" split "$path" "$stage/perl.json" "$stage/perl" &&
            python3 -B "$crate/corpus/recipes" split "$path" "$stage/rust.json" "$stage/rust" \
                --usage "$stage/usage.ndjson"; then
            cat -- "$stage/usage.ndjson" >> "$usage_file"
            find "$stage/perl" -name '*.json' -exec mv -t "$run_dir/perl/$kind/" -- {} +
            find "$stage/rust" -name '*.json' -exec mv -t "$run_dir/rust/$kind/" -- {} +
            rm -rf -- "$stage"
            return
        fi
    fi
    rm -rf -- "$stage"
    failures=$((failures + 1))
    printf -- '- Runner failure: `%s/%s`\n' "$kind" "$id" >> "$report"
}

recipe_worker() {
    local shard_kind shard_dir report=$1.log usage_file=$1.usage
    : > "$report"
    : > "$usage_file"
    while IFS=$'\t' read -r shard_kind shard_dir; do
        compare_case "$shard_kind" "$shard_dir"
    done < "$1"
    printf '%s %s\n' "$failures" "$timeouts" > "$1.counts"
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

if [[ -n $family ]]; then
    options=()
    if [[ -n $limit ]]; then
        options=(--limit "$limit")
    fi
    if python3 -B "$crate/corpus/recipes" prepare "$family" "$cache" "$run_dir" "$bin/recipe-dump" \
        "${options[@]}" > "$run_dir/shards.tsv" 2> "$run_dir/prepare.log"; then
        printf '%s\n' "$family" > "$run_dir/corpus-ready"
    else
        cat -- "$run_dir/prepare.log" >&2
        fetch_failed
    fi
    cat -- "$run_dir/coverage.md" >> "$report"
    if [[ ! -s $run_dir/shards.tsv ]]; then
        printf '\nNo runnable corpus shards.\n' | tee -a "$report" >&2
        exit 1
    fi
    # Four Debian profiles make a cold serial run exceed 90 minutes.
    # Bound concurrency to two 1 GiB oracles and merge their logs in order.
    if [[ $family == debian-* ]]; then
        split -n r/2 --elide-empty-files -- "$run_dir/shards.tsv" "$run_dir/worker-"
        workers=()
        inputs=("$run_dir"/worker-??)
        for input in "${inputs[@]}"; do
            recipe_worker "$input" &
            workers+=("$!")
        done
        for worker in "${workers[@]}"; do
            if ! wait "$worker"; then
                failures=$((failures + 1))
            fi
        done
        for input in "${inputs[@]}"; do
            [[ -f $input.counts ]] || continue
            read -r failed expired < "$input.counts"
            failures=$((failures + failed))
            timeouts=$((timeouts + expired))
            cat -- "$input.log" >> "$report"
            cat -- "$input.usage" >> "$usage_file"
        done
    else
        while IFS=$'\t' read -r shard_kind shard_dir; do
            compare_case "$shard_kind" "$shard_dir"
        done < "$run_dir/shards.tsv"
    fi
    if [[ $family != versions ]]; then
        touch "$run_dir/usage.ndjson"
        for case_dir in "$oracle"/limits/recipe/*/; do
            compare_case recipe "$case_dir"
        done
    fi
elif [[ $kind == spec ]]; then
    requests=$run_dir/spec.ndjson
    : > "$run_dir/config-sets"
    if [[ -n $case_dir ]]; then
        spec_request "$case_dir" > "$requests"
    else
        printf 'Spec shard: `%s`.\n\n' "$shard" >> "$report"
        "$crate/corpus/fetch.sh" --kind spec --shard "$shard" --jobs "$jobs" \
            --lock "$run_dir/spec-lock.json" --config-sets "$run_dir/config-sets" > "$requests" ||
            fetch_failed
        if [[ $shard == 1/* ]]; then
            for case_dir in "$oracle"/limits/spec/*/; do
                spec_request "$case_dir" >> "$requests"
            done
        fi
        printf 'Spec snapshot lock: [`spec-lock.json`](%s/spec-lock.json)\n\n' "${run_dir##*/}" >> "$report"
        python3 -c '
import json, sys
with open(sys.argv[1]) as source:
    lock = json.load(source)
for label, snapshot in [("Factory package list", lock["factory"]),
                        ("Rawhide archive", lock["rawhide"]), *lock["configs"].items()]:
    print("- {}: `{}`".format(label, snapshot["sha256"]))
print("\nPrepared rolling cases: " + ", ".join(
    f"{source} {count}" for source, count in lock["cases"].items()) + ".")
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
    batches=("$run_dir"/batch/requests/*.ndjson)
    for requests in "${batches[@]}"; do
        spec_worker "$requests" &
        workers+=("$!")
    done
    for index in "${!workers[@]}"; do
        if ! wait "${workers[index]}"; then
            failures=$((failures + 1))
            printf -- '- Spec runner failed for batch `%s`.\n' "${batches[index]##*/}" >> "$report"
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
    for limits_kind in macros expand recipe; do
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
elif [[ -n $family && $family != versions ]]; then
    diff_args+=(--recipe-usage "$run_dir/usage.ndjson")
fi
status=0
"$bin/recipe-diff" "$run_dir/perl" "$run_dir/rust" \
    --known-differences "$crate/known-differences.toml" --report "$run_dir/diff.md" \
    --samples "$run_dir/samples" "${diff_args[@]}" ||
    status=$?
printf '\nElapsed: %ss. Runner failures: %s. Oracle timeouts: %s.\n' \
    "$SECONDS" "$failures" "$timeouts" >> "$report"
if [[ -f $run_dir/diff.md ]]; then
    printf '\n' >> "$report"
    cat -- "$run_dir/diff.md" >> "$report"
fi
cat -- "$report"
if ((failures + timeouts > 0)); then
    exit 1
fi
exit "$status"
