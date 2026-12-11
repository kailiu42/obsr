#!/usr/bin/env bash
set -euo pipefail

testdir=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "$testdir/../../.." && pwd)
mode=${1:---compare}
if (( $# > 2 )) || [[ "$mode" != --compare && "$mode" != --bless && "$mode" != --regenerate-corpus ]] ||
    { (( $# == 2 )) && [[ "$mode" != --regenerate-corpus ]]; }; then
    printf 'usage: %s [--compare | --bless | --regenerate-corpus [package-cache]]\n' "$0" >&2
    exit 2
fi

export OBSR_SOLV_IMAGE=${OBSR_SOLV_IMAGE:-obsr-bssolv-oracle}
export OBSR_SOLV_WORKDIR=${OBSR_SOLV_WORKDIR:-"$root/target/solv-difftest"}
mkdir -p -- "$OBSR_SOLV_WORKDIR"
OBSR_SOLV_WORKDIR=$(cd -- "$OBSR_SOLV_WORKDIR" && pwd)
if [[ "$mode" == --compare ]]; then
    # Keep a report for environment/setup failures, too. The test replaces it
    # with normalized results after both implementations have run.
    printf '{"runner_error":"nightly did not reach result comparison; see job log"}\n' \
        > "$OBSR_SOLV_WORKDIR/report.json"
fi

"${CONTAINER_ENGINE:-docker}" build --file "$testdir/oracle/Containerfile" \
    --tag "$OBSR_SOLV_IMAGE" "$testdir/oracle"

case "$mode" in
    --compare)
        python3 "$testdir/corpus.py" snapshot "$OBSR_SOLV_WORKDIR" |
            bash "$testdir/oracle/run.sh" prepare > "$OBSR_SOLV_WORKDIR/corpus-cases.json"
        cd -- "$root"
        cargo test -p obsr-solv --test difftest --locked -- --ignored --exact nightly_bssolv
        ;;
    --bless)
        candidate="$OBSR_SOLV_WORKDIR/golden.json"
        bash "$testdir/oracle/run.sh" run < "$testdir/golden-cases.json" | jq -S . > "$candidate"
        cp -- "$candidate" "$testdir/golden.json"
        ;;
    --regenerate-corpus)
        python3 "$testdir/corpus.py" fetch "$OBSR_SOLV_WORKDIR" "${@:2}" |
            bash "$testdir/oracle/run.sh" prepare > "$OBSR_SOLV_WORKDIR/candidate-cases.json"
        python3 "$testdir/corpus.py" pack "$OBSR_SOLV_WORKDIR"
        printf 'Review candidate snapshots in %s before replacing the pinned corpus.\n' "$OBSR_SOLV_WORKDIR"
        ;;
esac
