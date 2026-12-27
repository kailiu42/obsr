#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd -- "$here/../../../.." && pwd -P)
fixture=$here/fixtures/precise
cells=(
    e2-kirkstone-kvm
    e2-kirkstone-podman
    e2-scarthgap-kvm
    e2-scarthgap-podman
    e3-scarthgap-kvm
    e4-scarthgap-kvm
)
max_capture_bytes=$((16 * 1024 * 1024))
work=

usage() {
    cat <<'EOF'
Usage:
  precise.sh live DRIVER CAPTURES   # run all six cells; CAPTURES must not exist
  precise.sh --replay CAPTURES [CAPTURES ...]  # verify archived six-cell projections

DRIVER must be the reviewed OBSR-388 collector adapter.
See e2e/README.md for the driver and evidence contracts.
EOF
}

fail() {
    printf 'yocto precise: %s\n' "$*" >&2
    exit 1
}

capture_ok() {
    local file=$1 bytes
    [[ -f $file && ! -L $file ]] &&
        bytes=$(stat -c %s -- "$file" 2>/dev/null) &&
        (( bytes > 0 && bytes <= max_capture_bytes ))
}

verify() {
    local captures=$1
    cd -- "$repo" 2>/dev/null || fail 'cannot enter the repository'
    OBSR_QA_YOCTO_CAPTURES="$captures" \
        cargo test -p obsr-compat-qa --test yocto_precise check_captures -- --ignored --exact --nocapture
}

check_directory() {
    local captures=$1 cell
    for cell in "${cells[@]}"; do
        capture_ok "$captures/$cell.json" ||
            fail "$cell: expected a nonempty regular capture within the size limit"
    done
}

capture_directory() {
    local path
    if ! path=$(realpath -e -- "$1" 2>/dev/null) || [[ ! -d $path ]]; then
        fail 'cannot resolve the capture directory'
    fi
    [[ $path != *:* ]] || fail 'capture directory paths cannot contain colons'
    printf '%s\n' "$path"
}

replay() {
    local arg path captures=
    for arg in "$@"; do
        path=$(capture_directory "$arg")
        check_directory "$path"
        captures=${captures:+$captures:}$path
    done
    verify "$captures"
}

cleanup() {
    rm -rf -- "$work" 2>/dev/null || fail 'cannot remove the private collection workspace'
}

live() {
    local driver captures tmp cell scratch scenario release backend status failed=0
    local seconds=${OBSR_QA_YOCTO_CELL_TIMEOUT:-7200}
    if [[ ! $seconds =~ ^[1-9][0-9]{0,4}$ ]] || (( seconds > 86400 )); then
        fail 'OBSR_QA_YOCTO_CELL_TIMEOUT must be between 1 and 86400 seconds'
    fi
    command -v timeout >/dev/null || fail 'live collection requires GNU timeout'
    if ! driver=$(realpath -e -- "$1" 2>/dev/null) || [[ ! -f $driver || ! -x $driver ]]; then
        fail 'provide the reviewed executable OBSR-388 driver; live collection has no fallback'
    fi

    [[ $2 != *:* ]] || fail 'capture directory paths cannot contain colons'
    mkdir -- "$2" 2>/dev/null || fail 'cannot create the fresh capture directory'
    captures=$(capture_directory "$2")
    tmp=$(realpath -e -- "${TMPDIR:-/tmp}" 2>/dev/null) || fail 'cannot resolve the temporary directory'
    work=$(mktemp -d -- "$tmp/obsr-yocto-precise.XXXXXXXX" 2>/dev/null) ||
        fail 'cannot create private collection workspace'
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    for cell in "${cells[@]}"; do
        scratch=$work/$cell
        mkdir -p -- "$scratch/tmp" 2>/dev/null || fail "$cell: cannot create private workspace"
        IFS=- read -r scenario release backend <<<"$cell"
        printf 'yocto precise: collecting %s\n' "$cell"
        status=0
        (
            cd -- "$scratch"
            export TMPDIR=$scratch/tmp
            exec timeout --kill-after=30s "${seconds}s" "$driver" \
                --case "$scenario" --release "$release" --backend "$backend" \
                --fixture "$fixture" --output "$scratch/capture.json"
        ) </dev/null >/dev/null 2>&1 || status=$?

        if (( status == 124 || status == 137 )); then
            printf 'yocto precise: %s: driver timed out or was killed\n' "$cell" >&2
        elif (( status != 0 )); then
            printf 'yocto precise: %s: driver failed (status %d)\n' "$cell" "$status" >&2
        elif ! capture_ok "$scratch/capture.json"; then
            printf 'yocto precise: %s: driver produced a missing, empty, indirect or oversized capture\n' \
                "$cell" >&2
        elif ! install -m 600 -- "$scratch/capture.json" "$captures/$cell.json" 2>/dev/null; then
            printf 'yocto precise: %s: cannot archive capture\n' "$cell" >&2
        else
            continue
        fi
        failed=$((failed + 1))
    done
    (( failed == 0 )) || fail "$failed of ${#cells[@]} cells could not be collected; matrix was not verified"
    verify "$captures"
}

case ${1:-} in
    live)
        [[ $# == 3 ]] || { usage >&2; exit 2; }
        live "$2" "$3"
        ;;
    --replay)
        [[ $# -ge 2 ]] || { usage >&2; exit 2; }
        replay "${@:2}"
        ;;
    -h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
