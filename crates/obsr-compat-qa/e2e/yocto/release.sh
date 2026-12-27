#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd -- "$here/../../../.." && pwd -P)
cells=(
    kirkstone-kvm-rpm
    kirkstone-podman-ipk
    scarthgap-kvm-rpm
    scarthgap-kvm-ipk
    scarthgap-podman-rpm
)
max_capture_bytes=$((16 * 1024 * 1024))
work=

usage() {
    cat <<'EOF'
Usage:
  release.sh live DRIVER RUN_DIR    # collect and check one night; RUN_DIR must not exist
  release.sh --replay NIGHT_1 NIGHT_2 # check both nights and summarize E1–E14

Live requires OBSR_QA_YOCTO_NIGHTLY to name the scheduler's run.json.
See e2e/README.md for the lab driver interface and evidence requirements.
EOF
}

fail() {
    printf 'yocto release: %s\n' "$*" >&2
    exit 1
}

capture_ok() {
    local bytes
    [[ -f $1 && ! -L $1 ]] &&
        bytes=$(stat -c %s -- "$1") &&
        (( bytes > 0 && bytes <= max_capture_bytes ))
}

verify() {
    cd -- "$repo"
    OBSR_QA_YOCTO_RELEASE_FIRST="$1" OBSR_QA_YOCTO_RELEASE_SECOND="${2:-}" \
        cargo test -p obsr-compat-qa --test yocto_release check_captures -- --ignored --exact --nocapture
}

live() {
    local driver captures nightly tmp cell release backend format scratch status
    local seconds=${OBSR_QA_YOCTO_CELL_TIMEOUT:-7200}
    if ! [[ $seconds =~ ^[1-9][0-9]{0,4}$ ]] || (( seconds > 86400 )); then
        fail 'OBSR_QA_YOCTO_CELL_TIMEOUT must be between 1 and 86400 seconds'
    fi
    command -v timeout >/dev/null || fail 'live collection requires GNU timeout'
    driver=$(realpath -e -- "$1") && [[ -f $driver && -x $driver ]] ||
        fail 'provide the reviewed OBSR-388 executable driver'
    nightly=${OBSR_QA_YOCTO_NIGHTLY:-}
    capture_ok "$nightly" || fail 'provide scheduler-issued run.json in OBSR_QA_YOCTO_NIGHTLY'
    mkdir -- "$2" || fail 'cannot create a fresh archive'
    captures=$(realpath -e -- "$2")
    install -m 600 -- "$nightly" "$captures/run.json"
    tmp=$(realpath -e -- "${TMPDIR:-/tmp}") || fail 'cannot resolve TMPDIR'
    work=$(mktemp -d -- "$tmp/obsr-yocto-release.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    for cell in "${cells[@]}"; do
        IFS=- read -r release backend format <<<"$cell"
        scratch=$work/$cell
        mkdir -p -- "$scratch/tmp"
        printf 'yocto release: collecting %s\n' "$cell"
        status=0
        (
            cd -- "$scratch"
            export TMPDIR=$scratch/tmp
            exec timeout --kill-after=30s "${seconds}s" "$driver" \
                --case release --release "$release" --backend "$backend" --format "$format" \
                --nightly "$captures/run.json" \
                --fixture "$here/fixtures/release" --helpers "$here/release" \
                --output "$scratch/capture.json"
        ) </dev/null >/dev/null 2>&1 || status=$?
        if (( status != 0 )); then
            printf 'yocto release: %s: driver failed (exit %s); private output suppressed\n' "$cell" "$status" >&2
        elif ! capture_ok "$scratch/capture.json"; then
            printf 'yocto release: %s: missing or invalid capture file\n' "$cell" >&2
        else
            install -m 600 -- "$scratch/capture.json" "$captures/$cell.json"
        fi
    done
    verify "$captures"
}

case ${1:-} in
    live)
        [[ $# == 3 ]] || { usage >&2; exit 2; }
        live "$2" "$3"
        ;;
    --replay)
        [[ $# == 3 ]] || { usage >&2; exit 2; }
        first=$(realpath -e -- "$2")
        second=$(realpath -e -- "$3")
        verify "$first" "$second"
        ;;
    -h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
