#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
fixture=$here/fixtures/native-pod

usage() {
    cat <<'EOF'
Usage:
  native-pod.sh lock WORK EXPECTED_JSON       # before collecting
  native-pod.sh kind WORK                    # run the existing disposable Kind admission check
  native-pod.sh userns|kata WORK FLAGS...     # collect real pressure evidence
  native-pod.sh seal WORK CASE OBSERVATION SOURCE=FILE...
  native-pod.sh verify OUT                    # OUT/{kind,userns,kata}
See e2e/README.md and e2e/fixtures/native-pod/ for the complete matrix.
EOF
}

case ${1:-} in
    lock|seal)
        exec python3 -B "$fixture/bundle.py" "$@"
        ;;
    kind)
        [[ $# == 2 && -d $2 ]] || { usage >&2; exit 2; }
        [[ ${OBSR_SCRATCH_KIND_CONTEXT:-} == kind-* ]] || {
            echo "Set OBSR_SCRATCH_KIND_CONTEXT to the authorized disposable Kind context" >&2
            exit 2
        }
        python3 -B "$fixture/bundle.py" check-lock "$2" kind
        work=$(realpath -- "$2")
        raw=$work/cases/admission/raw
        [[ $(realpath -m -- "$raw") == "$raw" ]] || { echo "Indirect capture directory" >&2; exit 2; }
        mkdir -p -- "$raw"
        cd -- "$repo"
        # The cargo invocation is supplemental. It cannot populate the
        # admission projection or establish a volume or startup-gate result.
        (set -o noclobber
         cargo test --locked -p obsr-scratch --test admission kind_admission -- --ignored --exact --nocapture \
             >"$raw/kind-admission.log" 2>&1)
        ;;
    userns|kata)
        [[ $# -ge 3 && -d $2 ]] || { usage >&2; exit 2; }
        python3 -B "$fixture/bundle.py" check-lock "$2" "$1"
        runtime=$1 work=$2
        shift 2
        exec python3 -B "$fixture/collect-pressure.py" "$@" --work "$work" --runtime "$runtime"
        ;;
    verify)
        [[ $# == 2 && -d $2 ]] || { usage >&2; exit 2; }
        export OBSR_QA_NATIVE_POD_EVIDENCE
        OBSR_QA_NATIVE_POD_EVIDENCE=$(realpath -- "$2")
        cd -- "$repo"
        output=$(mktemp -- "$OBSR_QA_NATIVE_POD_EVIDENCE/.report.XXXXXX")
        trap 'rm -f -- "$output"' EXIT
        status=0
        cargo test --locked --quiet -p obsr-compat-qa --test e2e_native_pod \
            replay_native_pod -- --ignored --exact --nocapture |
            tee "$output" || status=$?
        mv -T -- "$output" "$OBSR_QA_NATIVE_POD_EVIDENCE/report.txt"
        exit "$status"
        ;;
    -h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
