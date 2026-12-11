#!/usr/bin/env bash
set -euo pipefail
oracle=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

case ${1:-} in
    --build|--batch|--spec-batch) expected=1 ;;
    prjconf|macros|expand|spec|recipe|version|rich) expected=2 ;;
    *) expected=0 ;;
esac
if [[ $expected == 0 || $# != "$expected" ]]; then
    echo "Usage: $0 --build | --batch | --spec-batch | KIND CASE_DIR" >&2
    exit 2
fi

if [[ -n ${OBS_BUILD_CHECKOUT:-} ]]; then
    # Explicit local opt-in for golden generation without a container runtime.
    # Do not enable in CI or with corpus inputs: Perl executes on the host.
    if [[ $1 == --spec-batch ]]; then
        echo "The spec batch oracle requires a container" >&2
        exit 2
    fi
    upstream=$(cd -- "$OBS_BUILD_CHECKOUT" && pwd)
    read -r tag commit < "$oracle/OBS_BUILD_REF"
    if [[ $(git -C "$upstream" rev-parse "refs/tags/$tag^{commit}") != "$commit" ||
          $(git -C "$upstream" rev-parse HEAD) != "$commit" ||
          -n $(git -C "$upstream" status --porcelain --untracked-files=all) ]]; then
        echo "OBS_BUILD_CHECKOUT must be an unchanged checkout of $tag ($commit)" >&2
        exit 1
    fi
    if [[ ${1:-} == --build ]]; then
        echo "Using explicit host Perl oracle ($tag)" >&2
        exit
    fi
    if [[ $1 == --batch ]]; then
        exec env -i "PATH=$PATH" LC_ALL=C PERL_HASH_SEED=0 PERL_PERTURB_KEYS=0 \
            perl -I "$upstream" "$oracle/dump.pl" --batch
    fi
    python3 "$oracle/case-input.py" "$1" "$2" |
        env -i "PATH=$PATH" LC_ALL=C PERL_HASH_SEED=0 PERL_PERTURB_KEYS=0 \
            perl -I "$upstream" "$oracle/dump.pl" "$1"
    exit
fi

if [[ -n ${CONTAINER_RUNTIME:-} ]]; then
    runtime=$CONTAINER_RUNTIME
elif command -v docker >/dev/null; then
    runtime=docker
else
    runtime=podman
fi
if [[ ${1:-} == --build ]]; then
    idfile=$(mktemp)
    trap 'rm -f -- "$idfile"' EXIT
    rm -- "$idfile" # Some builders require that the path not exist yet.
    "$runtime" build --iidfile "$idfile" --file "$oracle/Containerfile" "$oracle" >&2
    cat -- "$idfile"
    exit
fi
image=${ORACLE_IMAGE:-$("$oracle/run.sh" --build)}
[[ $image =~ ^(sha256:)?[a-f0-9]{64}$ ]] || { echo "Oracle image ID required" >&2; exit 2; }
sandbox=(--rm --pull=never -i --network=none --read-only --cap-drop=ALL
    --security-opt=no-new-privileges --pids-limit=32 --memory="${ORACLE_MEMORY:-512m}" --cpus=1
    --user 65534:65534)
if [[ $1 == --batch || $1 == --spec-batch ]]; then
    batch_timeout=1200s
    if [[ $1 == --spec-batch ]]; then
        batch_timeout=1h
    fi
    # Requests and answers are JSON lines; see CANONICAL.md. Replace this
    # shell so that the caller's SIGTERM reaches the container.
    exec timeout --foreground -- "${ORACLE_BATCH_TIMEOUT:-$batch_timeout}" \
        "$runtime" run "${sandbox[@]}" --sig-proxy=true "$image" "$1"
fi
python3 "$oracle/case-input.py" "$1" "$2" |
    timeout --foreground -- "${ORACLE_TIMEOUT:-45s}" "$runtime" run "${sandbox[@]}" "$image" "$1"
