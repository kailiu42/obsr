#!/usr/bin/env bash
# Operate only on the disposable legacy baseline pool and its evidence mount.
set -euo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

usage() {
    printf '%s\n' \
        "Usage: $0 dispatch FORMAT PROJECT REPOSITORY" \
        "       $0 export FORMAT JOB ATTEMPT ARCHIVE RUN OUT IMAGE_ID PACKAGE VERSION PACKAGE_ARCH" >&2
    exit 2
}

(( $# >= 2 )) || usage
command=$1 format=$2
shift 2
case "$format" in
    rpm|deb|apk) package='patch' ;;
    arch) package='which' ;;
    *) usage ;;
esac

case "$command" in
    dispatch)
        (( $# == 2 )) || usage
        project=$1 repository=$2
        [[ $project =~ ^obsr-e2e:legacy:[a-zA-Z0-9_-]+$ &&
           $repository =~ ^[a-zA-Z0-9_-]+$ ]] || usage
        osc=${OBSR_QA_EXPORT_OSC:-}
        if [[ $osc != /* || ! -f $osc || ! -x $osc ]]; then
            printf '%s\n' 'Set OBSR_QA_EXPORT_OSC to the absolute path of the executable obsr-osc file; build it with: cargo build --locked -p obsr-osc' >&2
            exit 1
        fi
        : "${OBSR_QA_OSCRC:?set to the osc config for the disposable cluster}"
        "$osc" --config "$OBSR_QA_OSCRC" -A https://api.obsr.localhost:8443 api -X POST \
            "/build/$project?cmd=rebuild&package=$package&repository=$repository&arch=x86_64"
        ;;
    export)
        (( $# == 9 )) || usage
        job=$1 attempt=$2 archive=$3 run=$4 out=$5 image=$6 blob=$7 version=$8 package_arch=$9
        [[ $job =~ ^[1-9][0-9]*$ && $attempt =~ ^[1-9][0-9]*$ ]] || usage
        [[ $blob =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.+:-]*$ ]] || usage
        test -d "$run"
        : "${OBSR_QA_BINARY:?set to the built obsr-compat-qa executable}"
        : "${PGSERVICE:?set to a read-only PostgreSQL service for the disposable cluster}"
        local_receipt=$(mktemp -d -- "$(dirname -- "$run")/.worker-export.XXXXXXXX")
        trap 'rm -r -- "$local_receipt"' EXIT

        # Project only the public evidence fields. Never export lease IDs or
        # credentials, even in intermediate files.
        psql -XAtq -v ON_ERROR_STOP=1 -v job="$job" -v attempt="$attempt" \
            -v package="$package" >"$local_receipt/receipt.json" <<'SQL'
SELECT jsonb_build_object(
    'version', 1, 'job_id', j.id, 'attempt', j.attempt,
    'committed', true, 'outcome', j.result,
    'files', (SELECT jsonb_agg(f - 'md5') FROM jsonb_array_elements(j.manifest) AS entry(f)),
    'telemetry', jsonb_build_object(
        'job_id', t.job_id, 'attempt', t.attempt, 'setup_ms', t.setup_ms,
        'main_ms', t.main_wall_ms, 'post_ms', t.post_ms,
        'memory_peak', t.memory_peak, 'working_set_peak', t.working_set_peak,
        'disk_peak', t.disk_peak, 'execution_class', t.execution_class))
FROM build_jobs j
JOIN workers w ON w.worker_id = j.worker_id
JOIN build_resource_telemetry t
    ON (t.job_id, t.attempt, t.worker_id) = (j.id, j.attempt, j.worker_id)
WHERE j.id = :'job'::bigint AND j.attempt = :'attempt'::integer
  AND t.package_name = :'package'
  AND j.committed_at IS NOT NULL AND j.committed_lease_id IS NOT NULL
  AND j.result = 'succeeded' AND w.protocol_revision = 2
  AND w.pool = 'qa-legacy-baseline';
SQL
        jq -es 'select(length == 1) | .[0] | del(.telemetry)' "$local_receipt/receipt.json" \
            >"$local_receipt/confirmed.json"
        # Ensure the installation subject is the committed file before handing
        # it to the native package manager. The Rust export checks all files.
        file=$archive/$job/$attempt/files/$blob
        expected=$(jq -er --arg blob "$blob" '.files[] | select(.name == $blob) | .sha256' \
            "$local_receipt/confirmed.json")
        [[ $expected =~ ^[a-f0-9]{64}$ && -f $file && ! -L $file ]]
        printf '%s  %s\n' "$expected" "$file" | sha256sum --check --status
        bash "$here/builder-install.sh" "$format" "$image" "$file" "$version" "$package_arch" \
            >"$local_receipt/install.log"
        jq -e '.telemetry' "$local_receipt/receipt.json" >"$local_receipt/worker-telemetry.json"
        # Keep the supplied observations immutable and avoid copying the input
        # snapshot just to add the installation and worker telemetry receipts.
        cp -al -- "$run" "$local_receipt/run"
        mv -T -- "$local_receipt/install.log" "$local_receipt/run/install.log"
        mv -T -- "$local_receipt/worker-telemetry.json" "$local_receipt/run/worker-telemetry.json"
        "$OBSR_QA_BINARY" builder worker-export --archive "$archive" \
            --confirmed "$local_receipt/confirmed.json" --run "$local_receipt/run" --out "$out"
        ;;
    *) usage ;;
esac
