#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd -- "$here/../../.." && pwd -P)
kind_dir=$repo/deploy/kind
kind_script=$kind_dir/obsr-kind.sh
state=$kind_dir/.state
work=${OBSR_QA_ROLLOUT_WORK:-$repo/target/compat/e2e-builder-rollout}
report=${OBSR_QA_ROLLOUT_REPORT:-$work/report}
qa=${OBSR_QA_BINARY:-$repo/target/debug/obsr-compat-qa}
worker=${OBSR_QA_WORKER_BINARY:-$repo/target/debug/obsr-worker}
input=${OBSR_QA_ROLLOUT_INPUT:-}
build_timeout=${OBSR_QA_ROLLOUT_BUILD_TIMEOUT:-900}
ttl=${OBSR_QA_ROLLOUT_TTL:-3600}
pool='qa-builder-rollout'
archive_root=/qa-evidence/archive
data_root=/var/lib/obsr/data
repostore=obsr-repostore-main
private=$work/private
config=$private/worker.json
evidence=$private/evidence
bundle=$private/bundle
plan=$private/plan.json
stage=preflight
observer=
unit=

usage() {
    printf '%s\n' "Usage: $0 preflight | kind up | kind run [--collect-only] | kind down | drill | local FORMAT BACKEND" >&2
    exit 2
}
die() { printf 'builder-rollout: %s\n' "$*" >&2; exit 1; }
k() { kubectl --kubeconfig "$state/kubeconfig" --context kind-obsr-dev "$@"; }
repo_exec() { k -n obsr exec "$repostore-0" -c qa-observer -- "$@"; }
control() { sudo -n "$worker" rollout --config "$config" "$@"; }

status() {
    local file
    file=$(mktemp "$report/.status.XXXXXXXX")
    jq -n --arg status "$1" --arg stage "$stage" --arg reason "${2:-}" \
        '{schema_version:1, status:$status, stage:$stage, reason:$reason}' >"$file"
    mv -T -- "$file" "$report/status.json"
    printf 'builder-rollout: %s (%s)%s\n' "$1" "$stage" "${2:+: $2}"
}

not_run() { status 'NOT RUN' "$1"; exit 0; }

preflight() {
    mkdir -p "$report"
    rm -f -- "$report/rollout.json"
    [[ $(uname -sm) == 'Linux x86_64' ]] || not_run 'RPM server qualification requires Linux x86_64.'
    [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] ||
        not_run '/dev/kvm is not available to this process.'
    command -v qemu-system-x86_64 >/dev/null || not_run 'qemu-system-x86_64 is not installed.'
    local probe
    if ! probe=$(timeout 10 qemu-system-x86_64 -machine q35,accel=kvm -m 128 \
        -display none -nodefaults -S -qmp stdio 2>&1 <<'QMP'
{"execute":"qmp_capabilities"}
{"execute":"query-kvm"}
{"execute":"quit"}
QMP
    ) || ! grep -Eq '"enabled":[[:space:]]*true' <<<"$probe"; then
        not_run 'QEMU could not start a KVM-accelerated guest.'
    fi
    [[ -n $input ]] || not_run 'No operator lab input (pinned worker, fixture and independent collector) is configured.'
    [[ $input == /* && -x $input/collector ]] || die 'OBSR_QA_ROLLOUT_INPUT must be an absolute lab directory with an executable collector.'
    status READY
}

hosts() {
    local host
    for host in api id worker storage; do
        getent ahostsv4 "$host.obsr.localhost" |
            awk 'NF { found=1; if ($1 != "127.0.0.1") exit 1 } END { if (!found) exit 1 }' ||
            die "map $host.obsr.localhost exclusively to 127.0.0.1 for this disposable lab"
    done
}

owner() { docker inspect --format '{{.Id}}' obsr-dev-control-plane; }
owned_cluster() {
    [[ -s $private/cluster-owner && $(<"$private/cluster-owner") == "$(owner)" ]] ||
        die 'not the rollout-owned obsr-dev cluster'
    unit=obsr-qa-builder-rollout-"$(cut -c1-12 "$private/cluster-owner")"
}

up() {
    local id result=0 clusters component endpoint
    stage=kind-up
    [[ ${KIND_EXPERIMENTAL_PROVIDER:-docker} == docker &&
        ${OBSR_DEV_DOMAIN:-obsr.localhost} == obsr.localhost ]] ||
        die 'this lab uses the real Docker Kind deployment and default obsr.localhost routes'
    endpoint=${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}
    [[ $endpoint == unix:///* ]] || die 'use a local Docker Unix socket'
    hosts
    clusters=$(kind get clusters)
    if [[ -e $state || -e $private ]] || grep -Fxq obsr-dev <<<"$clusters"; then
        die 'refusing to reuse a Kind cluster, deployment state or private work directory'
    fi
    mkdir -p "$private" "$report"
    rm -f -- "$report/rollout.json"
    trap 'status FAIL "Kind deployment failed; see private diagnostics."' ERR
    "$kind_script" up >"$private/kind.log" 2>&1 || result=$?
    if ! id=$(owner 2>/dev/null); then
        status FAIL 'Kind did not create a node; see private diagnostics.'
        return 1
    fi
    printf '%s\n' "$id" >"$private/cluster-owner"
    (( result == 0 )) || return "$result"
    local tag=qa-builder-rollout
    local -a image_args=()
    for component in migrations api dispatcher scheduler signer publisher srcstore repostore; do
        image_args+=(--set-string "$component.image.tag=$tag")
    done
    # shellcheck disable=SC1091
    source "$kind_dir/versions.env"
    {
        "$kind_script" build-images "$tag" admin api backend publisher
        "$kind_script" load-image "obsr-admin:$tag" "obsr-api:$tag" "obsr-backend:$tag" "obsr-publisher:$tag"
        # Enforce mode sends real grants. Keep the adaptive dimensions off
        # so the fixture can pin one grant across repeated assignments.
        "$kind_script" deploy -f "$kind_dir/values-storage.yaml" -f "$kind_dir/values-build.yaml" \
            --set-string global.image.registry= --set webui.enabled=false \
            --set api.replicas=1 --set dispatcher.replicas=1 \
            --set-string "dispatcher.config.dispatcher.sizing.pools.$pool.mode=enforce" \
            --set-string 'srcstore.shards[0].externalOrigin=https://storage.obsr.localhost:8443' \
            --set-string 'repostore.shards[0].externalOrigin=https://storage.obsr.localhost:8443' \
            --set-string "repostore.config.evidence.root=$archive_root" \
            --set repostore.config.evidence.max_bytes=4294967296 \
            "${image_args[@]}"
        # Repostore requires the evidence archive outside its shard data
        # volume. The observer mounts both volumes read-only.
        k -n obsr patch statefulset "$repostore" --type strategic -p "$(jq -nc --arg image "$CHECK_FS_IMAGE" '
            {spec:{template:{spec:{
                volumes:[{name:"qa-evidence",emptyDir:{sizeLimit:"5Gi"}}],
                containers:[
                    {name:"repostore",volumeMounts:[{name:"qa-evidence",mountPath:"/qa-evidence"}]},
                    {name:"qa-observer",image:$image,command:["sleep","2147483647"],
                     securityContext:{runAsNonRoot:true,runAsUser:10001,allowPrivilegeEscalation:false,
                        readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]},seccompProfile:{type:"RuntimeDefault"}},
                     volumeMounts:[{name:"qa-evidence",mountPath:"/qa-evidence",readOnly:true},
                                   {name:"data",mountPath:"/var/lib/obsr/data",readOnly:true}]}
                ]
            }}}}')"
        k -n kube-system patch daemonset rke2-traefik --type json -p \
            '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--accesslog=true"},
              {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--accesslog.format=json"},
              {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--accesslog.fields.headers.defaultmode=drop"},
              {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--accesslog.fields.headers.names.Upload-Offset=keep"}]'
        k -n kube-system rollout status daemonset/rke2-traefik --timeout=180s
        k -n obsr rollout status deployment,statefulset --timeout=300s -l app.kubernetes.io/instance=obsr
    } >>"$private/kind.log" 2>&1
    trap - ERR
    status READY
}

down() {
    [[ -s $private/cluster-owner ]] || return 0
    owned_cluster
    if sudo -n systemctl cat "$unit" >/dev/null 2>&1; then
        control stop
        sudo -n systemctl stop "$unit"
    fi
    "$kind_script" down --purge
    # Keep measured evidence, but discard this run's disposable credentials.
    rm -f -- "$private/cluster-owner" "$private/oscrc" "$private/client-secret"
}

poll() {
    local limit=$1 end
    shift
    end=$((SECONDS + limit))
    until "$@"; do
        (( SECONDS < end )) || die "timed out at $stage; inspect $private"
        sleep 1
    done
}

collector() {
    "$input/collector" "$@" >>"$private/collector.log" 2>&1
}

jobs() {
    # Read directly from this cluster's primary, not an operator-supplied
    # receipt or another DSN. Read-only mode makes accidental writes fail.
    k -n obsr-deps exec -i svc/obsr-pg-rw -- env \
        PGOPTIONS='-c default_transaction_read_only=on' \
        psql -d obsr -XAtq -v ON_ERROR_STOP=1 -v project="$project" \
        -v repository="$repository" -v package="$package" -v after="$1" <<'SQL'
SELECT COALESCE(jsonb_agg(observation ORDER BY (observation->>'id')::bigint), '[]')
FROM (
  SELECT jsonb_build_object(
    'id', j.id, 'attempt', j.attempt, 'state', j.state, 'started', j.started_at IS NOT NULL,
    'worker', j.worker_id, 'result', j.result, 'committed', j.committed_at IS NOT NULL,
    'files', (SELECT jsonb_agg(f - 'md5') FROM jsonb_array_elements(j.manifest) AS entry(f))
  ) AS observation
  FROM build_jobs j
  JOIN repositories r ON r.id = j.repository_id
  JOIN projects p ON p.id = r.project_id
  WHERE p.name = :'project' AND r.name = :'repository' AND j.arch = 'x86_64'
    AND j.package_name = :'package' AND j.id >= :'after'::bigint
) AS jobs;
SQL
}

select_case() {
    case_id=$1
    export OBSR_QA_ROLLOUT_CASE=$private/cases/$case_id
    mkdir -p "$OBSR_QA_ROLLOUT_CASE"
    local entry=$2
    project=$(jq -er '.project' <<<"$entry")
    repository=$(jq -er '.repository' <<<"$entry")
    package=$(jq -er '.package' <<<"$entry")
}

submit() {
    local prior
    prior=$(jobs 0)
    jq -e 'all(.[]; .state != "scheduled" and .state != "dispatched" and .state != "building")' \
        <<<"$prior" >/dev/null || die 'fixture has an outstanding build before the requested rebuild'
    after=$(jq -er '(last.id // 0) + 1' <<<"$prior")
    timeout 60 "$osc" --config "$private/oscrc" -A https://api.obsr.localhost:8443 \
        api -X POST "/build/$project?cmd=rebuild&package=$package&repository=$repository&arch=x86_64" \
        >>"$private/osc.log" 2>&1
}

observe_job() {
    rows=$(jobs "$after") || die 'cannot observe the scheduled job in PostgreSQL'
    jq -e 'length <= 1' <<<"$rows" >/dev/null || die 'rebuild produced more than one job'
    row=$(jq -c '.[0] // {}' <<<"$rows")
    job=$(jq -r '.id // 0' <<<"$row")
    attempt=$(jq -r '.attempt // 0' <<<"$row")
}

terminal() {
    observe_job
    jq -e '.state == "done" or .state == "failed" or .state == "cancelled"' <<<"$row" >/dev/null
}

sample_ready() {
    sudo -n test -f "$private/capture/sample/observation.json"
}

worker_log() { sudo -n journalctl -u "$unit" --no-pager -o cat; }

engine_is() {
    local log pattern
    log=$(worker_log | awk '/selected native KVM boot inputs/')
    pattern="run=\"?$job\.$attempt\.[0-9]+\"?([[:space:],}]|$)|\"run\":\"$job\.$attempt\.[0-9]+\""
    if [[ $1 == native ]]; then
        grep -E "$pattern" <<<"$log" >/dev/null || die 'no native primary boot receipt for the committed attempt'
    elif grep -E "$pattern" <<<"$log" >/dev/null; then
        die 'legacy primary unexpectedly booted the native KVM composition'
    fi
}

archive_quiet() {
    repo_exec sh -ec '
        for tree in jobs incoming; do
            [ ! -d "$1/$tree/$2" ] || [ -z "$(ls -A "$1/$tree/$2")" ] || exit 1
        done
    ' sh "$data_root" "$job"
}

archive_attempts() {
    repo_exec sh -ec 'if [ -d "$1/$2" ]; then ls -A "$1/$2"; fi' sh "$archive_root" "$job"
}

archive_receipt() {
    local dir=$OBSR_QA_ROLLOUT_CASE log=$OBSR_QA_ROLLOUT_CASE/uploads.json
    poll 60 archive_quiet
    local inventory
    inventory=$(archive_attempts)
    if ! jq -e '.committed' <<<"$row" >/dev/null; then
        [[ -z $inventory ]] || die 'uncommitted job has a repostore evidence archive'
        return
    fi
    [[ $inventory == "$attempt" ]] || die 'repostore did not retain exactly the committed attempt'
    mkdir -p "$dir/archive"
    repo_exec tar -C "$archive_root" -cf - -- "$job" | tar -xf - -C "$dir/archive"
    jq -e '{version:1, job_id:.id, attempt, committed, outcome:.result,
        files:(.files | sort_by(.name))}' <<<"$row" >"$dir/confirmed.json"
    local archive=$dir/archive/$job/$attempt
    jq -e --slurpfile c "$dir/confirmed.json" '
        (.files | sort_by(.name)) as $files |
        (.files = $files) == ($c[0] | del(.committed,.outcome)) and
        ($files | length) > 0 and
        ($files | all(.name | test("^[A-Za-z0-9_][A-Za-z0-9_.+:-]*$"))) and
        ($files | map(.name) | length == (unique | length))
    ' "$archive/manifest.json" >/dev/null || die 'repostore manifest does not exactly match the database commit'
    (
        cd "$archive/files"
        diff -u <(find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort) \
            <(jq -r '.files[].name' ../manifest.json | LC_ALL=C sort) &&
        while IFS=$'\t' read -r file size digest; do
            [[ -f $file && ! -L $file && $(stat -c '%s' -- "$file") == "$size" ]] || exit 1
            printf '%s  %s\n' "$digest" "$file" | sha256sum -c --status || exit 1
        done < <(jq -r '.files[] | [.name,.size,.sha256] | @tsv' ../manifest.json)
    ) >>"$private/archive.log" 2>&1 || die 'archived files did not match the exact confirmed names, lengths and digests'

    # Project just the gateway PATCH paths, offsets and byte counts, with a
    # positive control: the full accepted primary upload must be visible.
    # Any extra PATCH, including for another attempt, fails.
    k -n kube-system logs daemonset/rke2-traefik --tail=-1 |
        jq -Rsc --arg prefix "/repos/main/v1/worker/incoming/$job/" '
            split("\n") | map(fromjson? |
              select(.RequestMethod == "PATCH" and (.RequestPath | startswith($prefix))) |
              {path:(.RequestPath | ltrimstr($prefix)), status:.DownstreamStatus,
               bytes:.RequestContentSize, offset:(to_entries |
                 map(select((.key | ascii_downcase) == "request_upload-offset")) | .[0].value)})
        ' >"$log"
    jq -se --arg attempt "$attempt" '
        .[0] as $uploads | .[1].files as $files |
        all($uploads[]; .status == 204 and (.path | startswith($attempt + "/"))) and
        ([$uploads[].path | ltrimstr($attempt + "/")] | unique) ==
            ([$files[].name] | unique) and
        all($files[]; . as $file |
            ([$uploads[] | select(.path == ($attempt + "/" + $file.name)) |
               {offset:(.offset|tonumber), bytes}] | sort_by(.offset)) as $chunks |
            if $file.size == 0 then $chunks == [{offset:0,bytes:0}]
            else (reduce $chunks[] as $u (0;
                if $u.offset == . and $u.bytes > 0 then . + $u.bytes else error("extra/replayed PATCH") end
            )) == $file.size end)
    ' "$log" "$archive/manifest.json" >/dev/null || die 'gateway upload audit did not match exactly one primary upload'
}

record() {
    local manifest=$OBSR_QA_ROLLOUT_CASE/archive/$job/$attempt/manifest.json digest=''
    if [[ -s $manifest ]]; then
        digest=$(sha256sum -- "$manifest")
        digest=${digest%% *}
    fi
    jq -nc --arg step "$stage" --arg engine "${1:-}" --argjson job "${job:-0}" \
        --argjson attempt "${attempt:-0}" --arg archive "$digest" \
        '{step:$step, engine:$engine, job:$job, attempt:$attempt, archive_sha256:$archive}' \
        >>"$private/rollout.jsonl"
}

cleanup() {
    local result=$?
    trap - EXIT TERM INT
    if [[ -n $observer ]]; then
        collector stop || result=1
    fi
    if (( result != 0 )) && [[ -n $unit ]] && sudo -n systemctl is-active --quiet "$unit"; then
        control stop || :
        sudo -n systemctl stop "$unit" || :
    fi
    if [[ -s $private/rollout.jsonl ]]; then
        jq -s '{schema_version:1, observations:.}' "$private/rollout.jsonl" >"$report/rollout.json"
    fi
    if (( result == 0 )); then status PASS; else status FAIL 'See the private lab diagnostics.'; fi
    exit "$result"
}

generation_is() {
    control status | jq -e --arg group "$group" --arg generation "$generation" --arg mode "$1" '
        .state as $s | ($s.groups[$group] // {mode:"legacy", generation:$s.generation}) |
        ($s.stopped | not) and .mode == $mode and .generation == $generation' >/dev/null
}

get_generation() {
    generation=$(control status | jq -er --arg group "$group" '.state | .groups[$group].generation // .generation')
    export OBSR_QA_ROLLOUT_GENERATION=$generation
}

setup_worker() {
    stage=lab-setup
    mkdir -p "$evidence" "$bundle"
    sed -n 's/^OBSR_WORKER_SECRET=//p' "$state/credentials.env" >"$private/client-secret"
    [[ -s $private/client-secret ]] || die 'missing Kind worker client credential'
    observer=yes
    collector setup
    jq -e --arg pool "$pool" '
        .rollout.groups | length == 1 and
        all(.[]; .format == "rpm" and .pool == $pool and .arch == "x86_64")
    ' "$private/worker-template.json" >/dev/null
    jq --arg p "$private" --arg ca "$state/ca.crt" --arg pool "$pool" --arg id "$unit" \
        --argjson ttl "$ttl" '
        .worker += {pool:$pool, id:$id, hostarch:"x86_64", slots:1} |
        .gateway = {url:"https://worker.obsr.localhost:9443", ca_file:$ca} |
        .oidc = {issuer:"https://id.obsr.localhost:8443/realms/obsr", client_id:"obsr-worker-default",
                 client_secret_file:($p+"/client-secret"), ca_file:$ca} |
        .storage = {trusted_origins:["https://storage.obsr.localhost:8443"], ca_file:$ca} |
        .build += {vm_type:"kvm", root_dir:($p+"/roots")} |
        .cache.dir = ($p+"/cache") |
        .rollout += {state_dir:($p+"/state"), evidence_dir:($p+"/evidence"),
                     capture_dir:($p+"/capture"), evidence_ttl_secs:$ttl} |
        .telemetry.listen = "127.0.0.1:19464"
    ' "$private/worker-template.json" >"$config"
    [[ -s $private/oscrc ]] || die 'collector setup did not provide private osc config'
    jq -e '
        def subject:
          (.project | test("^obsr-e2e:rollout:[A-Za-z0-9_-]+$")) and
          (.repository | test("^[A-Za-z0-9_-]+$")) and
          (.package | test("^[A-Za-z0-9_][A-Za-z0-9_.-]*$"));
        .drill as $drill |
        (.cases | length >= 30) and all(.cases[]; subject and
          (.scenario | IN("baseline","multi_subpackage","failure","dynamic_dependencies","resource_limit","interruption"))) and
        ($drill | subject and .package == "patch") and
        any(.cases[]; .scenario == "baseline" and .project == $drill.project and
          .repository == $drill.repository and .package == $drill.package)
    ' "$plan" >/dev/null || die 'lab plan does not contain at least 30 valid RPM cases and a Leap patch drill target'
    sudo -n install -d -m 0700 "$private"/{roots,cache,state,capture}
    control init
    group=$(control status | jq -er '.groups | keys | .[0]')
    control status | jq -e --arg id "$group" '.groups[$id]' >"$private/group-key.json"
    export OBSR_QA_ROLLOUT_GROUP=$group
    get_generation
    control compare "$group"
    # The service runs as root, but the diagnostics remain collector-readable.
    # shellcheck disable=SC2024
    sudo -n systemd-run --unit "$unit" --collect --property Type=exec --property Delegate=yes \
        --property KillMode=mixed --property TimeoutStopSec=12min --property LimitCORE=0 \
        --setenv=RUST_LOG=info "$worker" run --config "$config" >>"$private/worker.log" 2>&1
    # The readiness probe must come from the transient host worker.
    poll 120 worker_ready
    generation_is compare
}

worker_ready() {
    sudo -n systemctl is-active --quiet "$unit" &&
        curl -fsS --max-time 2 --noproxy '*' http://127.0.0.1:19464/readyz >/dev/null 2>&1
}

collect_pair() {
    local case_seq=$1 entry=$2 scenario
    stage=compare-"$case_seq"
    select_case "$case_seq" "$entry"
    scenario=$(jq -er '.scenario' <<<"$entry")
    [[ ! -e $OBSR_QA_ROLLOUT_CASE/sample ]] || die 'case evidence already exists'
    collector begin "$case_id"
    submit
    poll "$build_timeout" sample_ready
    # Atomic removal is required before the next assignment can be sampled.
    sudo -n mv -T -- "$private/capture/sample" "$OBSR_QA_ROLLOUT_CASE/sample"
    sudo -n chown -R -- "$(id -u):$(id -g)" "$OBSR_QA_ROLLOUT_CASE/sample"
    poll "$build_timeout" terminal
    if jq -e '.committed' <<<"$row" >/dev/null; then
        jq -e --arg worker "$unit" '.worker == $worker' <<<"$row" >/dev/null ||
            die 'compare build commit was not made by this host worker'
    fi
    poll 60 idle_worker
    engine_is legacy
    jq -e --arg group "$group" --arg generation "$generation" --argjson job "$job" \
        --argjson attempt "$attempt" '
        .group == $group and .generation == $generation and .job_id == $job and .attempt == $attempt
    ' "$OBSR_QA_ROLLOUT_CASE/sample/observation.json" >/dev/null || die 'shadow sample is not from this primary attempt'
    archive_receipt
    collector finish "$case_id" "$job" "$attempt"
    local case_dir=$OBSR_QA_ROLLOUT_CASE legacy=$OBSR_QA_ROLLOUT_CASE/legacy-input
    if jq -e '.result == "succeeded"' <<<"$row" >/dev/null; then
        "$qa" builder worker-export --archive "$case_dir/archive" --confirmed "$case_dir/confirmed.json" \
            --run "$legacy" --out "$case_dir/legacy-export" >>"$private/collector.log" 2>&1
        legacy=$case_dir/legacy-export
    else
        # Unsuccessful builds have no successful archive to export. Bind
        # the independent legacy capture to the observed worker attempt.
        jq -e --arg job "$job" --arg attempt "$attempt" --arg scenario "$scenario" '
            .scenario == $scenario and (.run_id | startswith($job + "." + $attempt + "."))
        ' "$legacy/provenance.json" >/dev/null || die 'legacy fault capture does not match the observed attempt'
    fi
    "$qa" builder seal-run --run "$legacy" --out "$bundle/legacy-$case_seq" >>"$private/collector.log" 2>&1
    "$qa" builder shadow-export --sample "$case_dir/sample" --run "$case_dir/shadow-input" \
        --out "$bundle/candidate-$case_seq" >>"$private/collector.log" 2>&1
    jq -nc --arg legacy "legacy-$case_seq/run.json" --arg candidate "candidate-$case_seq/run.json" \
        '{legacy:$legacy,candidate:$candidate}' \
        >>"$private/pairs.jsonl"
    generation_is compare
    record legacy
}

attest() {
    "$qa" builder attest --bundle "$bundle" --group "$group" --group-key "$private/group-key.json" \
        --generation "$generation" --ttl "$1" --out "$evidence" >>"$private/collector.log" 2>&1
}

drill_build() {
    local expected=$1 mode=$2
    select_case "$stage" "$(jq -c '.drill' "$plan")"
    collector begin "$case_id"
    submit
    poll "$build_timeout" terminal
    jq -e --arg worker "$unit" '.committed and .result == "succeeded" and .worker == $worker' \
        <<<"$row" >/dev/null || die 'drill job was not successfully committed by the host worker'
    engine_is "$expected"
    if [[ $mode == compare ]]; then
        poll "$build_timeout" sample_ready
        sudo -n mv -T -- "$private/capture/sample" "$OBSR_QA_ROLLOUT_CASE/sample"
        sudo -n chown -R -- "$(id -u):$(id -g)" "$OBSR_QA_ROLLOUT_CASE/sample"
        jq -e --arg group "$group" --arg generation "$generation" --argjson job "$job" \
            --argjson attempt "$attempt" '
            .group == $group and .generation == $generation and .job_id == $job and .attempt == $attempt
        ' "$OBSR_QA_ROLLOUT_CASE/sample/observation.json" >/dev/null ||
            die 'matching compare assignment did not produce the expected shadow sample'
    fi
    poll 60 idle_worker
    if [[ $mode != compare ]] && sample_ready; then
        die 'non-compare assignment produced an unexpected shadow sample'
    fi
    archive_receipt
    generation_is "$mode"
    collector finish "$case_id" "$job" "$attempt"
    record "$expected"
}

started_build() {
    observe_job
    jq -e --arg worker "$unit" '.state == "building" and .started and .worker == $worker' <<<"$row" >/dev/null
}

idle_worker() {
    local cg pid
    cg=$(sudo -n systemctl show --property=ControlGroup --value "$unit") || return 1
    pid=$(sudo -n systemctl show --property=MainPID --value "$unit") || return 1
    [[ $cg == /* && $pid =~ ^[1-9][0-9]*$ ]] || return 1
    sudo -n find "/sys/fs/cgroup$cg" -name cgroup.procs -exec cat {} + |
        awk -v pid="$pid" '$0 != pid { extra=1 } $0 == pid { seen=1 } END { exit !(seen && !extra) }'
}

stop_resume() {
    stage=stop-resume
    select_case "$stage" "$(jq -c '.drill' "$plan")"
    collector begin "$case_id"
    submit
    poll "$build_timeout" started_build
    local fenced=$attempt
    control stop
    control status | jq -e '.state.stopped' >/dev/null
    poll "$build_timeout" idle_worker
    # Keep the gateway connected while stopped. A fenced attempt cannot
    # commit, and a newer offer must not start building before resume.
    local end=$((SECONDS + 15)) inventory
    while (( SECONDS < end )); do
        observe_job
        jq -e --argjson fenced "$fenced" '
            . != {} and (.committed | not) and (.attempt <= $fenced or (.started | not))
        ' <<<"$row" >/dev/null || die 'an attempt published or started while the pool was stopped'
        idle_worker || die 'worker started an executor while the pool was stopped'
        archive_quiet || die 'stopped job still has incoming or sealed results'
        inventory=$(archive_attempts)
        [[ -z $inventory ]] || die 'stopped job published a repostore archive'
        sleep 1
    done
    record fenced
    control resume
    control status | jq -e '.state.stopped | not' >/dev/null
    poll "$build_timeout" terminal
    [[ $attempt -gt $fenced ]] || die 'resumed build did not have a fresh attempt'
    jq -e --arg worker "$unit" '.committed and .result == "succeeded" and .worker == $worker' <<<"$row" >/dev/null
    poll 60 idle_worker
    if sample_ready; then
        die 'resumed legacy assignment produced an unexpected shadow sample'
    fi
    engine_is legacy
    generation_is legacy
    archive_receipt
    collector finish "$case_id" "$job" "$attempt"
    record legacy
}

drill() {
    stage=expiry
    generation_is compare
    local att=$evidence/$group.attestation.json expiry before newest short_ttl report_sha short_report_sha
    # The attestation starts at the newest measured sample, not at issuance.
    newest=$(jq -ser 'map(.completed_at) | max' "$private"/cases/*/sample/observation.json)
    short_ttl=$(( $(date +%s) - newest + 60 ))
    (( short_ttl > 0 && short_ttl < ttl )) || die 'no room for a short attestation; increase the lab TTL'
    attest "$short_ttl"
    expiry=$(jq -er '.expires_at' "$att")
    short_report_sha=$(jq -er '.report_sha256' "$att")
    while (( $(date +%s) < expiry )); do sleep 1; done
    drill_build legacy compare
    worker_log | grep -F 'QA attestation is expired, future-dated, or exceeds its TTL' >/dev/null ||
        die 'worker did not evaluate the expired attestation'

    stage=activation
    attest "$ttl"
    report_sha=$(jq -er '.report_sha256' "$att")
    [[ $report_sha == "$short_report_sha" ]] || die 'the QA report changed between expiry and activation'
    drill_build native native
    expiry=$(jq -er '.expires_at' "$att")
    before=$generation
    control status | jq -e --arg group "$group" --arg report "$report_sha" '
        [.state.audit[] | select(.action == "promote" and .id == $group and .evidence.report_sha256 == $report)] |
        length == 1' >/dev/null

    stage=rollback
    control rollback "$group"
    get_generation
    [[ $before != "$generation" ]] || die 'rollback did not invalidate the evidence generation'
    drill_build legacy legacy

    stage=replay
    # Leave the exact still-valid report and attestation bytes in place.
    # Rewrapping them for the new generation would fabricate evidence.
    (( $(date +%s) < expiry )) || die 'report expired before the replay check; increase the lab TTL'
    control compare "$group"
    drill_build legacy compare
    (( $(date +%s) < expiry )) || die 'report expiry confounded the replay check'
    worker_log | grep -F 'wrong QA attestation version or generation' >/dev/null ||
        die 'worker did not evaluate the replayed attestation'
    control status | jq -e '[.state.audit[] | select(.action == "promote")] | length == 1' >/dev/null
    control rollback "$group"
    get_generation
    stop_resume
    control stop
    sudo -n systemctl stop "$unit"
}

run() {
    local osc=${OBSR_QA_ROLLOUT_OSC:-}
    [[ $osc == /* && -f $osc && -x $osc ]] ||
        die 'set OBSR_QA_ROLLOUT_OSC to the absolute path of the executable obsr-osc file; build it with: cargo build --locked -p obsr-osc'
    preflight
    stage=lab-setup
    trap cleanup EXIT
    trap 'exit 143' TERM
    trap 'exit 130' INT
    hosts
    owned_cluster
    [[ -x $qa && $qa == /* && -x $worker && $worker == /* ]] ||
        die 'build the checkout obsr-worker and obsr-compat-qa binaries or supply their absolute paths'
    [[ $ttl =~ ^[1-9][0-9]{1,5}$ && $build_timeout =~ ^[1-9][0-9]{0,4}$ ]] ||
        die 'TTL and build timeout must be positive seconds (TTL >= 10)'
    export OBSR_QA_ROLLOUT_PRIVATE=$private OBSR_QA_ROLLOUT_CA=$state/ca.crt \
        OBSR_QA_ROLLOUT_API=https://api.obsr.localhost:8443 KUBECONFIG=$state/kubeconfig \
        OBSR_QA_ROLLOUT_WORKER_UNIT=$unit OBSR_QA_ROLLOUT_REPOSTORE=$repostore-0
    if [[ $1 == only-drill ]]; then
        [[ -s $bundle/bundle.json && -s $config ]] || die 'no live collected bundle; run kind run first'
        worker_ready || die 'drill requires the live worker and active comparison generation'
        group=$(control status | jq -er '.groups | keys | .[0]')
        export OBSR_QA_ROLLOUT_GROUP=$group
        get_generation
        observer=yes
    else
        [[ ! -e $config ]] || die 'this lab has already run; use a fresh Kind cluster/work directory'
        setup_worker
        local entry index=0
        while IFS= read -r entry; do
            index=$((index + 1))
            collect_pair "$index" "$entry"
        done < <(jq -c '.cases[]' "$plan")
        jq -s --slurpfile plan "$plan" \
            '{schema_version:1, pairs:., exceptions:($plan[0].exceptions // [])}' \
            "$private/pairs.jsonl" >"$bundle/bundle.json"
        if [[ $1 == collect-only ]]; then
            collector stop
            observer=
            trap - EXIT TERM INT
            stage=compare
            status READY 'Measured bundle collected; run drill before treating the controls as qualified.'
            return
        fi
    fi
    drill
}

[[ $work == /* && $report == /* ]] || die 'work and report directories must be absolute'
case ${1:-}:${2:-} in
    local:*)
        shift
        exec bash "$here/builder-rollout-local.sh" "$@"
        ;;
    preflight:) [[ $# == 1 ]] || usage; preflight ;;
    kind:up) [[ $# == 2 ]] || usage; up ;;
    kind:run)
        case $#:${3:-} in
            2:) run all ;;
            3:--collect-only) run collect-only ;;
            *) usage ;;
        esac
        ;;
    kind:down) [[ $# == 2 ]] || usage; down ;;
    drill:) [[ $# == 1 ]] || usage; run only-drill ;;
    *) usage ;;
esac
