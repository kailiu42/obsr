#!/usr/bin/env bash
set -Eeuo pipefail
# Credentials and raw audit output stay out of both the report and the console.
set +avx
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
cd -- "$repo"
kind_dir=$repo/deploy/kind
kind_script=$kind_dir/obsr-kind.sh
state=$kind_dir/.state
engine=${KIND_EXPERIMENTAL_PROVIDER:-docker}
export KIND_EXPERIMENTAL_PROVIDER=$engine
domain=${OBSR_DEV_DOMAIN:-obsr.localhost}
work=$repo/target/compat/mcp
report=${OBSR_MCP_REPORT_DIR:-$work/report}
tag=smoke
image_targets=(admin backend api webui mcp publisher worker)
metadata=/.well-known/oauth-protected-resource
namespace=obsr-mcp-fixtures
debug_secret=obsr-mcp-e2e-diagnostics

die() { printf 'mcp e2e: %s\n' "$*" >&2; exit 1; }
stage() { printf '\n==> %s\n' "$*"; }
k() { kubectl --context kind-obsr-dev "$@"; }
h() { helm --kube-context kind-obsr-dev "$@"; }
qa() { cargo run -p obsr-compat-qa --locked -- --report-dir "$report" "$@"; }

usage() {
    printf 'Usage: %s {all|debian|routes|keycloak|diagnostics|dev|compare|controls|request-lifecycle} [--skip-build]\n' "$0"
    printf 'Requires an unused obsr-dev cluster name and checkout Kind state.\n'
    printf 'On the host, map api/build/id/mcp/storage/download/worker.%s to 127.0.0.1.\n' "$domain"
    printf 'Install kind, kubectl and Helm as described in deploy/kind/README.md.\n'
    printf 'Options: OBSR_DEV_DOMAIN, OBSR_MCP_REPORT_DIR, OBSR_MCP_OSC,\n'
    printf '         KIND_EXPERIMENTAL_PROVIDER. --skip-build reuses OBSR images tagged smoke.\n'
    printf 'all/debian: OBSR_MCP_NATIVE_ENV is a trusted env file for a separate disposable MCP/userns Pod deployment.\n'
    printf 'It exports OBSR_MCP_{URL,API_URL,BFF_URL,ISSUER,DOWNLOAD_URL,CA,NATIVE_KUBECONFIG} and fixture admin/Alice passwords.\n'
    printf 'Use local HTTPS endpoints resolvable by curl and osc; Native config is read-only except fixture projects.\n'
}

case ${1:-} in
    all|debian|routes|keycloak|diagnostics|dev|compare|controls|request-lifecycle)
        [[ $# == 1 || ( $# == 2 && $2 == --skip-build ) ]] || die 'only --skip-build is supported' ;;
    -h|--help) usage; exit ;;
    *) usage >&2; exit 2 ;;
esac

mode=$1
tools=(cargo curl jq kubectl openssl "$engine")
if [[ $mode != debian ]]; then tools+=(flock getent helm kind); fi
if [[ $mode == all || $mode == debian ]]; then
    [[ -n ${OBSR_MCP_NATIVE_ENV:-} && -f $OBSR_MCP_NATIVE_ENV ]] ||
        die 'set OBSR_MCP_NATIVE_ENV to the env file for an authorized disposable native userns deployment'
    native_env=$(realpath -- "$OBSR_MCP_NATIVE_ENV")
    tools+=(cpio gpg timeout xmllint xz)
fi
if [[ $mode == all ]]; then tools+=(rpmkeys); fi
if [[ $mode == diagnostics || $mode == controls ]]; then tools+=(cpio rpmkeys); fi
case $mode in
    all|diagnostics|controls)
        [[ ${OBSR_E2E_KVM_BOOT_RPM:-} == /* && -s $OBSR_E2E_KVM_BOOT_RPM &&
           ${OBSR_E2E_KVM_BOOT_SHA256:-} =~ ^[a-f0-9]{64}$ ]] ||
            die 'native KVM builds require OBSR_E2E_KVM_BOOT_RPM and OBSR_E2E_KVM_BOOT_SHA256'
        expect_kvm=1
        ;;
    *) expect_kvm=0 ;;
esac
for tool in "${tools[@]}"; do
    command -v "$tool" >/dev/null || die "install $tool and add it to PATH"
done
if [[ $engine == podman ]]; then registry=localhost; else registry=; fi
mkdir -p -- "$work"
if [[ $mode != debian ]]; then
    for prefix in api build id mcp storage download worker; do
        getent ahostsv4 "$prefix.$domain" | awk '$1 != "127.0.0.1" { exit 1 }' ||
            die "$prefix.$domain must resolve only to 127.0.0.1 on the host"
    done
    exec {lock}>"$work/cluster.lock"
    flock --nonblock "$lock" || die "another MCP run holds this checkout's cluster lock"
    clusters=$(kind get clusters)
    if [[ -e $state ]] || grep -Fxq obsr-dev <<<"$clusters"; then
        die 'refusing to reuse an existing obsr-dev cluster or Kind state'
    fi
fi
mkdir -p -- "$report"
report=$(cd -- "$report" && pwd)
[[ -z $(find "$report" -mindepth 1 -maxdepth 1 -print -quit) ]] ||
    die "report directory is not empty: $report"
if [[ $mode == all || $mode == debian || $mode == compare || $mode == controls ]]; then
    osc_target=${CARGO_TARGET_DIR:-target}
    export OBSR_MCP_OSC=${OBSR_MCP_OSC:-$osc_target/debug/osc}
    if [[ $OBSR_MCP_OSC == "$osc_target/debug/osc" ]]; then
        cargo build -p obsr-osc --locked
    fi
    case $OBSR_MCP_OSC in /*) ;; */*) OBSR_MCP_OSC=$repo/$OBSR_MCP_OSC ;; esac
    command -v "$OBSR_MCP_OSC" >/dev/null || die 'obsr-osc is unavailable; set OBSR_MCP_OSC'
fi
private=$(mktemp -d "$work/run.XXXXXXXX")

# Reuse the compatibility harness's ownership check and down/purge handling.
export OBSR_E2E_WORK=$private
export KUBECONFIG=$state/kubeconfig
export OBSR_MCP_URL=https://mcp.$domain:8443
export OBSR_MCP_API_URL=https://api.$domain:8443
export OBSR_MCP_BFF_URL=https://build.$domain:8443
export OBSR_MCP_ISSUER=https://id.$domain:8443/realms/obsr
export OBSR_MCP_DOWNLOAD_URL=https://download.$domain:8443/repositories
export OBSR_MCP_CA=$state/ca.crt
export OBSR_MCP_RESOLVE=127.0.0.1
export OBSR_MCP_RPM_BASE=obsr-quickstart:base
export OBSR_MCP_DEB_BASE=obsr-e2e:debianbase
export OBSR_MCP_DEB_SOURCES=$private/debian
export OBSR_MCP_ARTIFACT_DIR=$private/artifacts
OBSR_MCP_PROJECT=obsr-mcp-$(openssl rand -hex 8)
export OBSR_MCP_PROJECT
unset OBSR_MCP_DEV_GRANT OBSR_MCP_FAULT OBSR_MCP_DIAG_STAGE OBSR_MCP_BOTH_STAGE
unset OBSR_MCP_SYSRQ_DISPATCH
unset OBSR_MCP_CANCELLATION_FIXTURE
unset OBSR_MCP_WRITE_DEADLINE_KIND
mkdir -p "$report/logs" "$OBSR_MCP_ARTIFACT_DIR"

cleanup() {
    local rc=$?
    trap - EXIT
    quarantine_report || rc=1
    if [[ -f $private/private/cluster-owner ]]; then
        bash "$here/env.sh" down || rc=1
    fi
    rm -rf -- "$private" || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

edge_curl() {
    curl --disable --noproxy '*' --silent --show-error --max-time 10 \
        --cacert "$OBSR_MCP_CA" "$@"
}

enroll_api_user() {
    local login=$1 token
    token=$(cat)
    [[ $token =~ ^[A-Za-z0-9._-]+$ ]] || die "missing fixture API token for $login"
    # The public API enrolls the approved identity on first authenticated use;
    # the private MCP listener intentionally only looks up existing subjects.
    printf 'header = "Authorization: Bearer %s"\n' "$token" |
        edge_curl --config - --fail --output /dev/null "$OBSR_MCP_API_URL/person/$login"
}

edge_ready() {
    local mode=$1 deadline=$((SECONDS + 120)) root=401 ro=401 path expected actual ready
    [[ $mode == both ]] || root=404
    [[ $mode != disabled ]] || ro=404
    while (( SECONDS < deadline )); do
        ready=true
        for path in / /readonly "$metadata" "$metadata/readonly"; do
            case $path in
                /) expected=$root ;;
                /readonly) expected=$ro ;;
                "$metadata") expected=$((root == 401 ? 200 : 404)) ;;
                *) expected=$((ro == 401 ? 200 : 404)) ;;
            esac
            local method=GET
            [[ $path == "$metadata"* ]] || method=POST
            actual=$(edge_curl -X "$method" -o /dev/null -w '%{http_code}' "$OBSR_MCP_URL$path") || actual=000
            if [[ $actual != "$expected" ]]; then
                ready=false
                break
            fi
        done
        [[ $ready != true ]] || return 0
        sleep 2
    done
    die "edge did not converge for $mode: $method $path returned $actual, expected $expected"
}

scrub() {
    local secret
    local -a patterns=(
        -e 's/eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/[REDACTED]/g'
        -e 's/(Bearer )[A-Za-z0-9._~+\/=-]+/\1[REDACTED]/gi'
        -e 's/("(handoff_id|confirmation_id|upload_id|access_token|refresh_token|id_token|client_secret)"[[:space:]]*:[[:space:]]*")[^"]*/\1[REDACTED]/gi'
        -e 's@(\/obsr\/v1\/handoffs\/)[A-Za-z0-9_-]+@\1[REDACTED]@g'
        -e '/-----BEGIN [A-Z ]*PRIVATE KEY-----.*-----END [A-Z ]*PRIVATE KEY-----/c\[REDACTED]'
        -e '/-----BEGIN [A-Z ]*PRIVATE KEY-----/,/-----END [A-Z ]*PRIVATE KEY-----/c\[REDACTED]'
    )
    if [[ -f $state/credentials.env && $mode != debian ]]; then
        while IFS='=' read -r _ secret; do
            [[ $secret =~ ^[0-9a-f]+$ ]] && patterns+=(-e "s/$secret/[REDACTED]/g")
        done <"$state/credentials.env"
    fi
    if [[ ${native_lane:-0} == 1 ]]; then
        patterns+=(-e "s/$OBSR_ADMIN_PASSWORD/[REDACTED]/g" -e "s/$OBSR_ALICE_PASSWORD/[REDACTED]/g")
    fi
    sed -E "${patterns[@]}"
}

# A leak is a failed observation, not a successful redaction. Keep leaked
# lines out of published evidence, even when a product failure exposes one.
canary='synthetic-handoff-secret-marker-|obsr-mcp-canary-(token-|pem-not-a-key)|b2Jzci1tY3AtY2FuYXJ5LXBlbS1ub3QtYS1rZXk=|THIS_IS_NOT_C'
leak='eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|Bearer [A-Za-z0-9._~+/=-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----'

check_logs() {
    local path=$1
    if grep -Eqi -- "$canary|$leak" "$path"; then
        printf 'mcp e2e: sensitive marker in evidence; offending evidence withheld\n' >&2
        return 1
    fi
}

quarantine_report() {
    local evidence rc=0
    while IFS= read -r -d '' evidence; do
        if ! check_logs "$evidence"; then
            # Do not upload structured evidence made invalid by redaction.
            mv -- "$evidence" "$private/quarantined-evidence"
            rc=1
        fi
    done < <(find "$report" -type f -print0)
    return "$rc"
}

capture() {
    local output=$1 rc=0
    shift
    "$@" >"$private/run.log" 2>&1 || rc=$?
    check_logs "$private/run.log" || rc=1
    scrub <"$private/run.log" | sed -E "/$canary/Id" >"$output" || return
    if (( rc != 0 )); then
        printf 'mcp e2e: command failed (%d); see %s\n' "$rc" "$output" >&2
    fi
    return "$rc"
}

collect() {
    local key=$1 component
    local out=$report/logs/$key raw=$private/$key-audit.jsonl
    mkdir -p -- "$out"
    h -n obsr get values obsr --all -o json |
        jq '{
            environment: .global.environment,
            routing: (.routing | {mode, layout, publicPort}),
            mcp: (.mcp | {enabled, endpoints, replicas, devDebug: (.devDebug | {enabled, namespaces, grants})})
        }' >"$out/helm.json" || return
    k -n obsr get pods -o json |
        jq '[.items[] | {pod: .metadata.name, containers: [.status.containerStatuses[]? | {name, image, imageID}]}]' \
        >"$out/images.json" || return
    : >"$raw"
    for component in api mcp; do
        k -n obsr logs -l "app.kubernetes.io/instance=obsr,app.kubernetes.io/component=$component" \
            --all-containers --tail=-1 --request-timeout=30s >>"$raw" || return
    done
    local rc=0
    check_logs "$raw" || rc=1
    scrub <"$raw" | sed -E "/$canary/Id" >"$out/audit.jsonl" || return
    return "$rc"
}

failed=0
run_phase() {
    local phase=$1 key=${2:-$1}
    local OBSR_MCP_REPOSTORE_SHARDS OBSR_MCP_METRICS_SOURCE
    if [[ $key == faults-baseline ]]; then
        OBSR_MCP_REPOSTORE_SHARDS=$(h -n obsr get values obsr --all -o json |
            jq -er '.repostore.shards | length | select(. > 0)')
        export OBSR_MCP_REPOSTORE_SHARDS
        OBSR_MCP_METRICS_SOURCE=$(k -n obsr get deployment/obsr-api -o json |
            jq -er '.spec.template.spec.containers[] | select(.name == "api") |
                if ((.envFrom // []) | length) == 0 and
                    all(.env[]?; .name != "OBSR_DIAGNOSTICS_METRICS_URL")
                then "unconfigured" else "not_observed" end')
        export OBSR_MCP_METRICS_SOURCE
    fi
    phase_ok=true
    stage "Run $key contract"
    if ! capture "$report/logs/$key.log" qa mcp run --phase "$phase"; then
        failed=1
        phase_ok=false
    fi
    if ! collect "$key"; then failed=1; fi
    case $key in
        faults-baseline|dev-admin)
            if ! OBSR_MCP_EGRESS_LOG="$report/logs/$key/audit.jsonl" \
                capture "$report/logs/$key-native-egress.log" qa mcp native-egress --phase "$key"; then
                failed=1
                phase_ok=false
            fi
            ;;
    esac
}

verify_egress() {
    local phase=$1
    if ! OBSR_MCP_EGRESS_LOG="$report/logs/$phase/audit.jsonl" \
        capture "$report/logs/$phase-egress.log" qa mcp egress --phase "$phase"; then
        failed=1
    fi
}

deploy_phase() {
    local mode=$1
    shift
    stage "Deploy $mode"
    if ! "$kind_script" deploy "${values[@]}" "$@" --wait --timeout 5m; then
        # Helm keeps failed migration hooks until cleanup. Capture their
        # redacted logs now, before the owning cluster is removed.
        if k -n obsr get job/obsr-migrate >/dev/null 2>&1; then
            capture "$report/logs/deploy-$mode-migrate.log" \
                k -n obsr logs job/obsr-migrate --all-containers --tail=100 || true
        fi
        return 1
    fi
    k -n obsr rollout status deployment/obsr-api --timeout=180s
    if [[ $mode != disabled ]]; then
        k -n obsr rollout status deployment/obsr-mcp --timeout=180s
    fi
    edge_ready "$mode"
}

primary() {
    k -n obsr-deps get pod -l cnpg.io/cluster=obsr-pg,cnpg.io/instanceRole=primary -o json |
        jq -er '[.items[] | select(.metadata.deletionTimestamp == null)] |
            select(length == 1) | .[0].metadata.name'
}

pg() {
    local pod=$1
    shift
    k -n obsr-deps exec -i "$pod" -c postgres -- \
        psql --no-psqlrc -v ON_ERROR_STOP=1 -U postgres -d obsr "$@"
}

require_owned_kind() {
    local owner control node_ca config_ca
    owner=$(<"$private/private/cluster-owner")
    [[ $owner =~ ^[0-9a-f]{64}$ ]] || die 'missing owned Kind node'
    control=$("$engine" container inspect obsr-dev-control-plane |
        jq -er 'select(length == 1) | .[0] |
            select(.State.Running and .Config.Labels["io.x-k8s.kind.cluster"] == "obsr-dev") | .Id')
    [[ $control == "$owner" ]] || die 'expected the owned Kind control plane'
    node_ca=$("$engine" exec "$control" cat /etc/kubernetes/pki/ca.crt | sha256sum)
    config_ca=$(k config view --minify --flatten --raw -o json |
        jq -er '.clusters[0].cluster | select(.["insecure-skip-tls-verify"] != true) |
            .["certificate-authority-data"] | strings | select(length > 0)' |
        base64 --decode | sha256sum)
    [[ $node_ca == "$config_ca" ]] || die 'owned Kind kubeconfig CA mismatch'
}

principal_evidence() {
    local pg_primary subject id
    require_owned_kind
    subject=$(jq -er '[.users[] | select(.username == "admin") | .id] |
        select(length == 1) | .[0] | strings | select(length > 0)' "$kind_dir/keycloak/obsr-realm.json")
    pg_primary=$(primary)
    k -n obsr-deps wait --for=condition=Ready "pod/$pg_primary" --timeout=20s >/dev/null
    id=$(pg "$pg_primary" -qAtw -h /controller/run \
        -v "issuer=$OBSR_MCP_ISSUER" -v "subject=$subject" <<'SQL'
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SELECT u.id::text
FROM public.users AS u JOIN public.user_identities AS i ON i.user_id = u.id
WHERE u.login = 'admin' AND u.suspended_at IS NULL
  AND i.issuer = :'issuer' AND i.subject = :'subject';
COMMIT;
SQL
    )
    [[ $id =~ ^[1-9][0-9]{0,18}$ ]] || die 'expected exactly one fixture admin subject ID'
    jq -n --arg fixture "$OBSR_MCP_PROJECT" --arg subject_id "$id" \
        '{fixture: $fixture, login: "admin", subject_id: $subject_id}' \
        >"$OBSR_MCP_ARTIFACT_DIR/current-principal.json"
}

request_lifecycle() {
    require_owned_kind
    OBSR_MCP_CANCELLATION_FIXTURE=$here/mcp-cancellation-fixture.sh \
        capture "$report/logs/cancel-stream.log" qa mcp cancel-stream || failed=1
    OBSR_MCP_WRITE_DEADLINE_KIND=1 \
        capture "$report/logs/write-deadline.log" qa mcp write-deadline || failed=1
}

machine_identities() {
    local pg_primary client login subject
    pg_primary=$(primary)
    # MCP audiences cannot log in at the API. Link the two non-admin fixture
    # identities from the local realm before exercising the public MCP edge.
    while read -r client login; do
        subject=$(jq -er --arg client "$client" '
            [.users[] | select(.serviceAccountClientId == $client) | .id] |
            select(length == 1) | .[0]
        ' "$kind_dir/keycloak/obsr-realm.json")
        pg "$pg_primary" -v "issuer=$OBSR_MCP_ISSUER" -v "login=$login" -v "subject=$subject" <<'SQL'
WITH machine AS (INSERT INTO users (login) VALUES (:'login') RETURNING id)
INSERT INTO user_identities (issuer, subject, user_id)
SELECT :'issuer', :'subject', id FROM machine;
SQL
    done <<EOF
obsr-mcp-ci obsr-mcp-machine
obsr-mcp-ci-readonly obsr-mcp-machine-ro
EOF
}

trigger_key() {
    # Match the P2 fixture: use a disposable encryption key separate from the
    # session key ring. The API chart does not expose an extra Secret mount.
    openssl rand -base64 32 |
        k -n obsr create secret generic obsr-e2e-trigger-key --from-file=key=/dev/stdin
    k -n obsr patch deployment obsr-api --type strategic --patch \
        '{"spec":{"template":{"spec":{"containers":[{"name":"api","volumeMounts":[{"name":"e2e-trigger","mountPath":"/etc/obsr/secrets/e2e-trigger","readOnly":true}]}],"volumes":[{"name":"e2e-trigger","secret":{"secretName":"obsr-e2e-trigger-key","defaultMode":288}}]}}}}'
    values+=(--set-string api.config.trigger_tokens.active_kid=e2e
        --set-string 'api.config.trigger_tokens.keys[0].kid=e2e'
        --set-string 'api.config.trigger_tokens.keys[0].key_file=/etc/obsr/secrets/e2e-trigger/key')
}

dev_database() {
    local password pg_primary
    pg_primary=$(primary)
    k create namespace "$namespace"
    password=$(openssl rand -hex 32)
    # No password on the kubectl or psql command line. The generated value is hex.
    {
        printf "CREATE ROLE obsr_dev_diagnostics LOGIN PASSWORD '%s';\n" "$password"
        cat <<'SQL'
ALTER ROLE obsr_dev_diagnostics SET default_transaction_read_only = on;
GRANT CONNECT ON DATABASE obsr TO obsr_dev_diagnostics;
GRANT USAGE ON SCHEMA obsr_dev_diagnostics TO obsr_dev_diagnostics;
GRANT SELECT ON obsr_dev_diagnostics.activity, obsr_dev_diagnostics.locks,
    obsr_dev_diagnostics.backlog TO obsr_dev_diagnostics;
SET ROLE obsr_dev_diagnostics;
SELECT count(*) IS NOT NULL AS can_read_view FROM obsr_dev_diagnostics.backlog;
DO $$
BEGIN
  IF has_table_privilege('public.build_jobs', 'SELECT') OR
     has_table_privilege('public.events', 'SELECT') OR
     has_table_privilege('public.event_consumers', 'SELECT') THEN
    RAISE EXCEPTION 'diagnostics role can read an application table';
  END IF;
  BEGIN
    PERFORM 1 FROM public.build_jobs LIMIT 1;
    RAISE EXCEPTION 'diagnostics role selected an application table';
  EXCEPTION WHEN insufficient_privilege THEN
    RAISE NOTICE 'diagnostics role denied application-table read';
  END;
END
$$;
SQL
    } | pg "$pg_primary" >"$private/dev-db.log" 2>&1 ||
        die 'could not provision PostgreSQL diagnostics or prove its privileges'
    # PostgreSQL could echo a failed CREATE ROLE statement. Never publish it.
    if ! grep -Fq 'diagnostics role denied application-table read' "$private/dev-db.log"; then
        die 'did not observe PostgreSQL denying the diagnostics role access to base tables'
    fi
    printf '%s\n' 'Diagnostic view query succeeded; application-table read was denied.' >"$report/logs/dev-db.txt"
    printf '%s' "$password" | k -n obsr create secret generic "$debug_secret" --from-file=password=/dev/stdin
}

dev_pg_fixture() {
    if ! pg "$1" -q >"$private/dev-pg-fixture.log" 2>&1 <<'SQL'
BEGIN;
SET LOCAL statement_timeout = '10s';
CREATE SCHEMA obsr_mcp_pg_fixture;
CREATE TABLE obsr_mcp_pg_fixture.lock_a (id integer);
CREATE TABLE obsr_mcp_pg_fixture.lock_b (id integer);
WITH project AS (
    INSERT INTO public.projects (name, src_shard_id, repo_shard_id)
    VALUES ('obsr-mcp-pg-fixture',
        (SELECT id FROM public.storage_shards WHERE kind = 'src' ORDER BY id LIMIT 1),
        (SELECT id FROM public.storage_shards WHERE kind = 'repo' ORDER BY id LIMIT 1))
    RETURNING id, repo_shard_id
), repo AS (
    INSERT INTO public.repositories (project_id, name)
    SELECT id, 'fixture' FROM project
    RETURNING id, project_id
)
INSERT INTO public.build_jobs (repository_id, arch, package_name, repo_shard_id,
    job_name, srcmd5, versrel, bcnt, buildinfo, epoch, state)
SELECT repo.id, 'x86_64', 'fixture-' || n, project.repo_shard_id,
    'fixture-' || n, repeat('0', 32), '1-1', 1, '<buildinfo/>', 1, 'cancelled'
FROM repo JOIN project ON project.id = repo.project_id CROSS JOIN generate_series(1, 3) AS n;

-- A cursor past all real events stays at zero pending while other groups move.
INSERT INTO public.event_consumers (name, last_tx_id, last_id)
SELECT 'obsr-mcp-pg-fixture-' || n, '18446744073709551615', 0
FROM generate_series(1, 5) AS n;
COMMIT;
SQL
    then
        die 'could not seed the PostgreSQL diagnostic fixture'
    fi
}

dev_pg_evidence() {
    if ! pg "$1" -qAt >"$OBSR_MCP_ARTIFACT_DIR/dev-pg.json" 2>"$private/dev-pg-evidence.log" <<'SQL'
SET statement_timeout = '10s';
SELECT count(*) AS cancelled_jobs
FROM public.build_jobs AS j
JOIN public.repositories AS r ON j.repository_id = r.id
JOIN public.projects AS p ON r.project_id = p.id
WHERE p.name = 'obsr-mcp-pg-fixture' AND j.state = 'cancelled'
\gset
SELECT count(*) AS drained_consumers
FROM public.event_consumers AS c
WHERE c.name IN (SELECT 'obsr-mcp-pg-fixture-' || n FROM generate_series(1, 5) AS n)
    AND NOT EXISTS (SELECT FROM public.events AS e WHERE (e.tx_id, e.id) > (c.last_tx_id, c.last_id))
\gset
SELECT count(*) AS active_recent
FROM pg_catalog.pg_stat_activity
WHERE pid = pg_backend_pid() AND state = 'active' AND wait_event_type IS NULL
    AND state_change > statement_timestamp() - interval '1 second'
\gset
SET ROLE obsr_dev_diagnostics;
WITH held AS (
    SELECT l.pid
    FROM pg_catalog.pg_locks AS l
    JOIN pg_catalog.pg_class AS c ON c.oid = l.relation
    JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
    WHERE n.nspname = 'obsr_mcp_pg_fixture' AND c.relname IN ('lock_a', 'lock_b')
        AND l.database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
        AND l.mode = 'ShareRowExclusiveLock' AND l.granted
)
SELECT json_build_object(
    'activity_hidden', (SELECT count(DISTINCT a.pid) FROM held JOIN pg_catalog.pg_stat_activity AS a
        USING (pid) WHERE a.state IS NULL AND a.wait_event_type IS NULL AND a.state_change IS NULL),
    'activity_active_recent', :'active_recent'::integer,
    'locks_held', (SELECT count(*) FROM held),
    'backlog_cancelled_jobs', :'cancelled_jobs'::integer,
    'backlog_drained_consumers', :'drained_consumers'::integer
);
SQL
    then
        die 'could not capture independent PostgreSQL diagnostic evidence'
    fi
}

dev_pg_cleanup() {
    if ! pg "$1" -q >"$private/dev-pg-cleanup.log" 2>&1 <<'SQL'
BEGIN;
SET LOCAL statement_timeout = '10s';
DELETE FROM public.event_consumers
WHERE name IN (SELECT 'obsr-mcp-pg-fixture-' || n FROM generate_series(1, 5) AS n);
DELETE FROM public.projects WHERE name = 'obsr-mcp-pg-fixture';
DROP TABLE obsr_mcp_pg_fixture.lock_a, obsr_mcp_pg_fixture.lock_b;
DROP SCHEMA obsr_mcp_pg_fixture;
COMMIT;
SQL
    then
        die 'could not remove the PostgreSQL diagnostic fixture'
    fi
}

dev_kube_fixture() (
    # shellcheck source=/dev/null
    source "$kind_dir/versions.env"
    local job=obsr-mcp-dev-probe job_uid pod pod_name pod_uid events deadline
    local public='OBSR dev fixture ready' canary_line='token=obsr-mcp-canary-token-33d6eeaf6c01776beb36'
    k -n "$namespace" create -f - <<EOF
apiVersion: batch/v1
kind: Job
metadata:
  name: $job
spec:
  backoffLimit: 0
  template:
    metadata:
      labels:
        app.kubernetes.io/name: obsr-source-service-job
        app.kubernetes.io/instance: obsr
    spec:
      automountServiceAccountToken: false
      restartPolicy: Never
      containers:
        - name: service
          image: $CHECK_FS_IMAGE
          command: [/bin/sh, -c]
          args:
            - printf '%s\n' '$public' '$canary_line'
EOF
    k -n "$namespace" wait --for=condition=Complete "job/$job" --timeout=120s
    job_uid=$(k -n "$namespace" get "job/$job" -o json |
        jq -er '.metadata.uid | strings | select(length > 0)')
    pod=$(k -n "$namespace" get pods -l "batch.kubernetes.io/job-name=$job" -o json |
        jq -ce --arg job "$job" --arg uid "$job_uid" '
            [.items[] | select(.status.phase == "Succeeded") |
                select(any(.metadata.ownerReferences[];
                    .controller == true and .kind == "Job" and .name == $job and .uid == $uid))] |
            select(length == 1) | .[0].metadata |
            select(.uid | strings | length > 0) |
            {namespace, name, uid, owner_job: {name: $job, uid: $uid}}')
    pod_name=$(jq -er '.name' <<<"$pod")
    pod_uid=$(jq -er '.uid' <<<"$pod")

    # The canary must actually reach the underlying log. Do not publish that log.
    k -n "$namespace" logs "pod/$pod_name" -c service >"$private/dev-kube.log"
    if ! grep -Fxq -- "$public" "$private/dev-kube.log" ||
        ! grep -Fxq -- "$canary_line" "$private/dev-kube.log"; then
        die 'kubectl logs did not contain both fixture lines'
    fi

    # Events are written asynchronously. Keep only safe projections and
    # require real events tied to both Job and Pod UIDs before proceeding.
    deadline=$((SECONDS + 30))
    while :; do
        events=$(k get --raw "/api/v1/namespaces/$namespace/events" --request-timeout=5s |
            jq -c --arg pod "$pod_name" --arg pod_uid "$pod_uid" \
                --arg job "$job" --arg job_uid "$job_uid" '
                [.items[] | select(.type == "Normal") |
                    select((.reason == "Started" and .involvedObject.kind == "Pod"
                            and .involvedObject.name == $pod and .involvedObject.uid == $pod_uid)
                        or (.reason == "SuccessfulCreate" and .involvedObject.kind == "Job"
                            and .involvedObject.name == $job and .involvedObject.uid == $job_uid)) |
                    {type, reason, involved: (.involvedObject | {kind, name, uid})}]')
        if jq -e 'any(.[]; .reason == "Started") and any(.[]; .reason == "SuccessfulCreate")' \
            >/dev/null <<<"$events"; then
            break
        fi
        (( SECONDS < deadline )) || die 'kubectl did not observe both fixture events'
        sleep 1
    done
    jq -n --argjson pod "$pod" --argjson events "$events" '{pod: $pod, events: $events}' \
        >"$OBSR_MCP_ARTIFACT_DIR/dev-kube.json"
)

dev_permissions() {
    local check_ns verb resource want actual rc
    while read -r check_ns verb resource want; do
        rc=0
        actual=$(k -n "$check_ns" auth can-i "$verb" "$resource" \
            --as=system:serviceaccount:obsr:obsr-api \
            --as-group=system:serviceaccounts --as-group=system:serviceaccounts:obsr \
            --as-group=system:authenticated) || rc=$?
        if [[ $actual != "$want" || ( $want == yes && $rc != 0 ) || ( $want == no && $rc != 1 ) ]]; then
            die "development diagnostics permission $check_ns $verb $resource: expected $want, got $actual"
        fi
        printf '%s %s %s: %s\n' "$check_ns" "$verb" "$resource" "$actual"
    done <<EOF
$namespace list pods yes
$namespace list events yes
$namespace get secrets no
$namespace list secrets no
$namespace list configmaps no
obsr-deps list pods no
$namespace create pods no
$namespace delete pods no
EOF
}

dev_checks() {
    local grant pg_primary holder_in holder_out holder_pid ready
    dev_database
    pg_primary=$(primary)
    dev_pg_fixture "$pg_primary"
    for grant in alice admin; do
        deploy_phase both --set-string global.environment=dev --set mcp.devDebug.enabled=true \
            --set-string "mcp.devDebug.grants[0]=$grant"
        dev_permissions >"$report/logs/dev-$grant-rbac.txt"
        if [[ $grant == admin ]]; then
            dev_kube_fixture
            # Hold only synthetic relations while the independently sampled
            # expectations are checked. EOF also rolls back this transaction.
            coproc DEV_PG_HOLDER { pg "$pg_primary" -qAt 2>"$private/dev-pg-holder.log"; }
            holder_in=${DEV_PG_HOLDER[1]} holder_out=${DEV_PG_HOLDER[0]} holder_pid=$DEV_PG_HOLDER_PID
            printf '%s\n' 'BEGIN;' "SET LOCAL lock_timeout = '5s';" \
                'LOCK TABLE obsr_mcp_pg_fixture.lock_a, obsr_mcp_pg_fixture.lock_b IN SHARE ROW EXCLUSIVE MODE;' \
                '\echo ready' >&"$holder_in"
            read -r -t 10 -u "$holder_out" ready && [[ $ready == ready ]] ||
                die 'PostgreSQL diagnostic lock fixture did not become ready'
            dev_pg_evidence "$pg_primary"
        fi
        OBSR_MCP_DEV_GRANT=$grant run_phase dev "dev-$grant"
    done
    printf 'ROLLBACK;\n\\q\n' >&"$holder_in"
    wait "$holder_pid" || die 'PostgreSQL diagnostic lock fixture did not exit cleanly'
    dev_pg_cleanup "$pg_primary"
}

fault() (
    local ns=$1 name=$2 key=$3 replicas selector
    failed=0
    replicas=$(k -n "$ns" get deployment "$name" -o jsonpath='{.spec.replicas}')
    [[ $replicas =~ ^[1-9][0-9]*$ ]] || die "$name was not running before fault injection"
    selector=$(k -n "$ns" get deployment "$name" -o json |
        jq -er '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",") | select(length > 0)')
    restore() {
        local rc=$?
        trap - EXIT
        k -n "$ns" scale deployment "$name" --replicas="$replicas" || rc=1
        k -n "$ns" rollout status "deployment/$name" --timeout=300s || rc=1
        exit "$rc"
    }
    trap restore EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    k -n "$ns" scale deployment "$name" --replicas=0
    local pods
    pods=$(k -n "$ns" get pods -l "$selector" -o name)
    if [[ -n $pods ]]; then
        k -n "$ns" wait --for=delete pods -l "$selector" --timeout=180s
    fi
    [[ -z $(k -n "$ns" get pods -l "$selector" -o name) ]] || die "$name still has live Pods"
    export OBSR_MCP_FAULT=$key
    if [[ $key == valkey ]]; then export OBSR_MCP_DIAG_STAGE=valkey-down; fi
    if [[ $key == keycloak ]]; then
        OBSR_MCP_FAULT=keycloak-warm run_phase faults faults-keycloak-warm
        # The verifier belongs to the API process. Restart it with the IdP
        # still offline and wait for the new API Pods before probing cold JWKS.
        k -n obsr rollout restart deployment/obsr-api
        k -n obsr rollout status deployment/obsr-api --timeout=120s
        OBSR_MCP_FAULT=keycloak-cold run_phase faults faults-keycloak-cold
    else
        run_phase faults "faults-$key"
    fi
    (( failed == 0 )) || : >"$private/fault-contract-failed"
)

keycloak_fault() {
    OBSR_MCP_FAULT=keycloak-prepare run_phase faults faults-keycloak-prepare
    [[ $phase_ok == true ]] || die 'could not prove both endpoints before the IdP outage'
    fault obsr-deps obsr-keycloak keycloak
    if [[ -f $private/fault-contract-failed ]]; then failed=1; fi
    edge_curl --fail --retry 10 --retry-all-errors --retry-max-time 45 \
        "$OBSR_MCP_ISSUER/.well-known/openid-configuration" |
        jq -e --arg issuer "$OBSR_MCP_ISSUER" '.issuer == $issuer' >/dev/null
    OBSR_MCP_FAULT=keycloak-recovered run_phase faults faults-keycloak-recovered
}

ingress_routes() {
    local ns
    stage 'Switch Traefik to Ingress-only'
    for ns in obsr obsr-deps; do
        k -n kube-system get secret obsr-dev-tls -o json | jq --arg ns "$ns" '{
            apiVersion, kind, type, data,
            metadata: {name: .metadata.name, namespace: $ns}
        }' | k apply --server-side -f -
    done
    # Keycloak normally has only an HTTPRoute. Keep the same issuer when
    # removing the Gateway provider so that both API and client can validate it.
    k -n obsr-deps create ingress obsr-mcp-e2e-keycloak --class=obsr \
        --rule="id.$domain/realms/obsr*=obsr-keycloak:8080,tls=obsr-dev-tls" \
        --rule="id.$domain/resources*=obsr-keycloak:8080,tls=obsr-dev-tls"
    h -n kube-system upgrade rke2-traefik "$state/traefik.tgz" --reuse-values \
        --set providers.kubernetesGateway.enabled=false --set providers.kubernetesIngress.enabled=true \
        --set ingressClass.enabled=true --set ingressClass.isDefaultClass=false --set-string ingressClass.name=obsr \
        --wait --timeout 5m
    k -n kube-system rollout status daemonset -l app.kubernetes.io/name=rke2-traefik --timeout=180s
    deploy_phase both --set routing.mode=ingress --set routing.ingress.preset=traefik \
        --set-string routing.ingress.className=obsr --set-string routing.ingress.tlsSecret=obsr-dev-tls
    k -n obsr get ingress obsr-mcp -o json |
        jq -e '[.spec.rules[].http.paths[] | select(.pathType == "Exact") | .path] | sort == [
            "/", "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/readonly", "/readonly"
        ]' >/dev/null
}

ingress_and_disabled() {
    local original_revision
    original_revision=$(h -n kube-system history rke2-traefik -o json |
        jq -er '[.[] | select(.status == "deployed")] | select(length == 1) | .[0].revision')
    ingress_routes
    run_phase ingress
    h -n kube-system rollback rke2-traefik "$original_revision" --wait --timeout 5m
    k -n kube-system wait --for=condition=Programmed gateway/obsr --timeout=120s
    deploy_phase disabled --set mcp.enabled=false
    run_phase disabled
}

verify_artifacts() {
    local format=$1 name leap debian dir=$private/install
    local -a files
    mkdir -p "$dir"
    case $format in
        rpm) files=(hello.rpm pubkey.asc repomd.xml repomd.xml.asc repomd.xml.key) ;;
        deb) files=(obsr-support.deb deb-pubkey.asc deb-Release deb-Release.gpg deb-Packages) ;;
    esac
    for name in "${files[@]}"; do
        cp "$OBSR_MCP_ARTIFACT_DIR/$name" "$dir/" || return
    done
    if [[ $format == rpm ]]; then
        leap=$(sed -n 's/^leap = "\(.*\)"$/\1/p' "$here/images.toml")
        "$engine" run --rm --network none -v "$dir:/input:ro" \
            -v "$here/container/verify-signature.sh:/verify.sh:ro" "$leap" sh -ec '
            sh /verify.sh rpm
            sh /verify.sh repomd
            rpm --import /input/pubkey.asc
            rpm -i /input/hello.rpm
            test "$(obsr-e2e-hello)" = "Hello from OBSR 1.0"
        '
        return
    fi
    debian=$(sed -n 's/^debian = "\(.*\)"$/\1/p' "$here/images.toml")
    "$engine" run --rm -i -v "$dir:/input:ro" "$debian" sh -eu <<'VERIFY'
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
apt-get -o APT::Update::Error-Mode=any update -qq
apt-get install -y -qq --no-install-recommends gpg gpgv
gpg --batch --dearmor -o /tmp/obsr-keyring.gpg /input/deb-pubkey.asc
gpgv --keyring /tmp/obsr-keyring.gpg /input/deb-Release.gpg /input/deb-Release

index_hash=$(sha256sum /input/deb-Packages)
size=$(wc -c </input/deb-Packages)
awk -v hash="${index_hash%% *}" -v size="$size" '
    /^[^[:space:]]/ { sha256 = ($0 == "SHA256:") }
    sha256 && $1 == hash && $2 == size && ($3 == "Packages" || $3 == "./Packages") { n++ }
    END { exit(n != 1) }
' /input/deb-Release

package_hash=$(sha256sum /input/obsr-support.deb)
size=$(wc -c </input/obsr-support.deb)
awk -v hash="${package_hash%% *}" -v size="$size" '
    BEGIN { RS=""; FS="\n" }
    {
        package = digest = bytes = 0
        for (i = 1; i <= NF; i++) {
            if ($i == "Package: obsr-support") package = 1
            if ($i == "SHA256: " hash) digest = 1
            if ($i == "Size: " size) bytes = 1
        }
        if (package && digest && bytes) n++
    }
    END { exit(n != 1) }
' /input/deb-Packages

dpkg -i /input/obsr-support.deb
test "$(cat /usr/share/obsr-support/message.txt)" = "support=1"
VERIFY
}

rust_osc_build() (
    # Subshell-scoped variables remain available to the EXIT cleanup on return.
    format=$1
    dir=$private/osc-rust-$format
    project=$OBSR_MCP_PROJECT:rust-$format
    case $format in
        rpm)
            base=$OBSR_MCP_RPM_BASE
            package=obsr-e2e-hello
            conf=$dir/prjconf
            source=$here/fixtures/hello
            files=(obsr-e2e-hello.spec hello.sh)
            ;;
        deb)
            base=$OBSR_MCP_DEB_BASE
            package=obsr-support
            conf=$here/fixtures/debian/prjconf
            source=$OBSR_MCP_DEB_SOURCES/sources/$package
            files=(obsr-support_1.0.dsc obsr-support_1.0.tar.xz)
            ;;
    esac
    mkdir -p "$dir" || return
    cd "$dir" || return
    unset OSC_ACCESS_TOKEN OSC_OIDC_CLIENT_SECRET
    printf '[general]\napiurl = %s\nuse_keyring = 0\n[%s]\ncafile = %s\n' \
        "$OBSR_MCP_API_URL" "$OBSR_MCP_API_URL" "$OBSR_MCP_CA" >"$dir/oscrc" || return

    osc_login() {
        osc_token=$(fixture_admin_login)
    }
    osc_command() {
        local operation=$1 rc=0
        shift
        OSC_ACCESS_TOKEN="$osc_token" timeout 45s "$OBSR_MCP_OSC" --config "$dir/oscrc" "$@" || rc=$?
        if (( rc != 0 )); then
            printf 'Rust osc %s: %s failed (exit %d)\n' "$format" "$operation" "$rc" >&2
        fi
        return "$rc"
    }
    project_status() {
        printf 'header = "Authorization: Bearer %s"\n' "$osc_token" |
            edge_curl --config - -o /dev/null -w '%{http_code}' "$OBSR_MCP_API_URL/source/$project/_meta"
    }
    cleanup_project() {
        local rc=$? status
        trap - EXIT
        if osc_login; then
            # Check absence even after a failed create: the PUT may have committed.
            if ! status=$(project_status) || [[ $status != 404 ]]; then
                osc_command delete-project api -X DELETE "/source/$project?force=1" >/dev/null || rc=1
                status=$(project_status) || status=
            fi
            if [[ $status == 404 ]]; then
                printf 'Rust osc %s: cleanup confirmed (project metadata HTTP 404)\n' "$format"
            else
                printf 'Rust osc %s: cleanup could not confirm project removal\n' "$format" >&2
                rc=1
            fi
        else
            printf 'Rust osc %s: cleanup could not obtain a fresh token\n' "$format" >&2
            rc=1
        fi
        exit "$rc"
    }

    printf '<project name="%s"><title>MCP osc comparison</title><description/><repository name="standard"><path project="%s" repository="standard"/><arch>x86_64</arch></repository></project>\n' \
        "$project" "$base" >"$dir/project.xml" || return
    printf '<package name="%s" project="%s"><title>MCP osc comparison</title><description/></package>\n' \
        "$package" "$project" >"$dir/package.xml" || return
    if [[ $format == rpm ]]; then
        printf '%s\n' '# MCP fixture uses the inherited RPM base configuration.' >"$conf" || return
    fi
    osc_login || return
    trap cleanup_project EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    osc_command create-project meta prj "$project" -F "$dir/project.xml" >/dev/null || return
    osc_command set-project-config meta prjconf "$project" -F "$conf" >/dev/null || return
    case $format in
        rpm) qa mcp fixture-policy "$project" || return ;;
        deb) qa mcp fixture-policy "$project" --debian || return ;;
    esac
    osc_command create-package meta pkg "$project" "$package" -F "$dir/package.xml" >/dev/null || return
    osc_command checkout co "$project" "$package" >/dev/null || return
    cd "$dir/$project/$package" || return
    for file in "${files[@]}"; do cp -- "$source/$file" . || return; done
    osc_command add-sources add "${files[@]}" >/dev/null || return
    osc_command commit ci -m 'Submit the MCP lifecycle comparison fixture' >/dev/null || return
    printf 'Rust osc %s: source commit succeeded\n' "$format"
    cd "$dir" || return

    code=
    deadline=$((SECONDS + 1200))
    refresh=$SECONDS
    while (( SECONDS < deadline )); do
        if (( SECONDS >= refresh )); then
            osc_login || return
            refresh=$((SECONDS + 120))
        fi
        osc_command poll-build api "/build/$project/_result?repository=standard&arch=x86_64&package=$package" \
            >"$dir/result.xml" || return
        code=$(xmllint --xpath "string(/resultlist/result/status[@package='$package']/@code)" "$dir/result.xml") || return
        case $code in
            succeeded|unchanged) break ;;
            failed|broken|excluded|disabled)
                printf 'Rust osc %s: build ended with %s\n' "$format" "$code" >&2
                return 1
                ;;
        esac
        sleep 5
    done
    case $code in
        succeeded|unchanged) ;;
        *) printf 'Rust osc %s: build did not finish before the deadline\n' "$format" >&2; return 1 ;;
    esac
    osc_command list-build-binaries api "/build/$project/standard/x86_64/$package" >"$dir/binaries.xml" || return
    xmllint --xpath '/binarylist/binary/@filename' "$dir/binaries.xml" |
        grep -o 'filename="[^"]*"' | sed -e 's/^filename="//' -e 's/"$//' |
        LC_ALL=C sort -u >"$dir/binaries.txt" || return
    if [[ ! -s $OBSR_MCP_ARTIFACT_DIR/$format-binaries.txt ]]; then
        printf 'Rust osc %s: build succeeded, but MCP produced no binary list to compare\n' "$format" >&2
        return 1
    fi
    LC_ALL=C sort -u "$OBSR_MCP_ARTIFACT_DIR/$format-binaries.txt" >"$dir/mcp-binaries.txt" || return
    diff -u "$dir/mcp-binaries.txt" "$dir/binaries.txt" || return
    printf 'Rust osc %s: build output matches MCP:\n' "$format"
    cat "$dir/binaries.txt"
)

fixture_admin_login() {
    if [[ ${native_lane:-0} == 1 ]]; then
        qa mcp fixture-admin-token
    else
        bash "$here/env.sh" admin-login "$OBSR_MCP_API_URL"
    fi
}

debian_lane() (
    local native_lane=1 key leak=$leak
    unset OBSR_MCP_URL OBSR_MCP_API_URL OBSR_MCP_BFF_URL OBSR_MCP_ISSUER OBSR_MCP_DOWNLOAD_URL \
        OBSR_MCP_CA OBSR_MCP_RESOLVE OBSR_MCP_NATIVE_KUBECONFIG OBSR_MCP_NATIVE_WORKER_ID \
        OBSR_ADMIN_PASSWORD OBSR_ALICE_PASSWORD
    # Explicit opt-in to an operator-provided, disposable QA environment.
    # shellcheck source=/dev/null
    source "$native_env" || exit
    for key in OBSR_MCP_URL OBSR_MCP_API_URL OBSR_MCP_BFF_URL OBSR_MCP_ISSUER OBSR_MCP_DOWNLOAD_URL; do
        [[ ${!key:-} == https://* && ${!key} != *".$domain:8443"* ]] ||
            die "$key must be the separate disposable HTTPS endpoint"
    done
    [[ -s ${OBSR_MCP_CA:-} && -s ${OBSR_MCP_NATIVE_KUBECONFIG:-} &&
       ${OBSR_ADMIN_PASSWORD:-} =~ ^[a-f0-9]{32,}$ && ${OBSR_ALICE_PASSWORD:-} =~ ^[a-f0-9]{32,}$ ]] ||
        die 'native MCP lane requires the disposable CA, kubeconfig and fixture credentials'
    leak+="|$OBSR_ADMIN_PASSWORD|$OBSR_ALICE_PASSWORD"
    # Check directly written Rust evidence while lane credentials are in scope.
    trap 'rc=$?; trap - EXIT; quarantine_report || rc=1; exit "$rc"' EXIT
    local -a native=(kubectl --kubeconfig "$OBSR_MCP_NATIVE_KUBECONFIG" -n obsr)
    OBSR_MCP_NATIVE_WORKER_ID=$(
        "${native[@]}" get cm obsr-pod-worker -o json |
            jq -er '[.data[]
                | select(test("(?m)^  pool: \"?qa-pod-worker\"?$"))
                | select(test("(?m)^    runtime: \"?obsr-scratch-userns\"?$"))
                | capture("(?m)^worker:\\n(?:  [^\\n]*\\n)*?  id: \"?(?<id>[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127})\"?$")
                | .id] | select(length == 1) | .[0]'
    ) || die 'cannot identify a native userns controller in qa-pod-worker'
    export OBSR_MCP_NATIVE_WORKER_ID
    jq -n --arg worker "$OBSR_MCP_NATIVE_WORKER_ID" \
        '{worker: $worker, runtime: "obsr-scratch-userns", pool: "qa-pod-worker"}' \
        >"$report/native-debian-userns.json" || exit
    "${native[@]}" rollout status deployment/obsr-pod-worker --timeout=120s || exit
    qa e2e prepare-debian-base --cache "$work/cache" || exit
    fixture_admin_login |
        qa e2e seed-debian-base --api "$OBSR_MCP_API_URL" --ca "$OBSR_MCP_CA" \
            --cache "$work/cache" --admin-token-stdin || exit
    bash "$here/fixtures/debian/recipes/prepare.sh" "$OBSR_MCP_DEB_SOURCES" || exit
    capture "$report/logs/debian.log" qa mcp run --phase debian || exit
    capture "$report/logs/native-install-deb.log" verify_artifacts deb || exit
    capture "$report/logs/osc-rust-deb.log" rust_osc_build deb
)

if [[ $mode == debian ]]; then
    debian_lane
    printf 'MCP native Debian evidence: %s\n' "$report"
    exit
fi

stage 'Start an owned Kind cluster'
OBSR_E2E_EXPECT_KVM=$expect_kvm bash "$here/env.sh" up
# shellcheck source=/dev/null
source "$state/credentials.env"
export OBSR_ADMIN_PASSWORD OBSR_ALICE_PASSWORD OBSR_BOB_PASSWORD
export OBSR_MCP_CI_SECRET OBSR_MCP_CI_READONLY_SECRET OBSR_CI_SECRET OBSR_WEBUI_SECRET
while IFS='=' read -r _ secret; do
    [[ $secret =~ ^[0-9a-f]+$ ]] && leak+="|$secret"
done <"$state/credentials.env"

case $mode in
    routes|keycloak|dev|compare|request-lifecycle) image_targets=(admin backend api webui mcp publisher) ;;
esac
if [[ $# == 1 ]]; then
    stage 'Build local images'
    "$kind_script" build-images "$tag" "${image_targets[@]}"
fi
images=()
for target in "${image_targets[@]}"; do images+=("${registry:+$registry/}obsr-$target:$tag"); done
"$kind_script" load-image "${images[@]}"
values=(
    -f "$kind_dir/values-storage.yaml" -f "$kind_dir/values-build.yaml"
    -f "$kind_dir/values-mcp.yaml" -f "$here/values-mcp-e2e.yaml"
    --set-string "global.image.registry=$registry"
    --set-string "srcstore.shards[0].externalOrigin=https://storage.$domain:8443"
    --set-string "repostore.shards[0].externalOrigin=https://storage.$domain:8443"
)
for component in migrations api webui mcp dispatcher scheduler signer publisher srcstore repostore; do
    values+=(--set-string "$component.image.tag=$tag" --set-string "$component.image.pullPolicy=Never")
done
deploy_phase both
git rev-parse HEAD >"$report/commit.txt"
if [[ $mode == keycloak ]]; then
    bash "$here/env.sh" admin-login "$OBSR_MCP_API_URL" | enroll_api_user admin
    keycloak_fault
    printf 'MCP Keycloak fault evidence: %s\n' "$report"
    exit "$failed"
fi
if [[ $mode == request-lifecycle ]]; then
    bash "$here/env.sh" admin-login "$OBSR_MCP_API_URL" | enroll_api_user admin
    request_lifecycle
    printf 'MCP request lifecycle evidence: %s\n' "$report"
    exit "$failed"
fi
bash "$here/env.sh" writer-login "$OBSR_MCP_API_URL" | enroll_api_user alice
if [[ $mode == routes ]]; then
    capture "$report/logs/gateway-host.log" qa mcp gateway-host || failed=1
    ingress_and_disabled
    printf 'MCP route evidence: %s\n' "$report"
    exit "$failed"
fi
if [[ $mode != dev ]]; then
    trigger_key
    deploy_phase both
fi
if [[ $mode == compare ]]; then
    bash "$here/env.sh" admin-login "$OBSR_MCP_API_URL" | enroll_api_user admin
    principal_evidence
    capture "$report/logs/compare-both.log" qa mcp compare || failed=1
    collect both || failed=1
    verify_egress both
    deploy_phase readonly --set mcp.endpoints=readonly
    capture "$report/logs/compare-readonly.log" qa mcp compare --readonly || failed=1
    collect readonly || failed=1
    verify_egress readonly
    printf 'MCP business comparison evidence: %s\n' "$report"
    exit "$failed"
fi
machine_identities
bash "$here/env.sh" reader-login "$OBSR_MCP_API_URL" | enroll_api_user bob
if [[ $mode == dev ]]; then
    bash "$here/env.sh" admin-login "$OBSR_MCP_API_URL" | enroll_api_user admin
    dev_checks
    printf 'MCP developer diagnostic evidence: %s\n' "$report"
    exit "$failed"
fi
printf '%s' "$OBSR_CI_SECRET" |
    edge_curl --fail --data grant_type=client_credentials --data client_id=obsr-ci \
        --data-urlencode 'client_secret@-' "$OBSR_MCP_ISSUER/protocol/openid-connect/token" |
    jq -er '.access_token | strings' | enroll_api_user obsr-e2e
"$kind_script" deploy-worker --set-string "global.image.registry=$registry" \
    --set-string "worker.image.tag=$tag" --set-string worker.image.pullPolicy=Never \
    --set-string worker.config.worker.pool=qa-kvm
k -n obsr-workers rollout status daemonset/obsr-worker --timeout=300s

stage 'Seed the locked build roots'
cache=$work/cache
qa e2e base-archive --cache "$cache/rpms" --out "$private/base.cpio"
bash "$here/env.sh" admin-login "$OBSR_MCP_API_URL" |
    qa e2e seed-base --api "$OBSR_MCP_API_URL" --download-url "$OBSR_MCP_DOWNLOAD_URL" \
        --ca "$OBSR_MCP_CA" --archive "$private/base.cpio" --project "$OBSR_MCP_RPM_BASE" --admin-token-stdin
if [[ $mode == controls || $mode == all ]]; then
    principal_evidence
    h -n obsr-workers get values obsr --all -o json |
        jq -e '.worker.config.build.vm_type == "kvm" and .worker.config.worker.pool == "qa-kvm"' >/dev/null ||
        die 'SysRq dispatch checks require the owned native KVM worker pool'
    export OBSR_MCP_SYSRQ_DISPATCH=1
    request_lifecycle
fi
if [[ $mode == diagnostics ]]; then
    OBSR_MCP_FAULT=prepare OBSR_MCP_DIAG_STAGE=prepare run_phase faults faults-prepare
    OBSR_MCP_FAULT=baseline OBSR_MCP_DIAG_STAGE=normal run_phase faults faults-baseline
    OBSR_MCP_FAULT=cleanup OBSR_MCP_DIAG_STAGE=cleanup run_phase faults faults-cleanup
    printf 'MCP diagnostic evidence: %s\n' "$report"
    exit "$failed"
fi
if [[ $mode == controls ]]; then
    capture "$report/logs/gateway-host.log" qa mcp gateway-host || failed=1
    capture "$report/logs/compare-both.log" qa mcp compare || failed=1
    collect both || failed=1
    verify_egress both
    deploy_phase readonly --set mcp.endpoints=readonly
    capture "$report/logs/compare-readonly.log" qa mcp compare --readonly || failed=1
    collect readonly || failed=1
    verify_egress readonly
    printf 'MCP build control and Gateway Host evidence: %s\n' "$report"
    exit "$failed"
fi
OBSR_MCP_BOTH_STAGE=prepare run_phase both both-prepare
expiry_deadline=
# Both expiry handles must be older than the longest configured lifetime
# (30 minutes); mint the verification access tokens only after that deadline.
if [[ $phase_ok == true ]]; then expiry_deadline=$((SECONDS + 1801)); fi
run_phase both
verify_egress both
rpm_install=false
rpm_build=failed
deb_build=failed
if capture "$report/logs/native-install.log" verify_artifacts rpm; then
    rpm_install=true
else
    failed=1
fi
if capture "$report/logs/osc-rust-rpm.log" rust_osc_build rpm; then rpm_build=passed; else failed=1; fi
if debian_lane; then deb_build=passed; else failed=1; fi
if [[ $rpm_install == true && $deb_build == passed ]]; then
    printf 'true\n' >"$report/native-install.json"
else
    printf 'false\n' >"$report/native-install.json"
fi
printf '{"rpm":"%s","deb":"%s"}\n' "$rpm_build" "$deb_build" >"$report/rust-osc-build.json"

deploy_phase readonly --set mcp.endpoints=readonly
run_phase readonly
verify_egress readonly

dev_checks

deploy_phase both
OBSR_MCP_FAULT=prepare OBSR_MCP_DIAG_STAGE=prepare run_phase faults faults-prepare
OBSR_MCP_FAULT=baseline OBSR_MCP_DIAG_STAGE=normal run_phase faults faults-baseline
for key in valkey keycloak api; do
    # Distinguish a contract failure (continue to the next case) from a failed
    # injection/recovery (do not continue testing a misconfigured cluster).
    case $key in
        keycloak) keycloak_fault; continue ;;
        api) fault_ns=obsr; target=obsr-api ;;
        *) fault_ns=obsr-deps; target=obsr-$key ;;
    esac
    fault "$fault_ns" "$target" "$key"
    if [[ -f $private/fault-contract-failed ]]; then failed=1; fi
    k -n "$fault_ns" rollout status "deployment/$target" --timeout=300s
    k -n "$fault_ns" get deployment "$target" -o json |
        jq -e '.spec.replicas > 0 and .status.readyReplicas == .spec.replicas' >/dev/null
done
OBSR_MCP_FAULT=cleanup OBSR_MCP_DIAG_STAGE=cleanup run_phase faults faults-cleanup

if [[ -n $expiry_deadline ]]; then
    remaining=$((expiry_deadline - SECONDS))
    if (( remaining > 0 )); then
        stage "Wait for the real upload and handoff expiry windows"
        sleep "$remaining"
    fi
    OBSR_MCP_BOTH_STAGE=verify-expiration run_phase both both-verify-expiration
fi

ingress_and_disabled

if ! capture "$report/logs/summarize.log" qa mcp summarize; then failed=1; fi
printf 'MCP evidence: %s\n' "$report"
exit "$failed"
