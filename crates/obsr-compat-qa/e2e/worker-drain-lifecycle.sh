#!/usr/bin/env bash
# Invoked via worker-drain.sh, after its disposable cluster ownership checks.

drain_lifecycle() (
set +avx
set -Eeuo pipefail
umask 077

fixture_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
base=obsr-e2e:drain-base
ttl=$OBSR_DRAIN_TOKEN_TTL
wire_ttl=600
worker_client=obsr-worker-default
wire_client=obsr-worker-drain-wire
worker_namespace=obsr-workers

die() { printf '%s\n' "$*" >&2; exit 1; }
project_name() {
    [[ $1 =~ ^obsr-e2e:[a-z][a-z0-9-]*$ && $1 != "$base" ]] || die 'invalid drain fixture project'
}
package_name() { [[ $1 =~ ^[a-z][a-z0-9-]*$ ]] || die 'invalid drain fixture package'; }

worker() { kubectl -n "$worker_namespace" "$@"; }

worker_availability() {
    case ${1:-} in
        enable) [[ $# == 2 ]] || die 'worker enable requires one exact worker ID';;
        disable) [[ $# == 2 || $# == 3 ]] || die 'worker disable requires one exact worker ID and an optional reason';;
        *) die 'invalid worker availability action';;
    esac
    local action=$1 id=$2 label='[a-z0-9]([a-z0-9-]*[a-z0-9])?'
    # The fixture worker registers using its Kubernetes node name.
    [[ ${#id} -le 253 && $id =~ ^$label(\.$label)*$ ]] || die 'invalid drain worker ID'
    [[ -f ${OBSR_DRAIN_ADMIN_BIN:-} && -x $OBSR_DRAIN_ADMIN_BIN &&
       -f ${OBSR_DRAIN_ADMIN_CONFIG:-} && -r $OBSR_DRAIN_ADMIN_CONFIG ]] ||
        die 'owned worker admin binary or config unavailable'
    local -a args=(worker "$action" "$id" --config "$OBSR_DRAIN_ADMIN_CONFIG")
    if [[ $# == 3 ]]; then
        [[ $3 != -* && $3 =~ ^[[:print:]]+$ ]] || die 'invalid worker disable reason'
        args+=(--reason "$3")
    fi
    # Keep stdout as CLI commit evidence; connection diagnostics may contain credentials.
    "$OBSR_DRAIN_ADMIN_BIN" "${args[@]}" 2>/dev/null ||
        die "obsr-admin worker $action failed for $id (diagnostics omitted)"
}

api_curl() {
    curl -q --config <(printf 'header = "Authorization: Bearer %s"\n' "$token") \
        --noproxy '*' --resolve "${OBSR_DRAIN_API#https://}:127.0.0.1" \
        --cacert "$OBSR_DRAIN_CA" --max-time 30 --silent --show-error "$@"
}

login() {
    token=$(bash "$fixture_dir/env.sh" admin-login "$OBSR_DRAIN_API")
    [[ $token =~ ^[a-zA-Z0-9._-]+$ ]] || die 'invalid fixture API credential'
}

worker_token_response() (
    local client=$1 domain
    domain=$(<"$OBSR_DRAIN_STATE/domain")
    # shellcheck source=/dev/null
    source "$OBSR_DRAIN_STATE/credentials.env"
    [[ $OBSR_WORKER_SECRET =~ ^[a-fA-F0-9]+$ ]] || die 'invalid fixture worker credential format'
    printf 'client_secret=%s' "$OBSR_WORKER_SECRET" |
        curl -q --fail --silent --noproxy '*' --max-time 5 \
            --cacert "$OBSR_DRAIN_CA" --resolve "id.$domain:8443:127.0.0.1" \
            "https://id.$domain:8443/realms/obsr/protocol/openid-connect/token" \
            --data grant_type=client_credentials --data "client_id=$client" \
            --data-binary @- ||
        die 'owned Keycloak worker token endpoint failed'
)

prepare_idp() {
    local realm mounted_ttl
    realm=$(kubectl -n obsr-deps get configmap obsr-keycloak-realm -o json |
        jq -er --arg client "$worker_client" --arg ttl "$ttl" \
            --arg wire "$wire_client" --arg wire_ttl "$wire_ttl" '
            .data["obsr-realm.json"] | fromjson
            | select([.clients[] | select(.clientId == $client)] | length == 1)
            | select([.users[] | select(.serviceAccountClientId == $client)] | length == 1)
            | .clients += [.clients[] | select(.clientId == $client) | del(.id)
                           | .clientId = $wire | .attributes["access.token.lifespan"] = $wire_ttl]
            | .users += [.users[] | select(.serviceAccountClientId == $client) | del(.id)
                         | .serviceAccountClientId = $wire | .username = ("service-account-" + $wire)]
            | (.clients[] | select(.clientId == $client) | .attributes["access.token.lifespan"]) = $ttl
            | tojson')
    # A new volume reference avoids the kubelet's cached version of the
    # existing ConfigMap during startup import. Keycloak's dev DB is pod-local.
    printf '%s' "$realm" |
        kubectl -n obsr-deps create configmap obsr-drain-keycloak-realm \
            --from-file=obsr-realm.json=/dev/stdin >/dev/null 2>&1 ||
        die 'could not create the owned Keycloak realm (credential-bearing response omitted)'
    kubectl -n obsr-deps patch deployment obsr-keycloak --type strategic \
        --patch '{"spec":{"template":{"spec":{"volumes":[{"name":"realm","configMap":{"name":"obsr-drain-keycloak-realm"}}]}}}}' >/dev/null
    kubectl -n obsr-deps rollout status deployment/obsr-keycloak --timeout=120s >&2
    mounted_ttl=$(kubectl -n obsr-deps exec deployment/obsr-keycloak -c keycloak -- \
        cat /opt/keycloak/data/import/obsr-realm.json |
        jq -er --arg client "$worker_client" '
            .clients[] | select(.clientId == $client) | .attributes["access.token.lifespan"] // "unset"')
    [[ $mounted_ttl == "$ttl" ]] || die "mounted worker token lifespan is $mounted_ttl, expected $ttl seconds"
    # The public gateway may still be converging on the replacement Pod.
    # expires_in can round down a second between minting and the response.
    prove_worker_token_ttl "$worker_client" "$ttl" lifecycle
    prove_worker_token_ttl "$wire_client" "$wire_ttl" wire
}

prove_worker_token_ttl() {
    local client=$1 expected=$2 label=$3 expires deadline=$((SECONDS+20))
    while :; do
        expires=$(worker_token_response "$client" | jq -er '.expires_in | numbers') || expires=0
        if (( expires == expected || expires == expected - 1 )); then break; fi
        (( SECONDS < deadline )) || die "$label worker token TTL is $expires, expected about $expected seconds"
        sleep 0.25
    done
    printf '%s\n' "$expires" >"$OBSR_DRAIN_REPORT/$label-worker-token-ttl-seconds"
}

bootstrap() {
    local archive=${OBSR_DRAIN_BASE_ARCHIVE:-$OBSR_E2E_WORK/private/drain-base.cpio}
    local domain
    if [[ -z ${OBSR_DRAIN_BASE_ARCHIVE:-} ]]; then
        "$OBSR_DRAIN_QA_BIN" e2e base-archive \
            --cache "$OBSR_E2E_WORK/private/rpm-cache" --out "$archive"
    fi
    domain=$(<"$OBSR_DRAIN_STATE/domain")
    login || die 'could not acquire the disposable API setup token'
    printf '%s\n' "$token" |
        "$OBSR_DRAIN_QA_BIN" e2e seed-base --api "$OBSR_DRAIN_API" \
            --download-url "https://download.$domain:8443/repositories" \
            --ca "$OBSR_DRAIN_CA" --archive "$archive" --project "$base" \
            --admin-token-stdin --poll-ms 1000
}

project() {
    local name=$1
    project_name "$name"
    login
    api_curl --fail-with-body -X PUT -H 'Content-Type: application/xml' \
        --data-binary @- "$OBSR_DRAIN_API/source/$name/_meta" >/dev/null <<XML
<project name="$name">
  <title>Disposable worker drain project</title>
  <description/>
  <person userid="admin" role="maintainer"/>
  <repository name="standard">
    <path project="$base" repository="standard"/>
    <arch>x86_64</arch>
  </repository>
</project>
XML
}

submit() {
    local name=$1 pkg=$2 gate=$3
    project_name "$name"
    package_name "$pkg"
    case $gate in fast|brief|held) ;; *) die 'invalid drain fixture gate';; esac
    login
    api_curl --fail-with-body -X PUT -H 'Content-Type: application/xml' \
        --data-binary @- "$OBSR_DRAIN_API/source/$name/$pkg/_meta" >/dev/null <<XML
<package project="$name" name="$pkg">
  <title>$pkg</title>
  <description/>
</package>
XML
    sed -e "s/@PACKAGE@/$pkg/g" -e "s/@GATE@/$gate/g" \
        "$fixture_dir/fixtures/worker-drain/package.spec.in" |
        api_curl --fail-with-body -X PUT -H 'Content-Type: application/octet-stream' \
            --data-binary @- "$OBSR_DRAIN_API/source/$name/$pkg/$pkg.spec" >/dev/null
}

delete_source() {
    local path=$1 status
    login
    status=$(api_curl -o /dev/null -w '%{http_code}' -X DELETE "$OBSR_DRAIN_API/source/$path?force=1")
    case $status in 200|404) ;; *) die "delete $path: HTTP $status";; esac
}

pod() {
    worker get pods -l 'app.kubernetes.io/component=worker' -o json |
        jq -cer '
            .items | map(select(.metadata.deletionTimestamp == null))
            | select(length == 1) | .[0] as $p
            | ($p.status.containerStatuses // [] | map(select(.name == "worker")) | .[0] // {}) as $c
            | {name: $p.metadata.name, uid: $p.metadata.uid, worker: $p.spec.nodeName,
               container: $c.containerID, restarts: ($c.restartCount // 0),
               ready: ($c.ready // false), running: ($c.state.running != null), started_at: $c.state.running.startedAt,
               current_exit: $c.state.terminated, last_exit: $c.lastState.terminated}'
}

slot() {
    local action=$1 pod_name=$2 pkg=$3 expected=${4:-}
    [[ $pod_name =~ ^obsr-worker-[a-z0-9]+$ ]] || die 'invalid drain worker pod'
    package_name "$pkg"
    [[ -z $expected || $expected == 0 || $expected == 1 ]] || die 'invalid expected slot'
    worker exec -i "$pod_name" -c worker -- sh -se -- "$action" "$pkg" "$expected" <<'SCRIPT'
action=$1 pkg=$2 expected=$3
roots=/var/lib/obsr-worker/roots
marker="OBSR drain hold started: $pkg"
active=
for index in 0 1; do
    log=$roots/$index/.build.log
    if [ -f "$log" ] && [ ! -L "$log" ] && grep -Fxq -- "$marker" "$log"; then
        [ -z "$active" ] || exit 1
        active=$index
    fi
done
if [ "$action" = marker ]; then
    printf '%s\n' "$active"
    exit 0
fi
[ -n "$active" ] && [ "$active" = "$expected" ]
other=$roots/$((1 - active))
case $action in
    block)
        # Deliberately fail mkdir for the spare slot only; never overwrite a path.
        (set -C; : > "$other")
        ;;
    unblock)
        [ -f "$other" ] && [ ! -L "$other" ] && [ ! -s "$other" ]
        rm -- "$other"
        ;;
    *) exit 2 ;;
esac
SCRIPT
}

published_rpm() {
    local path="$OBSR_DRAIN_API/build/$1/standard/x86_64/$2" status
    local list=$OBSR_DRAIN_REPORT/lifecycle-$2-binaries.xml
    status=$(api_curl -o "$list" -w '%{http_code}' "$path")
    case $status in
        404) return 0 ;;
        200) ;;
        *) die "binary listing for $1/$2 returned HTTP $status" ;;
    esac
    python3 - "$list" "$2" <<'PY'
import re
import sys
from xml.etree import ElementTree

root = ElementTree.parse(sys.argv[1]).getroot()
assert root.tag == "binarylist", root.tag
pattern = re.escape(sys.argv[2]) + r"-1-[a-zA-Z0-9._+~^]+\.noarch\.rpm"
names = [entry.attrib["filename"] for entry in root.findall("binary")
         if re.fullmatch(pattern, entry.attrib["filename"])]
assert len(names) <= 1, names
if names:
    print(names[0])
PY
}

download() {
    local path="$OBSR_DRAIN_API/build/$1/standard/x86_64/$2"
    local rpm=$OBSR_DRAIN_REPORT/lifecycle-$2.rpm name
    login
    name=$(published_rpm "$1" "$2")
    [[ -n $name ]] || die "RPM for $1/$2 is not published"
    api_curl --fail -o "$rpm" "$path/$name"
    python3 - "$rpm" <<'PY'
import sys

with open(sys.argv[1], "rb") as rpm:
    assert rpm.read(4) == b"\xed\xab\xee\xdb", "expected the RPM lead"
PY
}

case ${1:-} in
    prepare-idp) [[ $# == 1 ]]; prepare_idp;;
    worker-token)
        [[ $# -le 2 && -p /dev/stdout ]]
        case ${2:-long} in
            long) client=$wire_client ;;
            short) client=$worker_client ;;
            *) die 'unknown drain worker token lifetime' ;;
        esac
        worker_token_response "$client" | jq -er '.access_token | strings | select(length > 0)'
        ;;
    bootstrap) [[ $# == 1 ]]; bootstrap;;
    project)
        [[ $# == 2 ]]
        project "$2"
        isolation=kvm
        # Only the pinned pre-exit image retains its historical container backend.
        if [[ $OBSR_DRAIN_MODE == pre-exit ]]; then isolation=any; fi
        [[ $(bash "$OBSR_DRAIN_HOOK" db fixture-policy "$2" "$isolation" qa-drain-build) == '"qa-drain-build"' ]]
        ;;
    project-vm)
        [[ $# == 2 ]]
        project "$2"
        [[ $(bash "$OBSR_DRAIN_HOOK" db fixture-policy "$2" vm qa-drain-protocol) == '"qa-drain-protocol"' ]]
        ;;
    submit) [[ $# == 4 ]]; submit "$2" "$3" "$4";;
    delete)
        [[ $# == 2 || $# == 3 ]]
        project_name "$2"
        if [[ $# == 3 ]]; then package_name "$3"; fi
        delete_source "$2${3:+/$3}"
        ;;
    pod) [[ $# == 1 ]]; pod;;
    worker-availability) shift; worker_availability "$@";;
    fresh-worker)
        [[ $# == 1 ]]
        worker rollout restart daemonset/obsr-worker >/dev/null
        worker rollout status daemonset/obsr-worker --timeout=65s
        ;;
    logs)
        [[ $# == 2 && $2 =~ ^obsr-worker-[a-z0-9]+$ ]]
        worker logs "$2" -c worker
        ;;
    dispatcher-logs)
        [[ $# == 1 ]]
        kubectl -n obsr logs -l 'app.kubernetes.io/component=dispatcher' \
            -c dispatcher --prefix --tail=-1
        ;;
    dispatcher-identities)
        [[ $# == 1 ]]
        kubectl -n obsr get pods -l 'app.kubernetes.io/component=dispatcher' -o json |
            jq -ec '[.items[] | select(.metadata.deletionTimestamp == null)
                | .metadata as $m | .status.containerStatuses[]?
                | select(.name == "dispatcher" and .ready and .state.running != null)
                | {name: $m.name, uid: $m.uid, container: .containerID, restarts: .restartCount}]
                | select(length == 2) | sort_by(.name)'
        ;;
    marker|block|unblock)
        [[ $# == 3 && $1 == marker || $# == 4 && $1 != marker ]]
        slot "$@"
        ;;
    download)
        [[ $# == 3 ]]; project_name "$2"; package_name "$3"; download "$2" "$3"
        ;;
    published)
        [[ $# == 3 ]]; project_name "$2"; package_name "$3"
        login
        name=$(published_rpm "$2" "$3")
        if [[ -n $name ]]; then printf 'true\n'; else printf 'false\n'; fi
        ;;
    build-log)
        [[ $# == 3 ]]; project_name "$2"; package_name "$3"
        login
        api_curl --fail "$OBSR_DRAIN_API/build/$2/standard/x86_64/$3/_log?nostream=1"
        ;;
    *) die 'unknown worker drain lifecycle action';;
esac
)
