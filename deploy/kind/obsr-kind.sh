#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$here/../..
state=$here/.state
cluster=obsr-dev
app_release=obsr
context=kind-$cluster
export KUBECONFIG=$state/kubeconfig
export KIND_EXPERIMENTAL_PROVIDER=${KIND_EXPERIMENTAL_PROVIDER:-docker}
image_targets=(admin backend api webui mcp publisher worker)

# shellcheck source=versions.env
source "$here/versions.env"

die() { printf 'obsr-kind: %s\n' "$*" >&2; exit 1; }
stage() { printf '\n==> %s\n' "$*"; }
k() { kubectl --context "$context" "$@"; }
h() { helm --kube-context "$context" "$@"; }
need() {
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null || die "install $tool and add it to PATH"
    done
}
min_version() {
    local tool=$1 minimum=$2 output=$3
    [[ $output =~ v?([0-9]+[.][0-9]+[.][0-9]+) ]] ||
        die "cannot determine $tool version"
    local version=${BASH_REMATCH[1]}
    [[ $(printf '%s\n' "$minimum" "$version" | sort -V | head -n 1) == "$minimum" ]] ||
        die "$tool $minimum or newer required (found $version)"
}
container_engine() {
    case $KIND_EXPERIMENTAL_PROVIDER in
        docker|podman) ;;
        *) die "KIND_EXPERIMENTAL_PROVIDER must be docker or podman" ;;
    esac
    need "$KIND_EXPERIMENTAL_PROVIDER"
}
provider() {
    need kind
    container_engine
}
require_cluster() {
    [[ -s $KUBECONFIG ]] || die "no managed cluster; run $0 up first"
}
credentials() {
    # This file is generated below with shell-safe hex values and mode 0600.
    [[ -s $state/credentials.env ]] || die 'development credentials not found'
    # shellcheck disable=SC1091
    source "$state/credentials.env"
}
choose_domain() {
    domain=${OBSR_DEV_DOMAIN:-obsr.localhost}
    if [[ -f $state/domain && -z ${OBSR_DEV_DOMAIN:-} ]]; then
        read -r domain <"$state/domain"
    fi
    [[ $domain == obsr.localhost || $domain =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.test$ ]] ||
        die 'OBSR_DEV_DOMAIN must be obsr.localhost or a DNS label followed by .test'
    issuer=https://id.$domain:8443/realms/obsr
}
render() {
    sed -e "s|@@DOMAIN@@|$domain|g" \
        -e "s|@@POSTGRES_IMAGE@@|$POSTGRES_IMAGE|g" \
        -e "s|@@VALKEY_IMAGE@@|$VALKEY_IMAGE|g" \
        -e "s|@@KEYCLOAK_IMAGE@@|$KEYCLOAK_IMAGE|g" "$1"
}
download() {
    local url=$1 checksum=$2 destination=$3
    if [[ ! -f $destination ]] ||
        ! printf '%s  %s\n' "$checksum" "$destination" | sha256sum --check --status; then
        curl --fail --silent --show-error --location --max-time 120 "$url" -o "$destination"
    fi
    printf '%s  %s\n' "$checksum" "$destination" | sha256sum --check --status ||
        die "checksum mismatch: $url"
}
make_tls() {
    if [[ -s $state/tls.crt && -s $state/tls.key && -s $state/ca.crt ]] &&
        openssl x509 -in "$state/tls.crt" -checkend 86400 -noout >/dev/null &&
        openssl x509 -in "$state/ca.crt" -checkend 86400 -noout >/dev/null; then
        return
    fi
    # Rotate an expiring leaf without making already-trusted CA copies stale.
    if [[ ! -s $state/ca.key || ! -s $state/ca.crt ]] ||
        ! openssl x509 -in "$state/ca.crt" -checkend 86400 -noout >/dev/null; then
        openssl req -new -x509 -nodes -newkey rsa:3072 -sha256 -days 365 \
            -subj '/CN=OBSR kind development CA' \
            -addext 'basicConstraints=critical,CA:true,pathlen:0' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' \
            -keyout "$state/ca.key" -out "$state/ca.crt"
    fi
    openssl req -new -nodes -newkey rsa:2048 -sha256 -subj "/CN=*.$domain" \
        -keyout "$state/tls.key.next" -out "$state/tls.csr"
    openssl x509 -req -sha256 -days 30 -in "$state/tls.csr" \
        -CA "$state/ca.crt" -CAkey "$state/ca.key" \
        -set_serial "0x$(openssl rand -hex 16)" -out "$state/tls.crt.next" \
        -extfile <(printf 'subjectAltName=DNS:*.%s\nextendedKeyUsage=serverAuth\n' "$domain")
    mv "$state/tls.key.next" "$state/tls.key"
    mv "$state/tls.crt.next" "$state/tls.crt"
    rm "$state/tls.csr"
}
make_mcp_tls() {
    local dir=$state/mcp-tls host=$app_release-api-mcp.obsr.svc role purpose extensions
    mkdir -p "$dir"
    if [[ ! -s $dir/ca.key || ! -s $dir/ca.crt ]] ||
        ! openssl x509 -in "$dir/ca.crt" -checkend 86400 -noout >/dev/null; then
        openssl req -new -x509 -nodes -newkey rsa:3072 -sha256 -days 365 \
            -subj '/CN=OBSR kind MCP workload CA' \
            -addext 'basicConstraints=critical,CA:true,pathlen:0' \
            -addext 'keyUsage=critical,keyCertSign,cRLSign' \
            -keyout "$dir/ca.key" -out "$dir/ca.crt"
    fi
    for role in server client; do
        local -a verify=(-CAfile "$dir/ca.crt")
        if [[ $role == server ]]; then
            purpose=serverAuth
            extensions="subjectAltName=DNS:$host,DNS:$host.cluster.local"
            verify+=(-purpose sslserver -verify_hostname "$host")
        else
            purpose=clientAuth
            extensions=
            verify+=(-purpose sslclient)
        fi
        if [[ -s $dir/$role.key && -s $dir/$role.crt ]] &&
            openssl x509 -in "$dir/$role.crt" -checkend 86400 -noout >/dev/null &&
            openssl verify "${verify[@]}" "$dir/$role.crt" >/dev/null 2>&1; then
            continue
        fi
        openssl req -new -nodes -newkey rsa:2048 -sha256 -subj "/CN=obsr-mcp-$role" \
            -keyout "$dir/$role.key.next" -out "$dir/$role.csr"
        openssl x509 -req -sha256 -days 30 -in "$dir/$role.csr" \
            -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
            -set_serial "0x$(openssl rand -hex 16)" -out "$dir/$role.crt.next" \
            -extfile <(printf 'basicConstraints=critical,CA:false\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%s\n%s\n' \
                "$purpose" "$extensions")
        mv "$dir/$role.key.next" "$dir/$role.key"
        mv "$dir/$role.crt.next" "$dir/$role.crt"
        rm "$dir/$role.csr"
        mcp_tls_rotated=true
    done
}
provision_mcp_secrets() {
    local dir=$state/mcp-tls mcp_tls_rotated=false deployed
    make_mcp_tls
    k -n obsr create secret generic obsr-mcp-api-client \
        --from-file="ca.crt=$dir/ca.crt" --from-file="tls.crt=$dir/client.crt" \
        --from-file="tls.key=$dir/client.key" --dry-run=client -o yaml | secret_stream
    k -n obsr create secret generic obsr-api-mcp-listener \
        --from-file="client-ca.crt=$dir/ca.crt" --from-file="tls.crt=$dir/server.crt" \
        --from-file="tls.key=$dir/server.key" --dry-run=client -o yaml | secret_stream
    if [[ ! -s $state/mcp-cursor.keys ]]; then
        openssl rand -base64 32 >"$state/mcp-cursor.keys.next"
        mv "$state/mcp-cursor.keys.next" "$state/mcp-cursor.keys"
    fi
    k -n obsr create secret generic obsr-mcp-cursor-keys \
        --from-file="cursor_keys=$state/mcp-cursor.keys" --dry-run=client -o yaml | secret_stream
    # Both processes load TLS files on startup, not when the volume is updated.
    if [[ $mcp_tls_rotated == true ]]; then
        deployed=$(k -n obsr get deployment "$app_release-mcp" --ignore-not-found -o name) ||
            die 'cannot determine MCP deployment status after renewing certificates'
        if [[ -n $deployed ]]; then
            k -n obsr rollout restart "deployment/$app_release-api" "$deployed"
        fi
    fi
}
namespace() {
    k create namespace "$1" --dry-run=client -o yaml | k apply -f -
}
secret_stream() {
    # Client-side apply would persist an extra copy in the last-applied annotation.
    k apply --server-side --field-manager=obsr-kind -f -
}
copy_secret() {
    k -n obsr-deps get secret "$1" -o json |
        jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name, namespace: "obsr"}}' |
        secret_stream
}
ensure_cluster() {
    local clusters
    clusters=$(kind get clusters)
    if grep -Fxq "$cluster" <<<"$clusters"; then
        require_cluster
        [[ $(<"$state/provider") == "$KIND_EXPERIMENTAL_PROVIDER" ]] ||
            die "cluster was created with $(<"$state/provider")"
        k get namespace kube-system >/dev/null
    else
        printf '%s\n' "$KIND_EXPERIMENTAL_PROVIDER" >"$state/provider"
        kind create cluster --name "$cluster" --image "$KIND_NODE_IMAGE" \
            --config "$here/kind-config.yaml" --kubeconfig "$KUBECONFIG" --wait 180s
    fi
}
configure_dns() {
    local corefile rewrite
    corefile=$(k -n kube-system get configmap coredns -o jsonpath='{.data.Corefile}')
    # Use the existing ConfigMap volume, without replacing kind's Corefile defaults.
    if ! grep -Fq 'import /etc/coredns/obsr-rewrite.conf' <<<"$corefile"; then
        grep -q '^\.:53 {' <<<"$corefile" || die 'unexpected kind CoreDNS configuration'
        corefile=$(sed '/^\.:53 {/a\    import /etc/coredns/obsr-rewrite.conf' <<<"$corefile")
    fi
    rewrite=$(render "$here/manifests/coredns-rewrite.conf")
    k -n kube-system patch configmap coredns --type merge --patch "$(
        jq -n --arg corefile "$corefile" --arg rewrite "$rewrite" \
            '{data: {Corefile: $corefile, "obsr-rewrite.conf": $rewrite}}'
    )"
    # The kubeadm CoreDNS deployment mounts only the Corefile key by default.
    k -n kube-system patch deployment coredns --type strategic --patch \
        '{"spec":{"template":{"spec":{"volumes":[{"name":"config-volume","configMap":{"name":"coredns","items":[{"key":"Corefile","path":"Corefile"},{"key":"obsr-rewrite.conf","path":"obsr-rewrite.conf"}]}}]}}}}'
    k -n kube-system rollout status deployment/coredns --timeout=120s
}
up() {
    need kubectl helm openssl jq curl sha256sum
    provider
    min_version kind "${KIND_VERSION#v}" "$(kind version)"
    min_version kubectl "$KUBECTL_MIN_VERSION" "$(kubectl version --client -o json | jq -r .clientVersion.gitVersion)"
    min_version helm "$HELM_MIN_VERSION" "$(helm version --short)"
    min_version curl "$CURL_MIN_VERSION" "$(curl --version)"
    "$KIND_EXPERIMENTAL_PROVIDER" info >/dev/null
    mkdir -p "$state"
    if [[ -f $state/domain && $(<"$state/domain") != "$domain" ]]; then
        die 'domain differs from the existing state; use down --purge before changing it'
    fi
    printf '%s\n' "$domain" >"$state/domain"
    if [[ ! -s $state/credentials.env ]]; then
        local key value
        for key in VALKEY_PASSWORD WEBUI_SECRET WORKER_SECRET CI_SECRET ADMIN_PASSWORD ALICE_PASSWORD BOB_PASSWORD; do
            value=$(openssl rand -hex 32)
            printf 'OBSR_%s=%s\n' "$key" "$value"
        done >"$state/credentials.env.next"
        mv "$state/credentials.env.next" "$state/credentials.env"
    fi
    # Add MCP credentials without replacing credentials in an existing cluster.
    local client_key client_secret
    for client_key in MCP_CI_SECRET MCP_CI_READONLY_SECRET; do
        if ! grep -q "^OBSR_$client_key=" "$state/credentials.env"; then
            client_secret=$(openssl rand -hex 32)
            printf 'OBSR_%s=%s\n' "$client_key" "$client_secret" >>"$state/credentials.env"
        fi
    done
    if [[ ! -s $state/api-session.keys ]]; then
        openssl rand -base64 32 >"$state/api-session.keys.next"
        mv "$state/api-session.keys.next" "$state/api-session.keys"
    fi
    if [[ ! -s $state/signer.kek ]]; then
        openssl rand -base64 32 >"$state/signer.kek.next"
        mv "$state/signer.kek.next" "$state/signer.kek"
    fi
    credentials

    stage 'Create the kind cluster and development namespaces'
    ensure_cluster
    namespace obsr
    namespace obsr-deps
    k label --overwrite namespace obsr pod-security.kubernetes.io/enforce=restricted
    k label --overwrite namespace obsr obsr-deps obsr.dev/gateway-access=true
    make_tls
    k -n kube-system create secret tls obsr-dev-tls --cert="$state/tls.crt" \
        --key="$state/tls.key" --dry-run=client -o yaml | secret_stream
    k -n obsr create configmap obsr-dev-ca --from-file="ca.crt=$state/ca.crt" \
        --dry-run=client -o yaml | k apply -f -
    provision_mcp_secrets

    stage 'Install Gateway API and the Traefik data plane'
    download "$GATEWAY_API_MANIFEST_URL" "$GATEWAY_API_MANIFEST_SHA256" "$state/gateway-api.yaml"
    k apply --server-side -f "$state/gateway-api.yaml"
    k wait --for=condition=Established crd/gateways.gateway.networking.k8s.io \
        crd/httproutes.gateway.networking.k8s.io crd/grpcroutes.gateway.networking.k8s.io --timeout=120s
    download "$TRAEFIK_CHART_URL" "$TRAEFIK_CHART_SHA256" "$state/traefik.tgz"
    h upgrade --install rke2-traefik "$state/traefik.tgz" \
        --namespace kube-system --skip-crds \
        -f "$here/manifests/traefik-values.yaml" --set-string "image.digest=$TRAEFIK_IMAGE_DIGEST" \
        --wait --timeout 5m
    render "$here/manifests/gateway.yaml" | k apply -f -
    k -n kube-system wait --for=condition=Programmed gateway/obsr --timeout=120s
    configure_dns

    stage 'Install CloudNativePG and provision PostgreSQL'
    download "$CNPG_MANIFEST_URL" "$CNPG_MANIFEST_SHA256" "$state/cnpg.yaml"
    # Pin the operator before applying, not after a tag-based Pod may have run.
    sed -E "s|^([[:space:]]+image:) .*cloudnative-pg[^ ]*$|\1 $CNPG_OPERATOR_IMAGE|" \
        "$state/cnpg.yaml" | k apply --server-side -f -
    k wait --for=condition=Established crd/clusters.postgresql.cnpg.io --timeout=120s
    k -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=600s
    render "$here/manifests/postgres.yaml" | k apply -f -
    k -n obsr-deps wait --for=condition=Ready cluster/obsr-pg --timeout=600s
    copy_secret obsr-pg-app
    copy_secret obsr-pg-ca

    stage 'Start authenticated Valkey and import the Keycloak realm'
    jq -n --rawfile env "$state/credentials.env" '
        ($env | split("\n") | map(select(length > 0) | split("=") | {key: .[0], value: .[1]}) | from_entries) as $creds
        | {apiVersion: "v1", kind: "Secret", metadata: {name: "obsr-valkey", namespace: "obsr-deps"},
           data: {password: ($creds.OBSR_VALKEY_PASSWORD | @base64)}},
          {apiVersion: "v1", kind: "Secret", metadata: {name: "obsr-oidc", namespace: "obsr"},
           data: {"client-secret": ($creds.OBSR_WEBUI_SECRET | @base64)}}
    ' | secret_stream
    k -n obsr create secret generic obsr-api-session --from-file="keys=$state/api-session.keys" \
        --dry-run=client -o yaml | secret_stream
    k -n obsr create secret generic obsr-signer-kek --from-file="kek=$state/signer.kek" \
        --dry-run=client -o yaml | secret_stream
    if [[ ! -s $state/dispatcher-private.pem ]]; then
        openssl genpkey -algorithm Ed25519 -out "$state/dispatcher-private.pem.next"
        mv "$state/dispatcher-private.pem.next" "$state/dispatcher-private.pem"
    fi
    k -n obsr create secret generic obsr-dispatcher-private-key \
        --from-file="private.pem=$state/dispatcher-private.pem" --dry-run=client -o yaml | secret_stream
    openssl pkey -in "$state/dispatcher-private.pem" -pubout |
        k -n obsr create secret generic obsr-dispatcher-public-key \
            --from-file=public.pem=/dev/stdin --dry-run=client -o yaml | secret_stream
    copy_secret obsr-valkey
    grep -v '^OBSR_VALKEY_PASSWORD=' "$state/credentials.env" |
        k -n obsr-deps create secret generic obsr-keycloak \
            --from-env-file=/dev/stdin --dry-run=client -o yaml | secret_stream
    # Keycloak imports the realm only at startup.
    local realm realm_hash
    realm=$(render "$here/keycloak/obsr-realm.json")
    jq -e -f "$here/keycloak/realm-contract.jq" <<<"$realm" >/dev/null ||
        die 'Keycloak realm does not satisfy the development identity contract'
    realm_hash=$(sha256sum <<<"$realm")
    printf '%s\n' "$realm" |
        k -n obsr-deps create configmap obsr-keycloak-realm \
            --from-file=obsr-realm.json=/dev/stdin --dry-run=client -o yaml | k apply -f -
    render "$here/manifests/valkey.yaml" | k apply -f -
    render "$here/manifests/keycloak.yaml" |
        sed "s|@@REALM_SHA256@@|${realm_hash%% *}|g" | k apply -f -
    render "$here/manifests/keycloak-route.yaml" | k apply -f -
    local app
    for app in obsr-valkey obsr-keycloak; do
        k -n obsr-deps rollout status "deployment/$app" --timeout=300s
    done
    curl --fail --silent --show-error --retry 10 --retry-all-errors --retry-max-time 40 \
        --connect-timeout 2 --max-time 5 --cacert "$state/ca.crt" \
        --resolve "id.$domain:8443:127.0.0.1" --noproxy '*' \
        "$issuer/.well-known/openid-configuration" |
        jq -e --arg issuer "$issuer" '.issuer == $issuer' >/dev/null
    printf '\nOIDC issuer: %s\nCA: %s\nRun %s check to verify the development environment.\n' \
        "$issuer" "$state/ca.crt" "$0"
}
down() {
    if [[ -s $KUBECONFIG ]]; then
        provider
        [[ $(<"$state/provider") == "$KIND_EXPERIMENTAL_PROVIDER" ]] ||
            die "cluster was created with $(<"$state/provider")"
        kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG"
        rm -f "$KUBECONFIG"
    fi
    if [[ ${1:-} == --purge ]]; then
        rm -rf -- "$state"
    fi
}
signer_api_policy() {
    k -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o json |
        jq -e --arg release "$app_release" -f "$here/manifests/signer-kube-api-policy.jq"
}
deploy() {
    need kubectl helm jq
    require_cluster
    signer_api_policy | k apply -f - || die 'cannot configure signer egress to the Kubernetes API'
    h upgrade --install "$app_release" "$here/../helm/obsr" --namespace obsr \
        -f "$here/values-dev.yaml" --set-string "global.domain=$domain" \
        --set-string "api.config.oidc.issuer=$issuer" \
        --set-string "dispatcher.config.oidc.issuer=$issuer" \
        --set-string "signer.globalKey.userId=OBSR kind development <signer@$domain>" "$@"
}
deploy_worker() {
    require_cluster
    container_engine
    "$KIND_EXPERIMENTAL_PROVIDER" exec "$cluster-control-plane" \
        sh -ec 'test -c /dev/kvm && test -c /dev/vhost-vsock' ||
        die 'the kind node must have /dev/kvm and /dev/vhost-vsock; enable them on the host before creating the cluster'
    credentials
    namespace obsr-workers
    k label --overwrite namespace obsr-workers pod-security.kubernetes.io/enforce=privileged
    k label --overwrite "node/$cluster-control-plane" obsr.dev/worker=true
    k -n obsr-workers create configmap obsr-dev-ca --from-file="ca.crt=$state/ca.crt" \
        --dry-run=client -o yaml | k apply -f -
    printf '%s' "$OBSR_WORKER_SECRET" |
        k -n obsr-workers create secret generic obsr-worker-oidc --from-file=client-secret=/dev/stdin \
            --dry-run=client -o yaml | secret_stream
    h upgrade --install obsr "$here/../helm/obsr" --namespace obsr-workers \
        -f "$here/values-worker.yaml" \
        --set-string "worker.config.gateway.url=https://worker.$domain:9443" \
        --set-string "worker.config.oidc.issuer=$issuer" \
        --set-string "worker.config.storage.trusted_origins[0]=https://storage.$domain:8443" "$@"
}
build_images() {
    [[ $# -gt 0 ]] || die 'use build-images TAG [TARGET...]'
    local tag=$1 target revision LC_ALL=C
    shift
    [[ $tag =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$ ]] || die "invalid image tag: $tag"
    if [[ $# == 0 ]]; then
        set -- "${image_targets[@]}"
    fi
    for target in "$@"; do
        case $target in
            admin|backend|api|webui|mcp|publisher|worker) ;;
            *) die "unknown image target '$target'; choose from: ${image_targets[*]}" ;;
        esac
    done
    container_engine
    need git
    revision=$(git -C "$repo" rev-parse HEAD) || die 'cannot resolve checkout HEAD'
    for target in "$@"; do
        "$KIND_EXPERIMENTAL_PROVIDER" build -f "$repo/deploy/container/Containerfile" \
            --build-arg "OBSR_GIT_COMMIT=${revision:0:12}" --target "$target" \
            -t "obsr-$target:$tag" "$repo"
    done
}
load_image() {
    require_cluster
    provider
    [[ $(<"$state/provider") == "$KIND_EXPERIMENTAL_PROVIDER" ]] ||
        die "cluster was created with $(<"$state/provider")"
    if [[ $KIND_EXPERIMENTAL_PROVIDER == docker ]]; then
        kind load docker-image --name "$cluster" "$@"
    else
        (
            archive=$(mktemp "$state/image.XXXXXXXX")
            trap 'rm -f "$archive"' EXIT
            for image in "$@"; do
                podman save --format docker-archive -o "$archive" "$image"
                kind load image-archive --name "$cluster" "$archive"
            done
        )
    fi
}

timed_stage() {
    local label=$1 started=$SECONDS
    shift
    stage "$label"
    "$@"
    printf '%s: %ss\n' "$label" "$((SECONDS - started))"
}

quickstart_hosts() {
    local part host
    local -a hosts=() unresolved=()
    for part in api build id worker storage download mcp; do
        host=$part.$domain
        hosts+=("$host")
        # An IPv6 loopback answer is harmless, but kind publishes on IPv4 only.
        if ! getent hosts "$host" | awk '$1 != "127.0.0.1" && $1 != "::1" { exit 1 }' ||
           ! getent ahostsv4 "$host" | awk '$1 != "127.0.0.1" { exit 1 }'; then
            unresolved+=("$host")
        fi
    done
    if (( ${#unresolved[@]} )); then
        printf 'Hosts not resolving to IPv4 loopback: %s\nAdd this line to /etc/hosts:\n  127.0.0.1 %s\n' \
            "${unresolved[*]}" "${hosts[*]}" >&2
        die 'For a new environment, you can also set OBSR_DEV_DOMAIN=obsr.test and map the same names under obsr.test.'
    fi
}

quickstart_rollout() {
    k -n obsr rollout status deployment,statefulset --timeout=300s \
        -l "app.kubernetes.io/part-of=obsr,app.kubernetes.io/instance=$app_release"
    k -n obsr-workers rollout status daemonset/obsr-worker --timeout=300s
}

quickstart_seed() (
    local api=$1 download_url=$2 archive=$3 boot_rpm=$4 boot_name=$5 scratch token
    local project=obsr-quickstart:base
    scratch=$(mktemp -d "$state/login.XXXXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    credentials
    login admin "$OBSR_ADMIN_PASSWORD" "$state" "$domain" "$scratch" |
        cargo run --locked -q -p obsr-compat-qa -- e2e seed-base \
            --api "$api" --download-url "$download_url" --ca "$state/ca.crt" \
            --archive "$archive" --project "$project" --admin-token-stdin

    token=$(login admin "$OBSR_ADMIN_PASSWORD" "$state" "$domain" "$scratch")
    [[ $token =~ ^[A-Za-z0-9._-]+$ ]] || die 'invalid OIDC access token'
    printf 'Authorization: Bearer %s\n' "$token" >"$scratch/authorization"
    local -a put=(curl --disable --fail --silent --show-error --noproxy '*' --max-time 120
        --cacert "$state/ca.crt" --header "@$scratch/authorization" --request PUT)
    "${put[@]}" --header 'Content-Type: application/octet-stream' --upload-file "$boot_rpm" \
        "$api/build/$project/standard/x86_64/_repository/$boot_name" >/dev/null
    {
        cat "$repo/crates/obsr-compat-qa/e2e/fixtures/base/prjconf"
        printf '\nVMinstall: kernel-obs-build\n'
    } | "${put[@]}" --header 'Content-Type: text/plain' --data-binary @- \
        "$api/source/$project/_config" >/dev/null
)

quickstart() (
    # Do not trace or export the credentials sourced by the deployment and login.
    set +avx
    local skip_build=false boot_rpm boot_name
    if [[ ${1:-} == --skip-build ]]; then
        skip_build=true
        shift
    fi
    [[ $# == 1 ]] || die 'use quickstart [--skip-build] BOOT_RPM'
    need cargo rpm rpmkeys cpio getent realpath
    [[ $(uname -m) == x86_64 && -c /dev/kvm && -c /dev/vhost-vsock ]] ||
        die 'quickstart needs Linux x86_64 with /dev/kvm and /dev/vhost-vsock'
    boot_rpm=$(realpath -e -- "$1") && [[ -f $boot_rpm && -r $boot_rpm ]] ||
        die 'provide a readable, trusted kernel-obs-build RPM'
    boot_name=$(rpm -qp --queryformat '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$boot_rpm") &&
        [[ $boot_name =~ ^kernel-obs-build-[A-Za-z0-9._+~-]+\.x86_64\.rpm$ ]] ||
        die 'BOOT_RPM must be an x86_64 kernel-obs-build RPM'
    quickstart_hosts

    cd -- "$repo"
    local tag=quickstart registry='' target component image id oscrc
    local api=https://api.$domain:8443 download_url=https://download.$domain:8443/repositories
    local work=$PWD/target/quickstart
    local -a images=() app_values=()
    local -A image_ids=()
    timed_stage 'Prepare the kind environment' up
    if [[ $skip_build == false ]]; then
        timed_stage 'Build local OBSR images' build_images "$tag"
    fi

    # Podman saves unqualified local images in the localhost namespace.
    if [[ $KIND_EXPERIMENTAL_PROVIDER == podman ]]; then
        registry=localhost
    fi
    for target in "${image_targets[@]}"; do
        image=${registry:+$registry/}obsr-$target:$tag
        image_ids[$target]=$("$KIND_EXPERIMENTAL_PROVIDER" image inspect --format '{{.Id}}' "$image") ||
            die "local image $image is unavailable; rerun quickstart without --skip-build"
        images+=("$image")
    done
    timed_stage 'Load local OBSR images' load_image "${images[@]}"

    for component in migrations api webui mcp dispatcher scheduler signer publisher srcstore repostore; do
        app_values+=(--set-string "$component.image.tag=$tag" --set-string "$component.image.pullPolicy=Never")
        # Keep the stable local tag, but roll out rebuilt images. The publisher
        # is a sidecar in the repostore Pod; the migration Job is recreated by Helm.
        case $component in
            migrations|publisher) continue ;;
            api|webui|mcp) id=${image_ids[$component]} ;;
            repostore) id=${image_ids[backend]}/${image_ids[publisher]} ;;
            *) id=${image_ids[backend]} ;;
        esac
        app_values+=(--set-string "$component.podAnnotations.quickstart-image-id=$id")
    done
    timed_stage 'Deploy OBSR, storage and MCP' deploy \
        -f "$here/values-storage.yaml" -f "$here/values-build.yaml" -f "$here/values-mcp.yaml" \
        --set-string "global.image.registry=$registry" \
        --set-string "srcstore.shards[0].externalOrigin=https://storage.$domain:8443" \
        --set-string "repostore.shards[0].externalOrigin=https://storage.$domain:8443" \
        "${app_values[@]}"
    timed_stage 'Deploy the native KVM worker' deploy_worker \
        --set-string "global.image.registry=$registry" --set-string "worker.image.tag=$tag" \
        --set-string worker.image.pullPolicy=Never \
        --set-string "worker.podAnnotations.quickstart-image-id=${image_ids[worker]}"
    timed_stage 'Wait for the OBSR and worker rollouts' quickstart_rollout
    timed_stage 'Prepare the Leap build root' cargo run --locked -q -p obsr-compat-qa -- \
        e2e base-archive --cache "$work/rpms" --out "$work/base.cpio"
    timed_stage 'Seed obsr-quickstart:base and project boot inputs' \
        quickstart_seed "$api" "$download_url" "$work/base.cpio" "$boot_rpm" "$boot_name"

    oscrc=$(mktemp "$state/oscrc.XXXXXXXX")
    printf '[general]\napiurl=%s\n\n[%s]\ncafile=%s\n' "$api" "$api" "$state/ca.crt" >"$oscrc"
    mv -- "$oscrc" "$state/oscrc"
    printf '\nAPI: %s\nWeb UI: https://build.%s:8443/\nMCP: https://mcp.%s:8443/\nDownloads: %s\nCA: %s\nosc config: %s\n' \
        "$api" "$domain" "$domain" "$download_url" "$state/ca.crt" "$state/oscrc"
    printf 'View generated credentials in a private terminal: %q creds\nNext steps: docs/quickstart.md\n' "$0"
)

allow_containers() {
    [[ $# -gt 0 ]] || die 'use allow-containers PROJECT...'
    need kubectl jq
    require_cluster
    local pg projects errors
    pg=$(k -n obsr-deps get pods -l 'cnpg.io/cluster=obsr-pg,cnpg.io/instanceRole=primary' \
        -o json | jq -er '
            .items | select(length == 1) | .[0]
            | select(.metadata.deletionTimestamp == null and .status.phase == "Running"
                and any(.status.containerStatuses[]?; .name == "postgres" and .ready))
            | .metadata.name
        ') || die 'expected exactly one ready obsr-pg primary'
    projects=$(jq -cn --args '$ARGS.positional' -- "$@")
    # Use peer authentication inside the managed kind database Pod. Bind the
    # entire list as data and check every live project before changing any row.
    errors=$(k -n obsr-deps exec -i "$pg" -c postgres -- env \
        PGOPTIONS='-c statement_timeout=5000' \
        psql -XqAtw -v ON_ERROR_STOP=1 -h /controller/run -U postgres -d obsr \
        -v "projects=$projects" <<'SQL'
WITH requested AS (
    SELECT DISTINCT jsonb_array_elements_text($1::jsonb) AS name
), live AS (
    SELECT p.id, p.name FROM public.projects AS p
    JOIN requested AS r ON p.name = r.name
    WHERE p.deleted_at IS NULL
    ORDER BY p.id
    FOR NO KEY UPDATE OF p
), missing AS (
    SELECT name FROM requested EXCEPT SELECT name FROM live
), actor AS (
    SELECT id FROM public.users WHERE login = 'admin'
), changed AS (
    INSERT INTO public.resource_policies AS policy
        (project_id, isolation_policy, updated_by)
    SELECT live.id, 'any', actor.id FROM live CROSS JOIN actor
    WHERE NOT EXISTS (SELECT FROM missing)
    ON CONFLICT (project_id, package_id) DO UPDATE
    SET isolation_policy = EXCLUDED.isolation_policy,
        updated_by = EXCLUDED.updated_by,
        updated_at = statement_timestamp()
    WHERE policy.isolation_policy IS DISTINCT FROM EXCLUDED.isolation_policy
)
SELECT 'unknown project: ' || to_json(name)::text FROM missing
UNION ALL
SELECT 'kind admin user missing; sign in as admin first'
WHERE NOT EXISTS (SELECT FROM actor)
\bind :projects
\g
SQL
    ) || die 'could not set the kind project isolation policy; ensure migrations have run'
    [[ -z $errors ]] || die "$errors"
}

image_smoke() (
    export LC_ALL=C
    local image=$1 tagged=${1%%@*} digest='' registry='' name tag
    local repository='[a-z0-9]+([._-][a-z0-9]+)*'
    local tag_pattern='[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}'
    [[ ${tagged##*/} =~ ^obsr-($repository):($tag_pattern)$ ]] ||
        die 'supply an obsr-<name> image with an explicit tag and optional SHA-256 digest'
    name=${BASH_REMATCH[1]} tag=${BASH_REMATCH[3]}
    [[ $tag != latest ]] || die 'image-smoke does not accept the latest tag'
    if [[ $image == *@* ]]; then
        digest=${image#*@}
        [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]] || die 'invalid image digest; use sha256:<64 lowercase hex characters>'
    fi
    if [[ $tagged == */* ]]; then
        local host_label='[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?'
        local host="($host_label([.]$host_label)*|\[[a-fA-F0-9:]+\])"
        local path_part='[a-z0-9]+(([.]|_{1,2}|-+)[a-z0-9]+)*'
        registry=${tagged%/*}
        [[ $registry =~ ^($host(:[0-9]+)?|$path_part)(/$path_part)*$ ]] ||
            die 'invalid image registry or repository prefix'
    fi

    need kubectl helm jq openssl
    require_cluster
    local enforcement
    enforcement=$(k get namespace obsr -o jsonpath='{.metadata.labels.pod-security\.kubernetes\.io/enforce}')
    [[ $enforcement == restricted ]] || die 'the obsr namespace must enforce restricted Pod Security; run up first'

    local nonce release selector manifests job help_pod='' applied=false
    nonce=$(openssl rand -hex 12)
    release=obsr-image-smoke-$nonce
    selector=obsr.dev/image-smoke=$release
    local -a image_values=(
        --set-string "global.image.registry=$registry"
        --set-string "migrations.image.name=$name"
        --set-string "migrations.image.tag=$tag"
    )
    if [[ -n $digest ]]; then
        image_values+=(--set-string "migrations.image.digest=$digest")
    fi

    # Retain the actual chart security contexts and image for the --help Pod.
    manifests=$(h template "$release" "$here/../helm/obsr" --namespace obsr \
        --show-only templates/migrate/configmap.yaml --show-only templates/migrate/job.yaml \
        --set migrations.enabled=true "${image_values[@]}" |
        k -n obsr label --local -f - "$selector" -o json |
        jq -es '{apiVersion: "v1", kind: "List", items: .}')
    job=$(jq -er '.items[] | select(.kind == "Job") | .metadata.name' <<<"$manifests")

    # The job cleanup also covers partial applies. Leave unrelated resources alone.
    # shellcheck disable=SC2317,SC2329
    image_smoke_cleanup() {
        local status=$?
        trap - EXIT
        if [[ $applied == true ]]; then
            k -n obsr delete job,configmap -l "$selector" --cascade=foreground \
                --ignore-not-found --timeout=30s >/dev/null || status=1
        fi
        if [[ -n $help_pod ]]; then
            k -n obsr delete "$help_pod" --ignore-not-found --timeout=30s >/dev/null || status=1
        fi
        exit "$status"
    }
    trap image_smoke_cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    stage "Smoke-test $image --help under restricted Pod Security"
    # Use the image entrypoint; help needs no migration configuration.
    help_pod=$(jq -e --arg release "$release" '
        .items[] | select(.kind == "Job")
        | {apiVersion: "v1", kind: "Pod",
           metadata: {name: ($release + "-help")}, spec: .spec.template.spec}
        | del(.spec.volumes, .spec.containers[0].volumeMounts, .spec.containers[0].command)
        | .spec.containers[0].args = ["--help"]
    ' <<<"$manifests" | k -n obsr create -f - -o name)
    if ! k -n obsr wait --for='jsonpath={.status.phase}=Succeeded' "$help_pod" --timeout=120s; then
        k -n obsr describe "$help_pod" >&2
        die 'the --help Pod did not succeed'
    fi
    local help
    help=$(k -n obsr logs "$help_pod")
    grep -Eq '^Usage:[[:space:]]+obsr-admin([[:space:]]|$)' <<<"$help" ||
        die 'the --help Pod logs did not contain obsr-admin usage'

    stage 'Start the chart migration Job without installing a Helm release'
    local existing
    existing=$(k -n obsr get -f - --ignore-not-found -o name <<<"$manifests")
    [[ -z $existing ]] || die "smoke resource name collision: $existing"
    applied=true
    k -n obsr apply -f - <<<"$manifests"
    local job_uid migrate_pod
    job_uid=$(k -n obsr get "job/$job" -o jsonpath='{.metadata.uid}')
    if ! migrate_pod=$(k -n obsr wait --for=create -l "batch.kubernetes.io/controller-uid=$job_uid" \
        pod --timeout=60s -o name); then
        k -n obsr describe "job/$job" >&2
        die 'the migration Job did not create a Pod'
    fi
    # No database is configured, so the process may already have exited.
    # A scheduled Pod alone is not proof it ran.
    if ! k -n obsr wait --for='jsonpath={.status.containerStatuses[?(@.name=="migrate")].state.*.startedAt}' \
        "$migrate_pod" --timeout=60s ||
       ! k -n obsr get "$migrate_pod" -o json | jq -e '
          .status.containerStatuses[] | select(.name == "migrate" and (.containerID // "") != "")
          | .state
          | (.running.startedAt // .terminated.startedAt // "") as $started
          | $started != "" and $started != "0001-01-01T00:00:00Z"
            and .terminated.reason != "StartError" and .terminated.reason != "ContainerCannotRun"
       ' >/dev/null; then
        k -n obsr describe "$migrate_pod" >&2
        die 'the migration container did not start'
    fi
    printf 'Migration container started (migration success is not required).\n'
)

usage() {
    printf 'Usage: %s {up|down [--purge]|status|check|mcp-rollout-check|mcp-ingress-check|deploy [helm args]|deploy-worker [helm args]|build-images TAG [TARGET...]|load-image IMAGE...|quickstart [--skip-build] BOOT_RPM|allow-containers PROJECT...|image-smoke ADMIN_IMAGE|creds}\n' "$0"
}
choose_domain
case ${1:-} in
    up) [[ $# == 1 ]] || die 'up takes no arguments'; up ;;
    down) [[ $# == 1 || ( $# == 2 && $2 == --purge ) ]] || die 'use down [--purge]'; down "${2:-}" ;;
    status)
        [[ $# == 1 ]] || die 'status takes no arguments'
        require_cluster
        k get nodes
        k -n kube-system get gateway obsr
        k -n obsr-deps get clusters,pods
        h list -n obsr
        ;;
    check|mcp-rollout-check|mcp-ingress-check)
        [[ $# == 1 ]] || die "$1 takes no arguments"
        need kubectl helm curl jq openssl
        require_cluster
        credentials
        # shellcheck source=check.sh
        source "$here/check.sh"
        case $1 in
            check) check_environment ;;
            mcp-rollout-check) mcp_rollout_check ;;
            mcp-ingress-check) need cmp; mcp_ingress_check ;;
        esac
        ;;
    deploy) shift; deploy "$@" ;;
    deploy-worker) shift; deploy_worker "$@" ;;
    build-images) shift; build_images "$@" ;;
    load-image) shift; [[ $# -gt 0 ]] || die 'supply at least one image'; load_image "$@" ;;
    quickstart)
        shift
        # shellcheck source=../../crates/obsr-compat-qa/scripts/kind-login.sh
        source "$repo/crates/obsr-compat-qa/scripts/kind-login.sh"
        quickstart "$@"
        ;;
    allow-containers) shift; allow_containers "$@" ;;
    image-smoke) [[ $# == 2 ]] || die 'use image-smoke ADMIN_IMAGE'; image_smoke "$2" ;;
    creds)
        [[ $# == 1 ]] || die 'creds takes no arguments'
        [[ -s $state/credentials.env ]] || die 'development credentials not found'
        printf 'Realm users: admin, alice, bob. Confidential clients: obsr-webui, obsr-worker-default, obsr-ci, obsr-mcp-ci, obsr-mcp-ci-readonly.\n'
        cat "$state/credentials.env"
        ;;
    -h|--help) usage ;;
    *) usage >&2; exit 2 ;;
esac
