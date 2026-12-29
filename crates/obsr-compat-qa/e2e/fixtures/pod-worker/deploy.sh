#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd -- "$here/../../../../.." && pwd -P)
kind=$repo/deploy/kind

die() { printf 'pod-worker deploy: %s\n' "$*" >&2; exit 1; }
k() { kubectl --kubeconfig "$work/kubeconfig" "$@"; }
h() { helm --kubeconfig "$work/kubeconfig" "$@"; }
vm() { bash "$here/vm.sh" "$@"; }
# shellcheck source=deploy-native.sh
source "$here/deploy-native.sh"

[[ $# == 2 ]] || die 'use deploy.sh WORK userns|kata'
work=$(cd -- "$1" && pwd -P)
mode=$2
case $mode in userns|kata) ;; *) die 'mode must be userns or kata' ;; esac
case $work in
    "$repo"/target/*) ;; # Excluded from the Docker context.
    "$repo"|"$repo"/*) die 'keep the private VM workspace outside the checkout or below target/' ;;
esac
for tool in crane curl docker envsubst git helm jq kubectl openssl sha256sum tar; do
    command -v "$tool" >/dev/null || die "missing $tool"
done
[[ -s $work/kubeconfig && -s $work/nodes.env ]] || die 'missing disposable VM kubeconfig or node metadata'
# shellcheck source=/dev/null
source "$work/nodes.env"
# shellcheck source=/dev/null
source "$kind/versions.env"
[[ $(k config view --minify -o jsonpath='{.clusters[0].cluster.server}') =~ ^https://127\.0\.0\.1:[0-9]+$ ]] ||
    die 'the disposable kubeconfig must use the VM loopback tunnel'
nodes=$(k get nodes -o json)
jq -e --arg control "$CONTROL_NODE" --arg build "$BUILD_NODE" '
    (.items | length == 2)
    and ([.items[] | select(.metadata.labels["obsr.io.node-restriction.kubernetes.io/qa-control"] == "true") | .metadata.name] == [$control])
    and ([.items[] | select(.metadata.labels["obsr.io.node-restriction.kubernetes.io/build"] == "true") | .metadata.name] == [$build])
    and all(.items[]; .metadata.labels["kubernetes.io/arch"] == "amd64" and
        any(.status.conditions[]; .type == "Ready" and .status == "True"))
' <<<"$nodes" >/dev/null || die 'expected one ready trusted x86_64 node and one distinct ready x86_64 build node'
[[ $CONTROL_NODE != "$BUILD_NODE" && $STORAGE_IP != "$CONTROL_IP" && $STORAGE_IP != "$BUILD_IP" ]] ||
    die 'control, build and storage must be distinct'
existing=$(k get ns obsr obsr-deps cnpg-system obsr-scratch-builds obsr-scratch-system --ignore-not-found -o name)
[[ -z $existing ]] ||
    die 'refusing to redeploy on an existing OBSR stack'
control_cidr=$(jq -er --arg control "$CONTROL_NODE" '
    .items[] | select(.metadata.name == $control) | .spec.podCIDR | select(type == "string" and length > 0)
' <<<"$nodes")

domain=qa-pod-worker.localhost
storage_host=storage.qa-pod-worker.test
issuer=https://id.$domain:8443/realms/obsr
registry=obsr-qa.invalid/local
tag=qa-local
scratch_inputs

# Never send the build context to a remote builder or publish any images.
[[ -z ${DOCKER_HOST:-} || $DOCKER_HOST == unix:///* ]] || die 'Docker must use a local Unix socket'
builder_info=$(docker buildx inspect) || die 'select a local Buildx builder with OCI export support'
builder=$(awk '$1 == "Name:" {print $2; exit}' <<<"$builder_info")
driver=$(awk '$1 == "Driver:" {print $2; exit}' <<<"$builder_info")
mapfile -t endpoints < <(awk '$1 == "Endpoint:" {print $2}' <<<"$builder_info")
[[ -n $builder && ($driver == docker || $driver == docker-container) && ${#endpoints[@]} == 1 ]] ||
    die 'select a single-node local Docker or docker-container Buildx builder'
endpoint=${endpoints[0]}
if [[ $endpoint != unix:///* ]]; then
    endpoint=$(docker context inspect "$endpoint" --format '{{.Endpoints.docker.Host}}')
fi
[[ $endpoint == unix:///* ]] || die 'Buildx must use a local Unix socket'

mkdir -p "$work/private"
state=$(mktemp -d "$work/private/deploy.XXXXXXXX")
trap 'rm -rf -- "$state"' EXIT
secret_stream() { k apply --server-side --field-manager=obsr-qa-deploy -f - >/dev/null; }
secret_file() {
    local ns=$1 name=$2
    shift 2
    k -n "$ns" create secret generic "$name" "$@" --dry-run=client -o yaml | secret_stream
}
copy_dependency_secret() {
    k -n obsr-deps get secret "$1" -o json |
        jq '{apiVersion, kind, type, data, metadata: {name: .metadata.name, namespace: "obsr"}}' |
        secret_stream
}
download() {
    local url=$1 hash=$2 path=$3
    curl --fail --silent --show-error --location --max-time 120 "$url" -o "$path"
    printf '%s  %s\n' "$hash" "$path" | sha256sum --check --status ||
        die "checksum mismatch: $url"
}

import_image() {
    local node=$1 archive=$2 ref=$3
    local guest=/home/ubuntu/obsr-qa-image.tar
    local -a ctr=() crictl=()
    if [[ $node == build ]]; then
        ctr=(--address /run/containerd/containerd.sock)
        crictl=(--runtime-endpoint unix:///run/containerd/containerd.sock
            --image-endpoint unix:///run/containerd/containerd.sock)
    fi
    shift 3
    vm put "$work" "$node" "$archive" "$guest"
    vm ssh "$work" "$node" sudo k3s ctr "${ctr[@]}" -n k8s.io images import --local \
        --platform linux/amd64 "$@" "$guest" >&2
    vm ssh "$work" "$node" rm -- "$guest"
    vm ssh "$work" "$node" sudo k3s crictl "${crictl[@]}" inspecti "$ref" >/dev/null ||
        die "$ref is not available to CRI on $node"
}

pull_dependency() {
    local image=$1 tagged=${1%@*} digest ref layout archive
    [[ $image =~ @sha256:[a-f0-9]{64}$ ]] || die "dependency is not pinned: $image"
    layout=$state/layout
    archive=$state/image.tar
    # Download only the amd64 descriptor selected by the digest-pinned upstream reference.
    crane pull --platform linux/amd64 --format oci "$image" "$layout"
    digest=$(jq -er '.manifests | select(length == 1) | .[0].digest' "$layout/index.json")
    [[ $digest =~ ^sha256:[a-f0-9]{64}$ ]] || die 'invalid dependency descriptor'
    ref=${tagged%:*}@$digest
    jq -e --arg ref "$ref" '
        .manifests[0].annotations["io.containerd.image.name"] = $ref
    ' "$layout/index.json" >"$layout/index.new"
    mv "$layout/index.new" "$layout/index.json"
    tar -cf "$archive" -C "$layout" index.json oci-layout blobs
    import_image control "$archive" "$ref"
    rm -rf -- "$layout" "$archive"
    # CNPG uses the version in the original PostgreSQL tag.
    printf '%s@%s\n' "$tagged" "$digest"
}

printf '%s\n' 'Building and importing checkout images on the disposable nodes' >&2
revision=$(git -C "$repo" rev-parse HEAD)
declare -A digests=()
for target in admin api backend publisher webui; do
    base=$registry/obsr-$target
    archive=$state/local.tar
    docker buildx build --builder "$builder" --platform linux/amd64 --provenance=false --sbom=false \
        --build-arg "OBSR_GIT_COMMIT=${revision:0:12}" --target "$target" \
        -f "$repo/deploy/container/Containerfile" \
        --output "type=oci,name=$base:$tag,dest=$archive" "$repo"
    # Keep the OCI index bytes as the immutable image target. This works with
    # both single-manifest and index-producing versions of the OCI exporter.
    sum=$(tar -xOf "$archive" index.json | sha256sum)
    digests[$target]=sha256:${sum%% *}
    ref=$base@${digests[$target]}
    import_image control "$archive" "$ref" --index-name "$ref"
    rm -- "$archive"
done
import_image control "$certified/pod-worker.tar" "$worker_image" --index-name "$worker_image"
import_image build "$certified/pod-worker.tar" "$worker_image" --index-name "$worker_image"
digests[pod-worker]=${worker_image#*@}
import_image control "$certified/webhook.tar" "$webhook_image" --index-name "$webhook_image"

printf '%s\n' 'Importing pinned dependency images on the trusted node' >&2
traefik_image=$(pull_dependency "docker.io/library/traefik:v3.8.1@$TRAEFIK_IMAGE_DIGEST")
CNPG_OPERATOR_IMAGE=$(pull_dependency "$CNPG_OPERATOR_IMAGE")
POSTGRES_IMAGE=$(pull_dependency "$POSTGRES_IMAGE")
VALKEY_IMAGE=$(pull_dependency "$VALKEY_IMAGE")
KEYCLOAK_IMAGE=$(pull_dependency "$KEYCLOAK_IMAGE")
render() {
    sed -e "s|@@DOMAIN@@|$domain|g" -e "s|@@STORAGE_HOST@@|$storage_host|g" \
        -e "s|@@POSTGRES_IMAGE@@|$POSTGRES_IMAGE|g" \
        -e "s|@@VALKEY_IMAGE@@|$VALKEY_IMAGE|g" \
        -e "s|@@KEYCLOAK_IMAGE@@|$KEYCLOAK_IMAGE|g" "$1"
}

printf '%s\n' 'Preparing trusted namespaces and short-lived QA credentials' >&2
k create namespace obsr
k create namespace obsr-deps
k label namespace obsr pod-security.kubernetes.io/enforce=baseline
k label namespace obsr obsr-deps obsr.dev/gateway-access=true
k apply -f "$here/deploy-placement.yaml"
# Mutation must be live before any OBSR or CNPG Pods are created.
placement=(k -n obsr run obsr-qa-placement-check --image "$VALKEY_IMAGE" --dry-run=server -o json)
for ((attempt = 0; attempt < 30; attempt++)); do
    if "${placement[@]}" | jq -e '.spec.nodeSelector["obsr.io.node-restriction.kubernetes.io/qa-control"] == "true"' >/dev/null; then
        break
    fi
    sleep 1
done
(( attempt < 30 )) || die 'trusted-node placement admission did not activate'

for key in VALKEY_PASSWORD WEBUI_SECRET WORKER_SECRET CI_SECRET ADMIN_PASSWORD ALICE_PASSWORD BOB_PASSWORD; do
    printf 'OBSR_%s=%s\n' "$key" "$(openssl rand -hex 32)"
done >"$work/private/credentials.env"
# shellcheck source=/dev/null
source "$work/private/credentials.env"
printf '%s' "$OBSR_CI_SECRET" >"$work/private/client-secret"
printf '%s' "$OBSR_WORKER_SECRET" >"$state/worker-secret"
printf '%s' "$OBSR_WEBUI_SECRET" >"$state/webui-secret"
printf '%s' "$OBSR_VALKEY_PASSWORD" >"$state/valkey-password"
openssl req -new -x509 -nodes -newkey rsa:3072 -sha256 -days 3 \
    -subj '/CN=OBSR disposable pod-worker QA CA' \
    -addext 'basicConstraints=critical,CA:true,pathlen:0' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$state/ca.key" -out "$work/ca.crt"
openssl req -new -nodes -newkey rsa:2048 -sha256 -subj "/CN=*.$domain" \
    -keyout "$state/tls.key" -out "$state/tls.csr"
openssl x509 -req -sha256 -days 2 -in "$state/tls.csr" -CA "$work/ca.crt" -CAkey "$state/ca.key" \
    -set_serial "0x$(openssl rand -hex 16)" -out "$state/tls.crt" \
    -extfile <(printf 'subjectAltName=DNS:*.%s,DNS:%s\nextendedKeyUsage=serverAuth\n' "$domain" "$storage_host")
k -n kube-system create secret tls obsr-dev-tls --cert="$state/tls.crt" --key="$state/tls.key" \
    --dry-run=client -o yaml | secret_stream
k -n obsr create configmap obsr-dev-ca --from-file="ca.crt=$work/ca.crt"

printf '%s\n' 'Installing Gateway API, Traefik and the storage-only listener' >&2
download "$GATEWAY_API_MANIFEST_URL" "$GATEWAY_API_MANIFEST_SHA256" "$state/gateway-api.yaml"
k apply --server-side -f "$state/gateway-api.yaml"
k wait --for=condition=Established crd/gateways.gateway.networking.k8s.io \
    crd/httproutes.gateway.networking.k8s.io crd/grpcroutes.gateway.networking.k8s.io --timeout=120s
download "$TRAEFIK_CHART_URL" "$TRAEFIK_CHART_SHA256" "$state/traefik.tgz"
h install rke2-traefik "$state/traefik.tgz" --namespace kube-system --skip-crds \
    -f "$kind/manifests/traefik-values.yaml" \
    --set-string "image.digest=${traefik_image#*@}" --set-string image.repository=library/traefik \
    --set-string deployment.kind=Deployment \
    --set-string 'nodeSelector.obsr\.io\.node-restriction\.kubernetes\.io/qa-control=true' \
    --set 'ports.websecure.hostPort=null,ports.obsr-grpc.hostPort=null' \
    --set ports.obsr-storage.port=10443,ports.obsr-storage.hostPort=443,ports.obsr-storage.expose.default=false \
    --set-string "ports.obsr-storage.hostIP=$STORAGE_IP" \
    --set-string "providers.kubernetesGateway.statusAddress.ip=$STORAGE_IP" \
    --set-string ports.obsr-storage.transport.respondingTimeouts.readTimeout=0 \
    --wait --timeout 5m
{
    render "$kind/manifests/gateway.yaml"
    cat <<YAML
    - name: obsr-storage
      hostname: "$storage_host"
      port: 10443
      protocol: HTTPS
      tls:
        mode: Terminate
        certificateRefs:
          - name: obsr-dev-tls
      allowedRoutes:
        kinds:
          - kind: HTTPRoute
        namespaces:
          from: Selector
          selector:
            matchLabels:
              kubernetes.io/metadata.name: obsr
YAML
} | k apply -f -
k -n kube-system wait --for=condition=Programmed gateway/obsr --timeout=120s
render "$here/deploy-storage-route.yaml" | k apply -f -

# K3s imports *.override inside the default server block and *.server at
# top level. Avoid editing the managed Corefile or adding a second hosts plugin.
render "$kind/manifests/coredns-rewrite.conf" >"$state/obsr-qa.override"
cat >"$state/obsr-storage.server" <<EOF
$storage_host:53 {
    hosts {
        $STORAGE_IP $storage_host
    }
}
EOF
k -n kube-system create configmap coredns-custom \
    --from-file="$state/obsr-qa.override" --from-file="$state/obsr-storage.server"
k -n kube-system rollout restart deployment/coredns
k -n kube-system rollout status deployment/coredns --timeout=120s

printf '%s\n' 'Installing PostgreSQL, Valkey and the QA identity provider' >&2
download "$CNPG_MANIFEST_URL" "$CNPG_MANIFEST_SHA256" "$state/cnpg.yaml"
sed -E -e "s#^([[:space:]]+(image|value):) ghcr.io/cloudnative-pg/cloudnative-pg:[^ ]+\$#\1 $CNPG_OPERATOR_IMAGE#" \
    -e 's/^([[:space:]]+imagePullPolicy:) Always$/\1 IfNotPresent/' \
    "$state/cnpg.yaml" | k apply --server-side -f -
k wait --for=condition=Established crd/clusters.postgresql.cnpg.io --timeout=120s
k -n cnpg-system rollout status deployment/cnpg-controller-manager --timeout=300s
render "$kind/manifests/postgres.yaml" | sed 's/storageClass: standard/storageClass: local-path/' | k apply -f -
k -n obsr-deps wait --for=condition=Ready cluster/obsr-pg --timeout=600s
copy_dependency_secret obsr-pg-app
copy_dependency_secret obsr-pg-ca
secret_file obsr-deps obsr-valkey --from-file="password=$state/valkey-password"
copy_dependency_secret obsr-valkey
secret_file obsr obsr-oidc --from-file="client-secret=$state/webui-secret"
secret_file obsr obsr-pod-worker-oidc --from-file="client-secret=$state/worker-secret"
openssl rand -base64 32 >"$state/api-session.keys"
openssl rand -base64 32 >"$state/signer.kek"
secret_file obsr obsr-api-session --from-file="keys=$state/api-session.keys"
secret_file obsr obsr-signer-kek --from-file="kek=$state/signer.kek"
openssl genpkey -algorithm Ed25519 -out "$state/dispatcher-private.pem"
openssl pkey -in "$state/dispatcher-private.pem" -pubout -out "$state/dispatcher-public.pem"
secret_file obsr obsr-dispatcher-private-key --from-file="private.pem=$state/dispatcher-private.pem"
secret_file obsr obsr-dispatcher-public-key --from-file="public.pem=$state/dispatcher-public.pem"
grep -v '^OBSR_VALKEY_PASSWORD=' "$work/private/credentials.env" >"$state/keycloak.env"
secret_file obsr-deps obsr-keycloak --from-env-file="$state/keycloak.env"
render "$kind/keycloak/obsr-realm.json" >"$state/obsr-realm.json"
jq -e -f "$kind/keycloak/realm-contract.jq" "$state/obsr-realm.json" >/dev/null ||
    die 'Keycloak realm does not satisfy the QA identity contract'
realm_sha=$(sha256sum "$state/obsr-realm.json")
k -n obsr-deps create configmap obsr-keycloak-realm --from-file="$state/obsr-realm.json"
render "$kind/manifests/valkey.yaml" | k apply -f -
render "$kind/manifests/keycloak.yaml" | sed "s|@@REALM_SHA256@@|${realm_sha%% *}|g" | k apply -f -
render "$kind/manifests/keycloak-route.yaml" | k apply -f -
for name in obsr-valkey obsr-keycloak; do
    k -n obsr-deps rollout status "deployment/$name" --timeout=300s
done

printf '%s\n' 'Installing the OBSR services and the Kubernetes-only build controller' >&2
k -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o json |
    jq -e --arg release obsr -f "$kind/manifests/signer-kube-api-policy.jq" | k apply -f -
images=()
for binding in migrations:admin api:api webui:webui dispatcher:backend scheduler:backend \
    signer:backend srcstore:backend repostore:backend publisher:publisher podWorker:pod-worker; do
    component=${binding%:*}
    target=${binding#*:}
    images+=(--set-string "$component.image.tag=$tag"
        --set-string "$component.image.digest=${digests[$target]}")
done
render "$here/deploy-values.yaml" >"$state/obsr-values.yaml"
scratch_install
h install obsr "$repo/deploy/helm/obsr" --namespace obsr --timeout 10m --wait \
    -f "$kind/values-dev.yaml" -f "$kind/values-build.yaml" -f "$state/obsr-values.yaml" \
    -f "$state/native-values.json" \
    --set-string "global.domain=$domain" --set-string "global.image.registry=$registry" \
    --set-string "api.config.oidc.issuer=$issuer" --set-string "dispatcher.config.oidc.issuer=$issuer" \
    --set-string "api.config.api.trusted_proxies[0]=$control_cidr" \
    --set-string "signer.globalKey.userId=OBSR pod-worker QA <signer@$domain>" \
    --set-string "podWorker.config.gateway.url=https://worker.$domain:9443" \
    --set-string "podWorker.config.oidc.issuer=$issuer" \
    --set-string "podWorker.config.storage.trusted_origins[0]=https://$storage_host" \
    --set-string "podWorker.config.kubernetes.storage_hostname=$storage_host" \
    --set-string "podWorker.config.kubernetes.storage_ip=$STORAGE_IP" \
    "${images[@]}"
k -n obsr rollout status deployment/obsr-pod-worker --timeout=120s

{
    printf 'DOMAIN=%q\n' "$domain"
    printf 'API_URL=%q\n' "https://api.$domain:8443"
    printf 'BUILD_URL=%q\n' "https://build.$domain:8443"
    printf 'DOWNLOAD_URL=%q\n' "https://download.$domain:8443/repositories"
    printf 'ISSUER_URL=%q\n' "$issuer"
    printf 'CA_FILE=%q\n' "$work/ca.crt"
    printf 'BUILD_NAMESPACE=obsr-scratch-builds\nPOD_WORKER_DEPLOYMENT=obsr-pod-worker\n'
    printf 'POD_WORKER_POOL=qa-pod-worker\nDISK_OVERHEAD_MIB=512\n'
    printf 'BUILD_NODE=%s\nBUILD_NODE_UID=%s\nSCRATCH_RUNTIME=%s\n' "$BUILD_NODE" "$node_uid" "$SCRATCH_RUNTIME"
    printf 'SCRATCH_PROFILE_DIGEST=%s\nSCRATCH_BROKER_URL=%s\n' "$profile_digest" "$broker"
} >"$work/deploy.env"
