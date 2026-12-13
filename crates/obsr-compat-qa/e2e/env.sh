#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
kind_script=$repo/deploy/kind/obsr-kind.sh
state=$repo/deploy/kind/.state
work=${OBSR_E2E_WORK:-$repo/target/compat/e2e}
engine=${KIND_EXPERIMENTAL_PROVIDER:-docker}
domain=${OBSR_DEV_DOMAIN:-obsr.localhost}

fetch() {
    local url=$1 hash=$2 out=$3
    curl --fail --silent --show-error --location "$url" -o "$out"
    printf '%s  %s\n' "$hash" "$out" | sha256sum --check --status
}

tools() (
    local bin=$work/bin tmp
    mkdir -p "$bin"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    fetch https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
        aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d "$bin/kind"
    fetch https://dl.k8s.io/release/v1.36.0/bin/linux/amd64/kubectl \
        123d8c8844f46b1244c547fffb3c17180c0c26dac9890589fe7e67763298748e "$bin/kubectl"
    fetch https://get.helm.sh/helm-v4.3.3-linux-amd64.tar.gz \
        6cdf79e68da335e67f615c89c9ff090ff4733dbfef5ee8fd5f93ffbdd7460656 "$tmp/helm.tgz"
    tar -xzf "$tmp/helm.tgz" -C "$tmp"
    install -m 755 "$tmp/linux-amd64/helm" "$bin/helm"
    chmod 755 "$bin/kind" "$bin/kubectl"
    # Ubuntu's python3-rpm provides the native bindings used by the rpm shim.
    python3 -m venv "$work/venv"
    "$work/venv/bin/pip" install --require-hashes -r "$here/upstream-osc/requirements.txt"
    local site
    site=$("$work/venv/bin/python" -c 'import sysconfig; print(sysconfig.get_path("purelib"))')
    printf '%s\n' /usr/lib/python3/dist-packages >"$site/obsr-system-rpm.pth"
)

images() {
    local target
    for target in admin backend api publisher worker; do
        "$engine" build -f "$repo/deploy/container/Containerfile" \
            --target "$target" -t "obsr-$target:smoke" "$repo"
    done
}

up() {
    local clusters result=0 id
    clusters=$(kind get clusters)
    if [[ -e $state ]] || grep -Fxq obsr-dev <<<"$clusters"; then
        printf '%s\n' 'Refusing to reuse an existing obsr-dev cluster or kind state.' >&2
        return 1
    fi
    mkdir -p "$work/private"
    printf 'no-cluster\n' >"$work/private/cluster-owner"
    "$kind_script" up || result=$?
    id=$("$engine" inspect --format '{{.Id}}' obsr-dev-control-plane 2>/dev/null || true)
    [[ -z $id ]] || printf '%s\n' "$id" >"$work/private/cluster-owner"
    (( result == 0 )) || return "$result"
    [[ -n $id ]] || { printf '%s\n' 'Cannot identify the new kind node.' >&2; return 1; }
    # The generated credentials file is private and contains shell-safe hex values.
    sed -n 's/^OBSR_CI_SECRET=//p' "$state/credentials.env" >"$work/private/client-secret"
    [[ -s $work/private/client-secret ]]
}

owned_cluster() {
    local owner id clusters
    [[ -s $work/private/cluster-owner ]] || return 1
    owner=$(<"$work/private/cluster-owner")
    id=$("$engine" inspect --format '{{.Id}}' obsr-dev-control-plane 2>/dev/null || true)
    if [[ -n $id ]]; then
        [[ $owner == "$id" ]]
    else
        [[ $owner == no-cluster ]] || return 1
        clusters=$(kind get clusters) || return 1
        if grep -Fxq obsr-dev <<<"$clusters"; then return 1; fi
    fi
}

admin_login() (
    # Only the harness consumes this pipe. Never print the token to a terminal.
    [[ -p /dev/stdout && -s $state/kubeconfig ]] && owned_cluster || exit 1
    domain=$(<"$state/domain")
    [[ $1 == "https://api.$domain:8443" ]] || exit 1
    local scratch
    scratch=$(mktemp -d "$work/private/login.XXXXXXXX")
    trap 'rm -rf "$scratch"' EXIT
    # shellcheck source=/dev/null
    source "$state/credentials.env"
    # shellcheck source=../scripts/kind-login.sh
    source "$here/../scripts/kind-login.sh"
    login admin "$OBSR_ADMIN_PASSWORD" "$state" "$domain" "$scratch"
)

deploy() {
    owned_cluster || { printf '%s\n' 'Not an e2e-owned cluster.' >&2; return 1; }
    export KUBECONFIG=$state/kubeconfig
    # kind's API server uses host networking. TokenReview reaches the node
    # address after service DNAT, not a Pod selected by the chart policy.
    local kube_ip
    kube_ip=$(kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o json |
        jq -er '.items[] | select(.addressType=="IPv4") | .endpoints[0].addresses[0]')
    kubectl -n obsr apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: e2e-signer-tokenreview
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/component: signer
  policyTypes: [Egress]
  egress:
    - to: [{ipBlock: {cidr: $kube_ip/32}}]
      ports: [{protocol: TCP, port: 6443}]
EOF
    "$kind_script" load-image obsr-admin:smoke obsr-backend:smoke obsr-api:smoke obsr-publisher:smoke obsr-worker:smoke
    "$kind_script" deploy -f "$repo/deploy/kind/values-storage.yaml" -f "$here/values-e2e.yaml" \
        --set-string global.image.registry= \
        --set-string migrations.image.tag=smoke --set-string api.image.tag=smoke \
        --set-string dispatcher.image.tag=smoke --set-string scheduler.image.tag=smoke \
        --set-string signer.image.tag=smoke --set-string publisher.image.tag=smoke \
        --set-string srcstore.image.tag=smoke --set-string repostore.image.tag=smoke \
        --set-string "srcstore.shards[0].externalOrigin=https://storage.$domain:8443" \
        --set-string "repostore.shards[0].externalOrigin=https://storage.$domain:8443"
    "$kind_script" deploy-worker --set-string global.image.registry= --set-string worker.image.tag=smoke
    kubectl -n obsr rollout status statefulset --timeout=300s
    kubectl -n obsr rollout status deployment --timeout=300s
    kubectl -n obsr-workers rollout status daemonset/obsr-worker --timeout=300s
}

collect() {
    local out=${1:-$work/report/cluster} ns pod secret
    mkdir -p "$out"
    owned_cluster || return 0
    export KUBECONFIG=$state/kubeconfig
    [[ -s $KUBECONFIG ]] || return 0
    for ns in obsr obsr-workers obsr-deps kube-system cnpg-system; do
        kubectl -n "$ns" get pods -o wide >"$out/$ns-pods.txt" 2>&1 || true
        kubectl -n "$ns" get events --sort-by=.lastTimestamp >"$out/$ns-events.txt" 2>&1 || true
        kubectl -n "$ns" describe pods >"$out/$ns-describe.txt" 2>&1 || true
        while IFS= read -r pod; do
            [[ -n $pod ]] || continue
            kubectl -n "$ns" logs "$pod" --all-containers --prefix --tail=2000 \
                >"$out/$ns-${pod#pod/}.log" 2>&1 || true
        done < <(kubectl -n "$ns" get pods -o name 2>/dev/null || true)
    done
    if [[ -f $state/credentials.env ]]; then
        while IFS='=' read -r _ secret; do
            [[ -z $secret ]] || sed -i "s/$secret/[REDACTED]/g" "$out"/*
        done <"$state/credentials.env"
    fi
    sed -i -E 's/eyJ[A-Za-z0-9_-]+[.][A-Za-z0-9_-]+[.][A-Za-z0-9_-]+/[REDACTED]/g' "$out"/*
}

case ${1:-} in
    admin-login) admin_login "$2" ;;
    tools|images|up|deploy) "$1" ;;
    collect) shift; collect "$@" ;;
    down)
        if owned_cluster; then
            "$kind_script" down --purge
            rm -f "$work/private/cluster-owner" "$work/private/client-secret"
        else
            printf '%s\n' 'No e2e-owned cluster to remove.' >&2
        fi
        ;;
    *) printf 'Usage: %s {tools|images|up|deploy|collect [DIR]|down}\n' "$0" >&2; exit 2 ;;
esac
