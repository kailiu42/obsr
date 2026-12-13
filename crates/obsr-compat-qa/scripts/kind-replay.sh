#!/usr/bin/env bash
# Run only against an isolated, disposable development cluster.
set -euo pipefail
umask 077
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)
cd "$root"
workspace=$root/target/compat/cluster
kind_dir=$workspace/kind
state=$kind_dir/.state
qa=crates/obsr-compat-qa
export KUBECONFIG=$state/kubeconfig
if [[ ${1:-} == up ]]; then
    clusters=$(kind get clusters)
    if [[ -e $workspace ]] || grep -Fxq obsr-dev <<<"$clusters"; then
        echo 'Refusing to reuse an existing kind directory or obsr-dev cluster' >&2
        exit 1
    fi
    if ! awk '/^[^[:space:]#]/ { last = $1 } END { exit (last != "nodes:") }' deploy/kind/kind-config.yaml; then
        echo 'Expected nodes: as the last top-level kind configuration key' >&2
        exit 1
    fi
    mkdir -p "$kind_dir"
    ln -s "$root/deploy/helm" "$workspace/helm"
    cp -r deploy/kind/*.{sh,yaml,env} deploy/kind/{manifests,keycloak} "$kind_dir/"
    cat "$qa/scripts/kind-replay-node.yaml" >>"$kind_dir/kind-config.yaml"
    # Multi-node kind otherwise taints the only node for control-plane services.
    cat >>"$kind_dir/kind-config.yaml" <<'YAML'
kubeadmConfigPatches:
  - |
    kind: InitConfiguration
    nodeRegistration:
      taints: []
YAML
    "$kind_dir/obsr-kind.sh" up
    docker inspect --format '{{.Id}}' obsr-dev-control-plane >"$workspace/node"
    exit 0
fi
[[ -s $workspace/node && $(<"$workspace/node") == "$(docker inspect --format '{{.Id}}' obsr-dev-control-plane)" ]] ||
    { echo 'Not a compatibility-owned cluster' >&2; exit 1; }
if [[ ${1:-} == down ]]; then
    "$kind_dir/obsr-kind.sh" down --purge
    rm -rf -- "$workspace"
    exit 0
fi
domain=$(<"$state/domain")

if [[ ${1:-} == deploy ]]; then
    tag=${2:-smoke}
    "$kind_dir/obsr-kind.sh" load-image "obsr-admin:$tag" "obsr-api:$tag" "obsr-backend:$tag" \
        "obsr-publisher:$tag" "obsr-worker:$tag"
    args=()
    for role in migrations api dispatcher signer scheduler srcstore repostore publisher; do
        args+=(--set-string "$role.image.tag=$tag")
    done
    "$kind_dir/obsr-kind.sh" deploy -f "$kind_dir/values-storage.yaml" \
        --set-string global.image.registry= "${args[@]}" \
        --set webui.enabled=false,api.replicas=1,dispatcher.replicas=1 \
        --set-string 'api.config.oidc.global_roles.admin[0]=obsr-admins' \
        --set scheduler.enabled=true,publisher.enabled=true \
        --set-string 'scheduler.arches[0]=i586' --set-string 'scheduler.arches[1]=x86_64' \
        --set-string 'repostore.serviceAuth.allowedServiceAccounts[0]=system:serviceaccount:obsr:obsr-api' \
        --set-string 'networkPolicy.allow.repostore.components[0]=api' \
        --set-string "srcstore.shards[0].externalOrigin=https://storage.$domain:8443" \
        --set-string "repostore.shards[0].externalOrigin=https://storage.$domain:8443"
    kubectl -n obsr rollout status statefulset --timeout=300s
    kubectl -n obsr rollout status deployment --timeout=300s
    kubectl label --overwrite node/obsr-dev-worker obsr.dev/worker=true
    "$kind_dir/obsr-kind.sh" deploy-worker -f "$qa/scripts/kind-replay-worker.yaml" \
        --set-string global.image.registry= --set-string "worker.image.tag=$tag"
    kubectl -n obsr-workers rollout status daemonset/obsr-worker --timeout=600s
    ready=$(kubectl -n obsr-workers get daemonset/obsr-worker -o jsonpath='{.status.numberReady}')
    [[ $ready == 2 ]] || { echo "Expected two ready workers, got $ready" >&2; exit 1; }
    exit 0
fi
[[ ${1:-} == replay ]] || { echo 'Usage: kind-replay.sh up | deploy [tag] | replay | down' >&2; exit 2; }
work=$(mktemp -d)
cleanup() {
    if [[ -n ${forward:-} ]]; then
        kill "$forward" 2>/dev/null || true
        wait "$forward" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
kubectl -n obsr port-forward --address 127.0.0.1 svc/obsr-api :8080 >"$work/forward" &
forward=$!
for ((attempt=0; attempt<100; attempt++)); do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$work/forward")
    [[ -z $port ]] || break
    kill -0 "$forward"
    sleep 0.1
done
[[ -n $port ]] || { echo 'API port-forward not ready' >&2; exit 1; }
export OBSR_COMPAT_OBSR_URL=http://127.0.0.1:$port

# Use the development realm's standard authorization-code flow. Neither the
# generated user passwords nor client credentials are passed on the command line.
# shellcheck source=/dev/null
source "$state/credentials.env"
login() {
    local user=$1 password=$2 verifier challenge action redirect code
    local id="https://id.$domain:8443" callback="https://build.$domain:8443/ui-api/v1/auth/callback"
    local oidc="$id/realms/obsr/protocol/openid-connect"
    local -a http=(curl --disable --fail --silent --show-error --noproxy '*' --max-time 20
        --cacert "$state/ca.crt" --resolve "id.$domain:8443:127.0.0.1")
    verifier=$(openssl rand -hex 32)
    challenge=$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '/+' '_-' | tr -d '=')
    "${http[@]}" -c "$work/cookies" --get "$oidc/auth" --data client_id=obsr-webui \
        --data response_type=code --data-urlencode 'scope=openid profile email' \
        --data-urlencode "redirect_uri=$callback" --data code_challenge_method=S256 \
        --data-urlencode "code_challenge=$challenge" -o "$work/page"
    action=$(sed -n '/id="kc-form-login"/s/.*action="\([^"]*\)".*/\1/p' "$work/page" | sed 's/\&amp;/\&/g')
    [[ $action == "$id/realms/obsr/login-actions/authenticate?"* ]] || { echo 'Unexpected IdP login form' >&2; return 1; }
    redirect=$(printf '%s' "$password" | "${http[@]}" -b "$work/cookies" --data-urlencode "username=$user" \
        --data-urlencode password@- -o /dev/null -w '%{redirect_url}' "$action")
    [[ $redirect == "$callback?"* ]] || { echo "Login failed for $user" >&2; return 1; }
    code=$(sed -n 's/.*[?&]code=\([^&]*\).*/\1/p' <<<"$redirect")
    [[ -n $code ]] || return 1
    printf 'client_secret=%s&code_verifier=%s&code=%s' "$OBSR_WEBUI_SECRET" "$verifier" "$code" |
        "${http[@]}" "$oidc/token" --data grant_type=authorization_code --data client_id=obsr-webui \
            --data-urlencode "redirect_uri=$callback" --data-binary @- | jq -er '.access_token | select(length > 0)'
}
export OBSR_COMPAT_OBSR_TOKEN OBSR_COMPAT_OBSR_ALICE_TOKEN OBSR_COMPAT_OBSR_BOB_TOKEN
OBSR_COMPAT_OBSR_TOKEN=$(login admin "$OBSR_ADMIN_PASSWORD")
OBSR_COMPAT_OBSR_ALICE_TOKEN=$(login alice "$OBSR_ALICE_PASSWORD")
OBSR_COMPAT_OBSR_BOB_TOKEN=$(login bob "$OBSR_BOB_PASSWORD")
# Provision the user identities before the first cross-user metadata edit.
for token in "$OBSR_COMPAT_OBSR_TOKEN" "$OBSR_COMPAT_OBSR_ALICE_TOKEN" "$OBSR_COMPAT_OBSR_BOB_TOKEN"; do
    printf 'Authorization: Bearer %s\n' "$token" |
        curl --disable --fail --silent --show-error --noproxy '*' --max-time 20 \
            --header @- "$OBSR_COMPAT_OBSR_URL/source" -o /dev/null
done
target/debug/obsr-compat-qa --report-dir target/compat/obsr-report replay \
    --target obsr-kind --suite smoke --suite p1 --recordings "$qa/recordings/upstream"
