#!/usr/bin/env bash
set -euo pipefail

chart_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
tools_dir="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/obsr/helm-check-tools}"
if [[ ! -x "$tools_dir/bin/helm" || ! -x "$tools_dir/bin/kubeconform" || ! -x "$tools_dir/bin/shellcheck" ||
      ! -d "$tools_dir/plugins/helm-unittest" || ! -r "$tools_dir/standard-install.yaml" ]]; then
  printf 'Run %s/hack/install-check-tools.sh to populate %s first.\n' "$chart_dir" "$tools_dir" >&2
  exit 1
fi
tools_dir=$(cd -- "$tools_dir" && pwd)
helm="$tools_dir/bin/helm"
schema_cache="$tools_dir/kubeconform-cache"
mkdir -p -- "$schema_cache"
export HELM_PLUGINS="$tools_dir/plugins"

"$tools_dir/bin/shellcheck" -x -P SCRIPTDIR "$chart_dir"/hack/*.sh \
  "$chart_dir"/../../kind/*.sh "$chart_dir"/../../container/*.sh \
  "$chart_dir"/../../staging/seed/*.sh
keycloak="$chart_dir/../../kind/keycloak"
realm="$keycloak/obsr-realm.json"
realm_contract="$keycloak/realm-contract.jq"
jq -e -f "$realm_contract" "$realm" >/dev/null

expect_realm_contract_error() {
  local mutation status=0
  mutation=$(jq -e "$2" "$realm")
  jq -e -f "$realm_contract" <<<"$mutation" >/dev/null || status=$?
  if (( status != 1 )); then
    printf 'Expected realm contract to reject %s (jq status %s).\n' "$1" "$status" >&2
    return 1
  fi
}
expect_realm_contract_error 'obsr-osc without optional offline_access' \
  '(.clients[] | select(.clientId == "obsr-osc") | .optionalClientScopes) -= ["offline_access"]'
expect_realm_contract_error 'alice without the offline_access role' \
  '(.users[] | select(.username == "alice") | .realmRoles) -= ["offline_access"]'
expect_realm_contract_error 'obsr-webui with optional offline_access' \
  '(.clients[] | select(.clientId == "obsr-webui") | .optionalClientScopes) += ["offline_access"]'
expect_realm_contract_error 'obsr-osc with default offline_access' \
  '(.clients[] | select(.clientId == "obsr-osc") | .defaultClientScopes) += ["offline_access"]'

"$helm" unittest --strict "$chart_dir"

tmp_dir=$(mktemp -d)
trap 'rm -rf -- "$tmp_dir"' EXIT

signer_policy_filter="$chart_dir/../../kind/manifests/signer-kube-api-policy.jq"
endpoint_slices="$tmp_dir/kube-api-endpoint-slices.json"
signer_policy="$tmp_dir/kind-signer-kube-api.yaml"
jq -n '
  {apiVersion: "discovery.k8s.io/v1", kind: "EndpointSliceList", items: [
    {
      addressType: "IPv4",
      ports: [{name: "https", protocol: "TCP", port: 6443}],
      endpoints: [
        {addresses: ["172.18.0.3"]},
        {addresses: ["172.18.0.2"], conditions: {ready: true}},
        {addresses: ["172.18.0.4"], conditions: {ready: false}}
      ]
    },
    {
      addressType: "IPv6",
      ports: [{name: "https", protocol: "TCP", port: 7443}],
      endpoints: [{addresses: ["2001:db8::2"], conditions: {ready: true}}]
    },
    {
      addressType: "FQDN",
      ports: [{name: "https", protocol: "TCP", port: 6443}],
      endpoints: [{addresses: ["control-plane.example.test"], conditions: {ready: true}}]
    }
  ]}
' > "$endpoint_slices"
jq -e --arg release check -f "$signer_policy_filter" "$endpoint_slices" > "$signer_policy"
jq -e '
  .spec.egress as $egress
  | if $egress == [
      {
        to: [{ipBlock: {cidr: "172.18.0.2/32"}}, {ipBlock: {cidr: "172.18.0.3/32"}}],
        ports: [{protocol: "TCP", port: 6443}]
      },
      {
        to: [{ipBlock: {cidr: "2001:db8::2/128"}}],
        ports: [{protocol: "TCP", port: 7443}]
      }
    ] then true else error("Unexpected kind signer Kubernetes API egress: \($egress)") end
' "$signer_policy" >/dev/null

expect_signer_policy_error() {
  local mutation rejected="$tmp_dir/rejected-signer-policy"
  mutation=$(jq -e "$2" "$endpoint_slices")
  if jq -e --arg release check -f "$signer_policy_filter" <<<"$mutation" >"$rejected" 2>/dev/null ||
      [[ -s "$rejected" ]]; then
    printf 'Expected signer policy generator to reject %s without producing a policy.\n' "$1" >&2
    return 1
  fi
}
expect_signer_policy_error 'an empty EndpointSliceList' '.items = []'
expect_signer_policy_error 'no ready IP endpoints' \
  '(.items[] | select(.addressType != "FQDN") | .endpoints[].conditions.ready) = false'
expect_signer_policy_error 'missing ports' 'del(.items[0].ports)'
expect_signer_policy_error 'null ports' '.items[0].ports = null'
expect_signer_policy_error 'empty ports' '.items[0].ports = []'
expect_signer_policy_error 'a missing port number' 'del(.items[0].ports[0].port)'
expect_signer_policy_error 'a null port number' '.items[0].ports[0].port = null'

schema_error="$tmp_dir/schema-error"
expect_schema_error_args() {
  local path=$1
  shift
  if "$helm" template check "$chart_dir" "$@" > "$schema_error" 2>&1; then
    printf 'Helm accepted invalid values at %s.\n' "$path" >&2
    exit 1
  fi
  if ! grep -Fq "values don't meet the specifications of the schema" "$schema_error" ||
     ! grep -Fq "$path" "$schema_error"; then
    cat "$schema_error" >&2
    exit 1
  fi
}
expect_schema_error() {
  local path=$1
  shift
  local args=() setting
  for setting in "$@"; do
    args+=(--set-string "$setting")
  done
  expect_schema_error_args "$path" "${args[@]}"
}
expect_schema_error /routing/mode routing.mode=unsupported
expect_schema_error /componentStatus/enabled componentStatus.enabled=unsupported
expect_schema_error /database database.uriKey=uri
expect_schema_error /database/url 'database.url=https://db.example.test/obsr'
expect_schema_error /database/url 'database.url=postgres://obsr:bad-example@db.example.test/obsr'
expect_schema_error /migrations/image/digest migrations.image.digest=sha256:abc
expect_schema_error /api/introspection/key 'api.introspection.key=bad/key'
expect_schema_error /api/session/key 'api.session.key=bad/key'
expect_schema_error_args /dispatcher/capability/existingSecret --set dispatcher.enabled=true
expect_schema_error /dispatcher/tls/existingSecret dispatcher.tls.clientCaKey=clients.pem
expect_schema_error_args /routing/routes/worker/backend/port --set routing.routes.worker.backend.port=8080
expect_schema_error /worker/config/build/vm_type worker.config.build.vm_type=podman
expect_schema_error_args /worker/config/build --set worker.config.build.vm.swap=128
expect_schema_error_args /worker/config --set worker.config.rollout.state_dir=/tmp/rollout
expect_schema_error /worker/config/capacity/cpu_millis worker.config.capacity.cpu_millis=500m
expect_schema_error_args /worker/config/capacity/memory --set worker.config.capacity.memory=0
expect_schema_error_args /pesign/allowedPackages \
  --set-json 'pesign.allowedPackages={"project":"Secure:Boot","package":"kernel:efi"}'
expect_schema_error_args /pesign/allowedPackages/0 \
  --set-json 'pesign.allowedPackages=[{"project":"Secure:Boot"}]'
expect_schema_error_args /pesign/allowedPackages/0/project \
  --set-json 'pesign.allowedPackages=[{"project":"*","package":"kernel:efi"}]'
expect_schema_error_args /pesign/allowedPackages/0/package \
  --set-json 'pesign.allowedPackages=[{"project":"Secure:Boot","package":"kernel:"}]'
expect_schema_error_args /pesign/allowedPackages \
  --set-json 'pesign.allowedPackages=[{"project":"Secure:Boot","package":"kernel:efi"},{"package":"kernel:efi","project":"Secure:Boot"}]'

expect_schema_error /redis redis.uriKey=uri
expect_schema_error /redis/url 'redis.url=https://cache.example.test'
expect_schema_error /redis/url 'redis.url=redis://default:bad-example@cache.example.test'
expect_schema_error /redis/url 'redis.url=redis://default@cache.example.test'
expect_schema_error /redis/url 'redis.url=redis://cache.example.test?password=bad-example'
expect_schema_error /redis/url 'redis.url=rediss://cache.example.test#insecure'
expect_schema_error /redis/url 'redis.url=redis://cache.example.test' redis.tls.caSecret=ci-redis-ca
expect_schema_error /redis/existingSecret redis.username=ci-scheduler
expect_schema_error_args /scheduler/arches --set scheduler.enabled=true
expect_schema_error_args /scheduler/arches --set-json 'scheduler.arches=["x86_64","x86_64"]'
expect_schema_error /scheduler/buildinfo/maxConcurrency scheduler.buildinfo.maxConcurrency=0
expect_schema_error /scheduler/buildinfo/maxConcurrency scheduler.buildinfo.maxConcurrency=4294967296
expect_schema_error_args /api/yocto/enabled --set-string api.yocto.enabled=true

fixtures="$chart_dir/ci"
storage_values=(--values "$fixtures/storage-values.yaml")
cachestore_values=(--values "$fixtures/cachestore-values.yaml")
scheduler_values=("${storage_values[@]}" --values "$fixtures/scheduler-values.yaml" --set networkPolicy.egress.enabled=true)
signer_values=(--values "$fixtures/signer-values.yaml")
pesign_values=(--values "$fixtures/gateway-values.yaml" "${signer_values[@]}" \
  --set-json 'pesign.allowedPackages=[{"project":"Secure:Boot","package":"kernel:efi"}]')
expect_pesign_render_error() {
  local reason=$1
  shift
  if "$helm" template check "$chart_dir" "${pesign_values[@]}" "$@" > "$schema_error" 2>&1 ||
      ! grep -Fq "$reason" "$schema_error"; then
    cat "$schema_error" >&2
    printf 'Expected pesign render rejection: %s\n' "$reason" >&2
    exit 1
  fi
}
external_pesign_values=(--set rbac.create=false --set pesign.externalTokenReview=true)
expect_pesign_render_error 'pesign.allowedPackages requires rbac.create or pesign.externalTokenReview' \
  --set rbac.create=false
expect_pesign_render_error 'pesign.allowedPackages requires dispatcher.enabled' \
  "${external_pesign_values[@]}" --set dispatcher.enabled=false
expect_pesign_render_error 'pesign.allowedPackages requires dispatcher.enabled' \
  "${external_pesign_values[@]}" --set signer.enabled=false \
  --set-string repostore.config.signer_endpoint=https://signer.example.test/
expect_pesign_render_error 'pesign requires the repostore ServiceAccount' \
  "${external_pesign_values[@]}" --set repostore.enabled=false \
  --set-json 'signer.serviceAuth.allowedServiceAccounts=["system:serviceaccount:build:legacy-client"]'
service_runner_values=("${storage_values[@]}" --values "$fixtures/service-runner-values.yaml")
planner_values=("${storage_values[@]}" "${cachestore_values[@]}" --values "$fixtures/planner-values.yaml")
layer_sync_values=("${service_runner_values[@]}" --set serviceRunner.layerSync.enabled=true \
  --set serviceRunner.proxy.enabled=true --set networkPolicy.egress.enabled=true \
  --set-json 'serviceRunner.controllerEgress=[{"to":[{"podSelector":{"matchLabels":{"app":"ci-dependency"}}}],"ports":[{"protocol":"TCP","port":443}]}]')
pod_worker_values=(--values "$fixtures/pod-worker-values.yaml")
expect_schema_error_args /podWorker/image --set podWorker.enabled=true
expect_schema_error_args /podWorker/config/capacity "${pod_worker_values[@]}" --set podWorker.config.capacity.disk=null
expect_schema_error_args /podWorker/config/kubernetes/apparmor_profile "${pod_worker_values[@]}" \
  --set-string podWorker.config.kubernetes.apparmor_profile=unreviewed
expect_schema_error_args /podWorker/config/kubernetes/native "${pod_worker_values[@]}" \
  --set-string podWorker.config.kubernetes.native.runtime=unreviewed
expect_schema_error_args /podWorker/config/kubernetes "${pod_worker_values[@]}" \
  --set podWorker.config.kubernetes.native=null
expect_schema_error /podWorker/config/kubernetes podWorker.config.kubernetes.runtime_class=kata
expect_schema_error_args /podWorker/scratch/existingSecret "${pod_worker_values[@]}" \
  --set-string podWorker.scratch.existingSecret=
expect_schema_error_args /signer/kek/existingSecret --set signer.enabled=true
expect_schema_error_args /cachestore/replicas "${cachestore_values[@]}" --set cachestore.replicas=2
expect_schema_error_args /cachestore/tls/existingSecret "${cachestore_values[@]}" \
  --set-string cachestore.tls.existingSecret=
expect_schema_error_args /cachestore/networkPolicy/tokenReviewPeers "${cachestore_values[@]}" \
  --set-json 'cachestore.networkPolicy.tokenReviewPeers=[]'
expect_schema_error_args /cachestore/networkPolicy/tokenReviewPeers/0/ipBlock/cidr "${cachestore_values[@]}" \
  --set-json 'cachestore.networkPolicy.tokenReviewPeers=[{"ipBlock":{"cidr":"0.0.0.0/0"}}]'
expect_schema_error_args /signer/globalKey/userId "${signer_values[@]}" --set signer.globalKey.enabled=true
expect_schema_error_args /routing/routes/sign/component "${signer_values[@]}" \
  --set-json 'routing.routes.sign={"component":"signer","kind":"grpc","host":"worker","backend":{"port":9443}}'
expect_schema_error_args /networkPolicy/allow/signer/egress/0 "${signer_values[@]}" \
  --set-json 'networkPolicy.allow.signer.egress=[{}]'
expect_schema_error_args /srcstore/shards/0/name "${storage_values[@]}" --set-string 'srcstore.shards[0].name=BAD'
expect_schema_error_args /srcstore/shards "${storage_values[@]}" \
  --set 'srcstore.shards[0].default=false'
expect_schema_error_args /srcstore/shards "${storage_values[@]}" \
  --set 'srcstore.shards[1].default=true'
expect_schema_error_args /srcstore/serviceAuth/allowedServiceAccounts "${storage_values[@]}" \
  --set-json 'srcstore.serviceAuth.allowedServiceAccounts=[]'
expect_schema_error_args /routing/routes/storage-source/backend/port "${storage_values[@]}" \
  --set routing.routes.storage-source.backend.port=9464
expect_schema_error_args /routing/routes/storage-source/ingress/annotations "${storage_values[@]}" \
  --set-json 'routing.routes.storage-source.ingress.annotations={"nginx.ingress.kubernetes.io/rewrite-target":"/v1/shard"}'
expect_schema_error_args /routing/routes/download/paths "${storage_values[@]}" \
  --set publisher.enabled=true --set-json 'routing.routes.download.paths=["/v1/"]'
expect_schema_error_args /routing/routes/download/component "${storage_values[@]}" \
  --set publisher.enabled=true --set routing.routes.download.component=srcstore
expect_schema_error_args /publisher/config/publisher/max_concurrency "${storage_values[@]}" \
  --set publisher.enabled=true --set publisher.config.publisher.max_concurrency=0
expect_schema_error_args /planner/namespace "${planner_values[@]}" --set-string planner.namespace=
expect_schema_error_args /planner/runtimeClassName "${planner_values[@]}" --set-string planner.runtimeClassName=
expect_schema_error_args /planner/workStorageClass "${planner_values[@]}" --set-string planner.workStorageClass=
expect_schema_error_args /planner/executors "${planner_values[@]}" --set-json 'planner.executors=[]'
expect_schema_error_args /planner/pidLimit "${planner_values[@]}" --set planner.pidLimit=129
expect_planner_render_error() {
  local expected=$1
  shift
  if "$helm" template check "$chart_dir" --namespace obsr --kube-version 1.34.0 \
      "${planner_values[@]}" "$@" > "$schema_error" 2>&1 ||
      ! grep -Fq "$expected" "$schema_error"; then
    printf 'Expected planner rendering to reject %s.\n' "$expected" >&2
    cat "$schema_error" >&2
    exit 1
  fi
}
expect_planner_render_error 'planner.namespace must be a dedicated sandbox namespace' --set planner.namespace=obsr
expect_planner_render_error 'planner requires networkPolicy.enabled and rbac.create' --set rbac.create=false
expect_planner_render_error 'planner.egress.enabled requires serviceRunner.layerSync' --set planner.egress.enabled=true
expect_schema_error_args /serviceRunner/image --set serviceRunner.enabled=true
expect_schema_error_args /serviceRunner/sandbox/runtimeClass "${service_runner_values[@]}" \
  --set-string serviceRunner.sandbox.runtimeClass=
expect_schema_error_args /serviceRunner/sandbox/networkIsolationVerified "${service_runner_values[@]}" \
  --set serviceRunner.sandbox.networkIsolationVerified=false
expect_schema_error_args /serviceRunner/sandbox/isolatedNodesVerified "${service_runner_values[@]}" \
  --set serviceRunner.sandbox.isolatedNodesVerified=false
expect_schema_error_args /serviceRunner/sandbox/offlineImage "${service_runner_values[@]}" \
  --set-string serviceRunner.sandbox.offlineImage=registry.example.test/source-services:latest
expect_schema_error_args /serviceRunner/image "${service_runner_values[@]}" \
  --set-string serviceRunner.image.tag=latest
expect_schema_error_args /serviceRunner/sandbox/fileBytes "${service_runner_values[@]}" \
  --set serviceRunner.sandbox.fileBytes=536870913
expect_schema_error_args /serviceRunner/proxy/allowedOrigins/0 "${service_runner_values[@]}" \
  --set serviceRunner.proxy.enabled=true --set-string 'serviceRunner.proxy.allowedOrigins[0]=https://*.example.test'
expect_schema_error_args /serviceRunner/proxy/dns/podLabels "${service_runner_values[@]}" \
  --set serviceRunner.proxy.enabled=true --set-json 'serviceRunner.proxy.dns.podLabels={}' \
  --set 'serviceRunner.proxy.dns.podLabels.k8s-app=null'
expect_schema_error_args /serviceRunner/layerSync/image "${layer_sync_values[@]}" \
  --set-string serviceRunner.layerSync.image=registry.example.test/source-services:latest
expect_schema_error_args /serviceRunner/layerSync/maxAttempts "${layer_sync_values[@]}" \
  --set serviceRunner.layerSync.maxAttempts=4
expect_schema_error_args /serviceRunner/layerSync/concurrency "${layer_sync_values[@]}" \
  --set serviceRunner.layerSync.concurrency=0
expect_schema_error_args /serviceRunner/layerSync/concurrency "${layer_sync_values[@]}" \
  --set serviceRunner.layerSync.concurrency=17
expect_schema_error_args /serviceRunner/layerSync/limits/maxTotalBytes "${layer_sync_values[@]}" \
  --set serviceRunner.layerSync.limits.maxTotalBytes=536870913
expect_schema_error_args /serviceRunner/layerSync/limits/maxFileBytes "${layer_sync_values[@]}" \
  --set serviceRunner.layerSync.limits.maxFileBytes=134217729

expect_runner_render_error() {
  local expected=$1
  shift
  if "$helm" template check "$chart_dir" --namespace obsr --kube-version 1.34.0 \
      "${service_runner_values[@]}" "$@" > "$schema_error" 2>&1 ||
      ! grep -Fq "$expected" "$schema_error"; then
    printf 'Expected source runner rendering to reject %s.\n' "$expected" >&2
    cat "$schema_error" >&2
    exit 1
  fi
}
expect_runner_render_error 'serviceRunner.sandbox.namespace must be a dedicated' \
  --set-string serviceRunner.sandbox.namespace=obsr
expect_runner_render_error 'serviceRunner requires networkPolicy.enabled' \
  --set networkPolicy.enabled=false
expect_runner_render_error 'requires a digest-pinned serviceRunner.sandbox.downloadImage' \
  --set serviceRunner.proxy.enabled=true --set-string serviceRunner.sandbox.downloadImage=
expect_runner_render_error 'serviceRunner.layerSync.enabled requires serviceRunner.enabled' \
  --set serviceRunner.enabled=false --set serviceRunner.layerSync.enabled=true
expect_runner_render_error 'serviceRunner.layerSync.enabled requires serviceRunner.proxy.enabled' \
  --set serviceRunner.layerSync.enabled=true
expect_runner_render_error 'serviceRunner.layerSync.enabled requires serviceRunner.proxy.controlSecret' \
  "${layer_sync_values[@]}" --set-string serviceRunner.proxy.controlSecret=
expect_runner_render_error 'serviceRunner.proxy.credentials Secret "ci-service-proxy-control" must be unique' \
  "${layer_sync_values[@]}" --set-string 'serviceRunner.proxy.credentials[0].name=ci-service-proxy-control'
expect_runner_render_error 'invalid pathPrefix in serviceRunner.proxy.credentials' \
  "${layer_sync_values[@]}" --set-string 'serviceRunner.proxy.credentials[0].pathPrefix=/team/%2e%2e'
expect_runner_render_error 'CIDR 10.40.0.0/24 overlaps protected CIDR 10.40.0.12/32' \
  "${layer_sync_values[@]}" --set-string 'serviceRunner.proxy.protectedCIDRs[0]=10.40.0.12/32'
expect_runner_render_error 'CIDR 10.40.0.0/24 overlaps protected CIDR 10.40.0.0/16' \
  "${layer_sync_values[@]}" --set-string 'serviceRunner.proxy.protectedCIDRs[0]=10.40.0.0/16'
expect_runner_render_error 'CIDR "10.40.0.1/24" must be aligned' \
  "${layer_sync_values[@]}" --set-json 'serviceRunner.proxy.privateOrigins[0].cidrs=["10.40.0.1/24"]'
expect_runner_render_error 'CIDR 169.254.169.254/32 overlaps protected CIDR 169.254.0.0/16' \
  "${layer_sync_values[@]}" --set-json 'serviceRunner.proxy.privateOrigins[0].cidrs=["169.254.169.254/32"]'
expect_runner_render_error 'must be unique and not in proxy.allowedOrigins' \
  "${layer_sync_values[@]}" --set-string 'serviceRunner.proxy.allowedOrigins[0]=https://git.private.example.test:9443/'

consumer_chart="$tmp_dir/consumer"
cp -R "$chart_dir/tests/consumer" "$consumer_chart"
mkdir "$consumer_chart/charts"
"$helm" package "$chart_dir" --destination "$consumer_chart/charts"
"$helm" unittest --strict "$consumer_chart"

# Use the schema of each served v1 route in the checksum-verified Gateway API CRDs.
python3 - "$tools_dir/standard-install.yaml" > "$tmp_dir/gateway-crds.json" <<'PY'
import json
import sys

import yaml

with open(sys.argv[1], encoding="utf-8") as bundle:
    for crd in yaml.safe_load_all(bundle):
        print(json.dumps(crd))
PY

gateway_group=gateway.networking.k8s.io
mkdir -p "$tmp_dir/schemas/$gateway_group"
for kind in HTTPRoute GRPCRoute; do
  jq --exit-status --arg group "$gateway_group" --arg kind "$kind" '
    select(.kind == "CustomResourceDefinition" and .spec.group == $group and .spec.names.kind == $kind)
    | .spec.versions[]
    | select(.name == "v1" and .served)
    | .schema.openAPIV3Schema
    | walk(if type == "object" and has("properties") and
              (has("additionalProperties") | not) and (.["x-kubernetes-preserve-unknown-fields"] != true)
           then .additionalProperties = false else . end)
  ' "$tmp_dir/gateway-crds.json" > "$tmp_dir/schemas/$gateway_group/${kind,,}_v1.json"
done

gateway_schemas="$tmp_dir/schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json"
# Bump the kubeconform-schemas cache key prefix in ci.yml when updating this commit.
kubernetes_schema_root='https://raw.githubusercontent.com/yannh/kubernetes-json-schema/8f3a9bddccbbf525cf0ec3580f752659011e1fa8'
kubernetes_schema_path='{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json'
kubernetes_schemas="$kubernetes_schema_root/$kubernetes_schema_path"
recovered_schemas="$tmp_dir/kubernetes-schemas"
gateway_values=(--values "$fixtures/gateway-values.yaml")
mcp_values=("${gateway_values[@]}" --values "$fixtures/mcp-values.yaml")
mcp_both_values=("${mcp_values[@]}" --set mcp.endpoints=both)
external_status_values=("${gateway_values[@]}" "${scheduler_values[@]}" "${signer_values[@]}"
  --values "$fixtures/networkpolicy-off-values.yaml" --set publisher.enabled=true --set componentStatus.enabled=true)
status_targets_override='[ {"id":"signer-7","role":"signer","origin":"http://signer-status.example.test:9490"} ]'
status_override_env=$(jq -cn --arg value "$status_targets_override" \
  '[{name: "OBSR_COMPONENT_TARGETS", value: $value}]')
dev_values=(--values "$chart_dir/../../kind/values-dev.yaml")
dev_storage_values=("${dev_values[@]}" --values "$chart_dir/../../kind/values-storage.yaml")
image_digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef

kubeconform_download_errors_only() {
  local version=$1 log=$2
  local prefix="$kubernetes_schema_root/v$version-standalone-strict/"
  # Match the pinned kubeconform text output. Unknown diagnostics fail closed.
  LC_ALL=C awk -v prefix="$prefix" '
    /^Summary: [0-9]+ resources found in [0-9]+ files? - Valid: [0-9]+, Invalid: 0, Errors: [1-9][0-9]*, Skipped: 0$/ {
      summaries++
      sub(/^.*Errors: /, "")
      errors = $0 + 0
      next
    }
    {
      marker = " failed validation: failed downloading schema at "
      start = index($0, marker)
      if (start && !summaries) {
        detail = substr($0, start + length(marker))
        url = substr(detail, 1, index(detail, ": Get \"") - 1)
        file = substr(url, length(prefix) + 1)
        if (index(url, prefix) == 1 && file ~ /^[a-z0-9-]+[.]json$/ &&
            detail == url ": Get \"" url "\": GET " url " giving up after 3 attempt(s)") {
          downloads++
          if (!(file in seen)) {
            seen[file] = 1
            files[++unique] = file
          }
          next
        }
      }
      unexpected = 1
    }
    END {
      if (summaries != 1 || downloads != errors || unexpected) exit 1
      for (i = 1; i <= unique; i++) print files[i]
    }
  ' "$log"
}

kubeconform_recover_schemas() {
  local version=$1 files=$2
  local version_dir="v$version-standalone-strict"
  local dest="$recovered_schemas/$version_dir"
  local file http remaining transfer_limit deadline=$((SECONDS + 45))
  mkdir -p -- "$dest" || return 1
  while IFS= read -r file; do
    remaining=$((deadline - SECONDS))
    if (( remaining < 2 )); then
      printf 'Schema download time limit reached for Kubernetes %s (%s).\n' "$version" "$file" >&2
      return 1
    fi
    transfer_limit=$((remaining / 2 < 8 ? remaining / 2 : 8))
    # Reserve one transfer's time: curl can start a retry before its retry deadline.
    if ! http=$(curl --disable --fail --silent --show-error --connect-timeout 3 \
        --max-time "$transfer_limit" --retry 2 --retry-max-time "$((remaining - transfer_limit))" \
        --write-out '%{http_code}' --output "$dest/.partial" \
        "$kubernetes_schema_root/$version_dir/$file") || [[ $http != 200 ]]; then
      printf 'Could not download Kubernetes %s schema %s (HTTP %s).\n' "$version" "$file" "$http" >&2
      return 1
    fi
    if ! jq -es 'length == 1 and (.[0] | type == "object")' "$dest/.partial" >/dev/null; then
      printf 'Invalid Kubernetes %s schema response for %s (HTTP %s).\n' "$version" "$file" "$http" >&2
      return 1
    fi
    mv -- "$dest/.partial" "$dest/$file" || return 1
    printf 'Recovered Kubernetes %s schema %s (HTTP %s).\n' "$version" "$file" "$http"
  done <<< "$files"
}

kubeconform() {
  local version=$1
  shift
  local attempt status files log="$tmp_dir/kubeconform.log"
  for attempt in 1 2; do
    printf 'kubeconform (Kubernetes %s, attempt %s/2)\n' "$version" "$attempt"
    if "$tools_dir/bin/kubeconform" -strict -summary -cache "$schema_cache" -kubernetes-version "$version" \
      -schema-location "$gateway_schemas" -schema-location "$recovered_schemas/$kubernetes_schema_path" \
      -schema-location "$kubernetes_schemas" "$@" >"$log" 2>&1; then
      cat -- "$log"
      return 0
    else
      status=$?
    fi
    cat -- "$log"
    if (( attempt == 2 )) || ! files=$(kubeconform_download_errors_only "$version" "$log") ||
      ! kubeconform_recover_schemas "$version" "$files"; then
      return "$status"
    fi
  done
}

render_case() {
  local version=$1 render_dir=$2 name=$3
  shift 3
  printf '\n==> Helm %s (Kubernetes %s)\n' "$name" "$version"
  "$helm" lint --strict "$chart_dir" --namespace obsr --kube-version "$version" "$@"
  "$helm" template check "$chart_dir" --namespace obsr --kube-version "$version" "$@" \
    > "$render_dir/$name.yaml"
}

validate_signer_policy_selector() {
  python3 - "$1" "$2" <<'PY'
import json
import sys

import yaml

rendered, policy = sys.argv[1:]
with open(rendered, encoding="utf-8") as manifests:
    chart_selector, = (
        doc["spec"]["podSelector"]
        for doc in yaml.safe_load_all(manifests)
        if doc and doc["kind"] == "NetworkPolicy" and doc["metadata"]["name"] == "check-signer"
    )
with open(policy, encoding="utf-8") as manifest:
    kind_selector = json.load(manifest)["spec"]["podSelector"]

if chart_selector != kind_selector:
    raise SystemExit(
        "kind signer Kubernetes API policy must select the same pods as the chart signer policy:"
        f"\n  chart: {chart_selector}\n  kind:  {kind_selector}"
    )
PY
}

extract_config_map_file() {
  python3 - "$@" <<'PY'
import sys

import yaml

rendered, config_map, filename = sys.argv[1:]
with open(rendered, encoding="utf-8") as manifests:
    config, = (
        doc["data"][filename]
        for doc in yaml.safe_load_all(manifests)
        if doc and doc["kind"] == "ConfigMap" and doc["metadata"]["name"] == config_map
    )
sys.stdout.write(config)
PY
}

validate_config() {
  local rendered=$1 component=$2 config_map=$3
  local filename="$component.yaml" config_file="$tmp_dir/$component.yaml"
  extract_config_map_file "$rendered" "$config_map" "$filename" > "$config_file"
  "$OBSR_ADMIN_BIN" config validate --component "$component" --file "$config_file" \
    --no-env --skip-secret-files
}

validate_staging_pesign_configs() {
  local rendered=$1
  validate_config "$rendered" dispatcher obsr-dispatcher-config
  validate_config "$rendered" repostore obsr-repostore-main-config
  validate_config "$rendered" signer obsr-signer-config
}

staging_values=(--values "$chart_dir/values-staging.yaml")
staging_dir="$chart_dir/../../staging"
nightly_manifest="$staging_dir/deployer-cronjob.yaml"
clean_manifest="$staging_dir/clean-deploy-cronjob.yaml"
staging_manifests=("$staging_dir/postgresql.yaml" "$staging_dir/valkey.yaml"
  "$staging_dir/keycloak.yaml" "$nightly_manifest" "$clean_manifest")

expect_version_error() {
  local version=$1 release=$2 namespace=$3 expected=$4
  shift 4
  if "$helm" template "$release" "$chart_dir" --namespace "$namespace" --kube-version "$version" \
      "$@" > "$schema_error" 2>&1 ||
      ! grep -Eq "$expected" "$schema_error"; then
    printf 'Expected Helm to reject %s on Kubernetes %s: %s\n' "$release" "$version" "$expected" >&2
    cat "$schema_error" >&2
    exit 1
  fi
}

expect_version_error 1.32.0 obsr obsr-staging '^Error: .*requires kubeVersion: >=1\.33\.0-0' \
  "${staging_values[@]}"
# Use the same complete fixture that must render successfully on 1.34 below.
expect_version_error 1.33.0 check obsr '^Error: .*: serviceRunner requires Kubernetes 1\.34 or newer$' \
  "${service_runner_values[@]}"
expect_version_error 1.35.0 check obsr '^Error: .*: podWorker requires Kubernetes 1\.36 or newer$' \
  "${pod_worker_values[@]}"

for version in 1.33.0 1.34.0 1.37.0; do
  printf '\n==> Helm Staging (Kubernetes %s)\n' "$version"
  staging_render="$tmp_dir/staging-$version.yaml"
  "$helm" lint --strict "$chart_dir" --namespace obsr-staging --kube-version "$version" "${staging_values[@]}"
  "$helm" template obsr "$chart_dir" --namespace obsr-staging --kube-version "$version" \
    "${staging_values[@]}" > "$staging_render"
  kubeconform "$version" "$staging_render"
  kubeconform "$version" "${staging_manifests[@]}"
  staging_checks=()
  if [[ "$version" == 1.33.0 ]]; then
    staging_checks+=(--negative)
  fi
  python3 "$chart_dir/tests/staging_contract.py" "${staging_checks[@]}" "$staging_render" "${staging_manifests[@]}"

  if [[ "$version" == 1.33.0 ]]; then
    staging_disabled="$tmp_dir/staging-pesign-disabled.yaml"
    "$helm" template obsr "$chart_dir" --namespace obsr-staging --kube-version "$version" \
      "${staging_values[@]}" --set-json 'pesign.allowedPackages=[]' > "$staging_disabled"
    python3 "$chart_dir/tests/staging_contract.py" --pesign-disabled "$staging_disabled" "${staging_manifests[@]}"
    if [[ -n ${OBSR_ADMIN_BIN:-} ]]; then
      validate_staging_pesign_configs "$staging_disabled"
    fi
    deploy_script="$tmp_dir/deploy.sh"
    common_script="$tmp_dir/common.sh"
    clean_script="$tmp_dir/clean-deploy.sh"
    extract_config_map_file "$nightly_manifest" obsr-staging-deployer deploy.sh > "$deploy_script"
    extract_config_map_file "$nightly_manifest" obsr-staging-deployer common.sh > "$common_script"
    extract_config_map_file "$clean_manifest" obsr-staging-clean-deploy clean-deploy.sh > "$clean_script"
    "$tools_dir/bin/shellcheck" -x -P SCRIPTDIR "$deploy_script" "$common_script" "$clean_script"
    python3 "$chart_dir/tests/deployer_contract.py" "$deploy_script" "$clean_script" "$helm"
    python3 "$chart_dir/tests/seed_contract.py"
  fi

  if [[ -n ${OBSR_ADMIN_BIN:-} ]]; then
    validate_config "$staging_render" admin obsr-migrate-config
    validate_config "$staging_render" api obsr-api-config
    validate_staging_pesign_configs "$staging_render"
    validate_config "$staging_render" srcstore obsr-srcstore-main-config
    validate_config "$staging_render" publisher obsr-publisher-main-config
    validate_config "$staging_render" scheduler obsr-scheduler-aarch64-config
  fi
done

for mode in plain tls; do
  printf '\n==> Helm Redis consumer (%s)\n' "$mode"
  rendered="$tmp_dir/redis-$mode.yaml"
  "$helm" template check "$consumer_chart" --namespace obsr --kube-version 1.34.0 \
    --values "$consumer_chart/values-$mode.yaml" > "$rendered"
  if [[ -n ${OBSR_ADMIN_BIN:-} ]]; then
    validate_config "$rendered" scheduler check-scheduler-config
  fi
done

for version in 1.34.0 1.37.0; do
  render_dir="$tmp_dir/$version"
  mkdir -p "$render_dir"
  render_case "$version" "$render_dir" default
  render_case "$version" "$render_dir" digest --set-string "migrations.image.digest=$image_digest"
  render_case "$version" "$render_dir" gateway "${gateway_values[@]}"
  render_case "$version" "$render_dir" dispatcher-mtls "${gateway_values[@]}" \
    --values "$fixtures/dispatcher-mtls-values.yaml"
  render_case "$version" "$render_dir" ingress-generic "${gateway_values[@]}" --values "$fixtures/ingress-generic-values.yaml"
  render_case "$version" "$render_dir" ingress-traefik "${gateway_values[@]}" --values "$fixtures/ingress-traefik-values.yaml"
  render_case "$version" "$render_dir" single "${gateway_values[@]}" --values "$fixtures/single-values.yaml"
  render_case "$version" "$render_dir" mcp-gateway "${mcp_both_values[@]}" --set-string "mcp.image.digest=$image_digest"
  render_case "$version" "$render_dir" mcp-ingress-generic "${mcp_both_values[@]}" --values "$fixtures/ingress-generic-values.yaml"
  render_case "$version" "$render_dir" mcp-ingress-traefik "${mcp_values[@]}" --values "$fixtures/ingress-traefik-values.yaml"
  render_case "$version" "$render_dir" mcp-single "${mcp_both_values[@]}" --values "$fixtures/mcp-single-values.yaml"
  render_case "$version" "$render_dir" mcp-readonly "${mcp_values[@]}" --values "$fixtures/mcp-readonly-values.yaml"
  render_case "$version" "$render_dir" mcp-none "${mcp_values[@]}" --set routing.mode=none
  render_case "$version" "$render_dir" mcp-dev-debug "${mcp_values[@]}" --values "$fixtures/mcp-dev-debug-values.yaml"
  render_case "$version" "$render_dir" networkpolicy-off "${gateway_values[@]}" --values "$fixtures/networkpolicy-off-values.yaml"
  render_case "$version" "$render_dir" storage-gateway "${storage_values[@]}" --set publisher.enabled=true
  render_case "$version" "$render_dir" storage-ingress "${storage_values[@]}" \
    --values "$fixtures/ingress-traefik-values.yaml" --set rbac.create=false --set publisher.enabled=true
  render_case "$version" "$render_dir" cachestore "${cachestore_values[@]}"
  render_case "$version" "$render_dir" api-yocto "${gateway_values[@]}" "${cachestore_values[@]}" \
    --set cachestore.tls.caSecret=ci-cache-ca
  render_case "$version" "$render_dir" api-yocto-off "${gateway_values[@]}" "${cachestore_values[@]}" \
    --set cachestore.tls.caSecret=ci-cache-ca --set api.yocto.enabled=false
  render_case "$version" "$render_dir" planner "${planner_values[@]}"
  render_case "$version" "$render_dir" scheduler "${scheduler_values[@]}"
  render_case "$version" "$render_dir" signer "${signer_values[@]}"
  render_case "$version" "$render_dir" service-runner "${service_runner_values[@]}"
  render_case "$version" "$render_dir" service-runner-proxy "${service_runner_values[@]}" \
    --set serviceRunner.proxy.enabled=true
  render_case "$version" "$render_dir" service-runner-layer "${layer_sync_values[@]}"
  render_case "$version" "$render_dir" service-runner-layer-only "${layer_sync_values[@]}" \
    --set-json 'serviceRunner.proxy.allowedOrigins=[]' --set-string serviceRunner.sandbox.downloadImage=
  python3 "$chart_dir/tests/service_runner_contract.py" "$render_dir/default.yaml" \
    "$render_dir/service-runner.yaml" "$render_dir/service-runner-proxy.yaml" \
    "$render_dir/service-runner-layer.yaml" "$render_dir/service-runner-layer-only.yaml"
  render_case "$version" "$render_dir" component-status "${gateway_values[@]}" "${scheduler_values[@]}" \
    "${signer_values[@]}" "${service_runner_values[@]}" \
    --set publisher.enabled=true --set serviceRunner.proxy.enabled=true \
    --set-json 'serviceRunner.controllerEgress=[{"to":[{"podSelector":{"matchLabels":{"app":"ci-dependency"}}}],"ports":[{"protocol":"TCP","port":443}]}]'
  render_case "$version" "$render_dir" component-status-external "${external_status_values[@]}"
  render_case "$version" "$render_dir" component-status-override "${external_status_values[@]}" \
    --set-json "api.extraEnv=$status_override_env"
  python3 "$chart_dir/tests/component_status_contract.py" "$render_dir/component-status.yaml" \
    "$render_dir/networkpolicy-off.yaml" "$render_dir/component-status-external.yaml" \
    "$render_dir/component-status-override.yaml" "$status_targets_override"
  render_case "$version" "$render_dir" dev "${dev_values[@]}"
  render_case "$version" "$render_dir" dev-mcp "${dev_values[@]}" \
    --values "$chart_dir/../../kind/values-mcp.yaml"
  render_case "$version" "$render_dir" dev-storage "${dev_storage_values[@]}"
  render_case "$version" "$render_dir" dev-build "${dev_storage_values[@]}" \
    --values "$chart_dir/../../kind/values-build.yaml"
  render_case "$version" "$render_dir" dev-worker --values "$chart_dir/../../kind/values-worker.yaml"
  render_case "$version" "$render_dir" dev-worker-capacity \
    --values "$chart_dir/../../kind/values-worker.yaml" \
    --set worker.config.build.vm_type=kvm \
    --set-json 'worker.config.capacity={"cpu_millis":3500,"memory":8192,"disk":65536}' \
    --set-json 'worker.resources.limits={"devices.example.net/kvm":1}'
  if [[ "$version" == 1.37.0 ]]; then
    render_case "$version" "$render_dir" pod-worker-userns "${pod_worker_values[@]}"
    render_case "$version" "$render_dir" pod-worker-kata "${pod_worker_values[@]}" \
      --set-string podWorker.config.kubernetes.native.runtime=obsr-scratch-kata \
      --set-string podWorker.config.kubernetes.apparmor_profile=
    python3 "$chart_dir/tests/pod_worker_contract.py" "$render_dir/default.yaml" \
      "$render_dir/pod-worker-userns.yaml" "$render_dir/pod-worker-kata.yaml"
  fi
  validate_signer_policy_selector "$render_dir/dev.yaml" "$signer_policy"
  cp "$signer_policy" "$render_dir/"

  if [[ -n ${OBSR_ADMIN_BIN:-} ]]; then
    printf '\n==> Validate migration and API configuration (Kubernetes %s)\n' "$version"
    validate_config "$render_dir/gateway.yaml" admin check-migrate-config
    for profile in gateway single scheduler dev dev-build dev-mcp api-yocto api-yocto-off \
      mcp-{gateway,ingress-generic,ingress-traefik,single,readonly,none,dev-debug}; do
      validate_config "$render_dir/$profile.yaml" api check-api-config
    done
    printf '\n==> Validate dispatcher configuration (Kubernetes %s)\n' "$version"
    for profile in gateway dispatcher-mtls dev; do
      validate_config "$render_dir/$profile.yaml" dispatcher check-dispatcher-config
    done
    printf '\n==> Validate storage configuration (Kubernetes %s)\n' "$version"
    validate_config "$render_dir/storage-gateway.yaml" srcstore check-srcstore-primary-config
    validate_config "$render_dir/storage-gateway.yaml" srcstore check-srcstore-archive-config
    validate_config "$render_dir/storage-gateway.yaml" repostore check-repostore-main-config
    for profile in storage-gateway dev-build; do
      validate_config "$render_dir/$profile.yaml" publisher check-publisher-main-config
    done
    validate_config "$render_dir/scheduler.yaml" scheduler check-scheduler-aarch64-config
    printf '\n==> Validate signer configuration (Kubernetes %s)\n' "$version"
    validate_config "$render_dir/signer.yaml" signer check-signer-config
    validate_config "$render_dir/dev-storage.yaml" repostore check-repostore-main-config
  fi

  printf '\n==> kubeconform (Kubernetes %s)\n' "$version"
  kubeconform "$version" "$render_dir"
done

if [[ -z ${OBSR_ADMIN_BIN:-} ]]; then
  printf '\nSkipped validation of rendered runtime configuration; set OBSR_ADMIN_BIN to the obsr-admin binary.\n'
fi
