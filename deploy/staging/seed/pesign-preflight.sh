#!/usr/bin/env bash
# Run from the Staging deployment context. Stdout is one public JSON report.
set +x
set -euo pipefail

namespace=obsr-staging
dispatcher=obsr-dispatcher
project=openSUSE:Leap:16.0
config_file=dispatcher.yaml

die() {
    printf 'pesign preflight: %s\n' "$*" >&2
    exit 1
}

usage() {
    die 'usage: pesign-preflight.sh [--verify] [<dispatcher-deployment.json> <dispatcher-configmap.json>] | pesign-preflight.sh --check-permissions'
}

kube() {
    kubectl -n "$namespace" "$@"
}

check_permission() {
    kube auth can-i "$@" --quiet || die "Staging Kubernetes permission required: $*"
}

if [[ $# == 1 && $1 == --check-permissions ]]; then
    check_permission get "deployments.apps/$dispatcher"
    check_permission create jobs.batch
    check_permission get jobs.batch
    check_permission list jobs.batch
    check_permission watch jobs.batch
    check_permission list pods
    check_permission get pods --subresource=log
    exit 0
fi

if [[ ${1:-} == --verify ]]; then
    project=openSUSE:Leap:16.0:Verify
    shift
fi

case $# in
    0) deployment=$(kube get deployment "$dispatcher" -o json) ||
           die 'could not read the Staging dispatcher Deployment' ;;
    2) [[ $1 != -* && $2 != -* ]] || usage
       deployment=$(<"$1") ;;
    *) usage ;;
esac

# A different component label keeps the checker out of dispatcher Service
# endpoints. Do not clone the dispatcher Pod wholesale: only the config and
# database projections are needed; no application keys or API token.
job=$(jq -cse --arg namespace "$namespace" --arg dispatcher "$dispatcher" \
    --arg project "$project" --arg file "$config_file" '
    select(length == 1) | first
    | select(.kind == "Deployment" and .metadata.name == $dispatcher
        and (.metadata.namespace // $namespace) == $namespace)
    | .spec.template.spec as $pod
    | ($pod.containers[] | select(.name == "dispatcher"
        and .command == ["obsr-backend"]
        and .args == ["dispatcher", "--config", ("/etc/obsr/" + $file)]
        and ((.envFrom // []) | length == 0)
        and all(.env[]?; .name | test("^OBSR__DATABASE(?:__|$)"; "i") | not))) as $container
    | ($pod.volumes[] | select(.name == "config") | .configMap.name
        | strings | select(length > 0)) as $config
    | {
        apiVersion: "batch/v1", kind: "Job",
        metadata: {namespace: $namespace, generateName: "obsr-pesign-preflight-"},
        spec: {
            backoffLimit: 0, activeDeadlineSeconds: 90, ttlSecondsAfterFinished: 300,
            template: {
                metadata: {labels: {"app.kubernetes.io/component": "pesign-preflight"}},
                spec: {
                    restartPolicy: "Never", automountServiceAccountToken: false,
                    securityContext: $pod.securityContext,
                    imagePullSecrets: ($pod.imagePullSecrets // []),
                    containers: [{
                        name: "preflight", image: $container.image,
                        imagePullPolicy: $container.imagePullPolicy,
                        command: $container.command,
                        args: ($container.args + ["--pesign-preflight", $project]),
                        securityContext: $container.securityContext,
                        resources: {
                            requests: {cpu: "25m", memory: "64Mi"},
                            limits: {cpu: "200m", memory: "128Mi"}
                        },
                        volumeMounts: [$container.volumeMounts[] | select(
                            .name == "config" or .name == "database" or .name == "database-ca")]
                    }],
                    volumes: ([
                        {name: "config", configMap: {
                            name: $config,
                            items: [{key: $file, path: $file}]
                        }}
                    ] + [$pod.volumes[] | select(.name == "database" or .name == "database-ca")])
                }
            }
        }
    }
    ' <<< "$deployment") || die 'unsupported Staging dispatcher Deployment'

if (( $# == 2 )); then
    config_name=$(jq -er '.spec.template.spec.volumes[] | select(.name == "config") | .configMap.name' <<< "$job")
    config=$(jq -cse --arg namespace "$namespace" --arg name "$config_name" --arg file "$config_file" '
        select(length == 1) | first
        | select(.kind == "ConfigMap" and .metadata.name == $name
            and (.metadata.namespace // $namespace) == $namespace)
        | .data[$file] | strings | select(length > 0)
        ' "$2") || die 'rendered dispatcher ConfigMap does not match the deployment'
    # The probe may start while this volume is absent; Kubernetes mounts it
    # once created. Owner reference and Job TTL remove it even on interruption.
    name="obsr-pesign-preflight-$BASHPID-$RANDOM"
    job=$(jq -c --arg name "$name" '
        del(.metadata.generateName)
        | .metadata.name = $name
        | (.spec.template.spec.volumes[] | select(.name == "config") | .configMap.name) = $name
        ' <<< "$job")
fi

created=$(kube create -f - -o json <<< "$job" 2>/dev/null) ||
    die 'could not create the Staging preflight Job'
name=$(jq -er '.metadata.name | strings | select(test("\\Aobsr-pesign-preflight-[a-z0-9-]+\\z"))' \
    <<< "$created") || die 'Kubernetes did not return the preflight Job name'
if (( $# == 2 )); then
    uid=$(jq -er '.metadata.uid | strings | select(length > 0)' <<< "$created") ||
        die 'Kubernetes did not return the preflight Job UID'
    jq -c --arg namespace "$namespace" --arg name "$name" --arg uid "$uid" \
        --arg file "$config_file" '
        . as $config |
        {
            apiVersion: "v1", kind: "ConfigMap", immutable: true,
            metadata: {
                name: $name, namespace: $namespace,
                ownerReferences: [{apiVersion: "batch/v1", kind: "Job", name: $name, uid: $uid}]
            },
            data: {($file): $config}
        }' <<< "$config" | kube create -f - >/dev/null 2>&1 ||
        die 'could not create the temporary dispatcher ConfigMap for the preflight Job'
fi

kube wait --for=condition=complete --timeout=100s "job/$name" >/dev/null ||
    die 'Staging preflight Job did not complete successfully'
result=$(kube logs "job/$name" --container=preflight 2>/dev/null) ||
    die 'could not read Staging preflight Job output'
jq -cse '
    def fingerprint: strings | test("\\A(?:[0-9A-F]{40}|[0-9A-F]{64})\\z");
    select(length == 1) | first | objects | select(
        (.status == "missing-own-key" and keys == ["status"])
        or (.status == "missing-certificate" and keys == ["fingerprint", "status"]
            and (.fingerprint | fingerprint))
        or (.status == "ready" and keys == ["certificate_sha256", "fingerprint", "status"]
            and (.fingerprint | fingerprint)
            and (.certificate_sha256 | strings | test("\\A[0-9a-f]{64}\\z"))))
    ' <<< "$result" 2>/dev/null || die 'invalid Staging preflight Job report'
