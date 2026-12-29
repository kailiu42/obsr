#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
state=$repo/deploy/kind/.state
env_script=$here/env.sh
kind_script=$repo/deploy/kind/obsr-kind.sh
work=${OBSR_E2E_WORK:-$repo/target/compat/e2e}
engine=${KIND_EXPERIMENTAL_PROVIDER:-docker}
domain=${OBSR_DEV_DOMAIN:-obsr.localhost}
extension=c4a325b2cccaedeee2a5da29dd8173a81ecb4183
revision=82e28b3dd8a77bb946b81529e0ead0527ca69030
tag=sizing-rev1-${revision:0:12}
report=$work/report/protocol
prepared=$work/private/sizing-protocol-source
node=obsr-dev-control-plane
workspace=/var/lib/obsr-sizing-rev1
workspace_bytes=1073741824

die() { printf '%s\n' "$*" >&2; exit 1; }

fresh_cluster() {
    local clusters
    clusters=$(kind get clusters)
    if [[ -e $state ]] || grep -Fxq obsr-dev <<<"$clusters"; then
        die 'Refusing to start the legacy control plane on an existing cluster or database.'
    fi
}

owned_cluster() {
    local id
    [[ -s $work/private/cluster-owner && -s $state/kubeconfig ]] ||
        die 'The protocol test requires an e2e-owned cluster.'
    id=$("$engine" inspect --format '{{.Id}}' "$node")
    [[ -n $id && $id == "$(<"$work/private/cluster-owner")" ]] ||
        die 'The kind node does not belong to this e2e run.'
    export KUBECONFIG=$state/kubeconfig
}

legacy_kind() {
    local source
    [[ -s $prepared ]] || die 'Run protocol prepare first.'
    source=$(<"$prepared")
    [[ -d $source && $source == "$work/private/protocol-source."* ]] ||
        die 'Missing prepared legacy chart.'
    printf '%s\n' "$source/deploy/kind"
}

scratch() {
    owned_cluster
    [[ ${OBSR_E2E_SIZING:-0} == 1 ]] || die 'Not an owned sizing run.'
    case ${1:-} in
        default)
            [[ $# == 2 ]] || die 'select a sizing disk baseline'
            local key value
            case $2 in
                cold) key=default_resources.disk_bytes; value=671088640 ;;
                wide) key=default_resources.disk_bytes; value=1342177280 ;;
                small-memory) key=default_resources.memory_bytes; value=402653184 ;;
                large-memory) key=default_resources.memory_bytes; value=805306368 ;;
                parallel) key=default_jobs; value=2 ;;
                serial) key=default_jobs; value=1 ;;
                *) die 'unknown disk baseline' ;;
            esac
            local -a exploration=()
            case $2 in
                serial) exploration=(--set dispatcher.config.dispatcher.sizing.params.exploration_fraction=0.0) ;;
                parallel) exploration=(--set dispatcher.config.dispatcher.sizing.params.exploration_fraction=1.0) ;;
            esac
            helm -n obsr upgrade obsr "$repo/deploy/helm/obsr" --reuse-values \
                --set "dispatcher.config.dispatcher.sizing.params.$key=$value" "${exploration[@]}"
            kubectl -n obsr rollout status deployment/obsr-dispatcher --timeout=300s
            ;;
        observe|released)
            [[ $1 == observe && $# == 1 || $1 == released && $# == 2 ]] ||
                die 'invalid scratch observation arguments'
            local pod metric value deadline=$((SECONDS + 20))
            pod=$(kubectl -n obsr-workers get pods -l app.kubernetes.io/component=worker -o json |
                jq -er '[.items[] | select(.metadata.deletionTimestamp == null)]
                    | select(length == 1) | .[0].metadata.name')
            kubectl -n obsr-workers exec -i "$pod" -c worker -- sh -se -- "$@" <<'SCRIPT'
root=/var/lib/obsr-worker/roots/0
case $1 in
    observe)
        set -- "$root"/native-kvm-*/scratch.raw
        [ "$#" -eq 1 ] && [ -f "$1" ] && [ ! -L "$1" ]
        printf '%s %s\n' "$1" "$(stat -c %s -- "$1")"
        ;;
    released)
        case $2 in "$root"/native-kvm-*/scratch.raw) ;; *) exit 2 ;; esac
        [ ! -e "${2%/scratch.raw}" ] && [ ! -L "${2%/scratch.raw}" ]
        ;;
esac
SCRIPT
            while :; do
                metric=$(kubectl get --raw "/api/v1/namespaces/obsr-workers/pods/$pod:9464/proxy/metrics" |
                    awk '$1 == "obsr_worker_resource_occupied{dimension=\"disk_bytes\"}" { print $2 }')
                value=$(awk -v sample="$metric" 'BEGIN {
                    if (sample ~ /^[[:digit:]]+([.][[:digit:]]+)?([eE][+-]?[[:digit:]]+)?$/)
                        printf "%.0f", sample
                }')
                if [[ $1 == observe && $value =~ ^[1-9][0-9]*$ || $1 == released && $value == 0 ]]; then
                    printf '%s\n' "$value"
                    break
                fi
                (( SECONDS < deadline )) || die "native worker disk accounting did not reach $1"
                sleep 1
            done
            ;;
        *) die 'unknown native scratch observation' ;;
    esac
}

prepare() (
    mkdir -p "$work/private" "$report"
    if ! git -C "$repo" rev-parse --verify --quiet "$extension^" >/dev/null; then
        git -C "$repo" fetch --no-tags --depth=2 origin "$extension"
    fi
    [[ $(git -C "$repo" rev-parse "$extension^") == "$revision" ]] ||
        die 'The pinned source must be the parent of the worker resource protocol change.'
    local source target image containerfile
    source=$(mktemp -d "$work/private/protocol-source.XXXXXXXX")
    trap 'rm -rf -- "$source"' EXIT
    git -C "$repo" archive "$revision" | tar -x -C "$source"
    # Cargo's target cache includes generated protobuf code. The current and
    # legacy builds use the same in-image paths and must not share that cache.
    containerfile=$source/deploy/container/Containerfile
    sed -i "s/id=cargo-target-/id=cargo-target-$tag-/g" "$containerfile"
    printf '%s\n' "$revision" >"$report/legacy-revision.txt"
    git -C "$repo" rev-parse HEAD >"$report/current-revision.txt"
    for target in admin backend api publisher worker; do
        image=obsr-$target:$tag
        "$engine" build -f "$containerfile" \
            --build-arg "OBSR_GIT_COMMIT=${revision:0:12}" \
            --label "org.opencontainers.image.revision=$revision" \
            --target "$target" -t "$image" "$source"
        "$engine" image inspect --format \
            '{{.Id}} revision={{index .Config.Labels "org.opencontainers.image.revision"}}' \
            "$image" >"$report/$target-legacy-image.txt"
    done
    # Archive the schema proof without changing the checkout or deploying an incompatible image.
    {
        printf '%s\n' 'Live downgrade is incompatible (the separate legacy control plane is wire-only).'
        printf '%s\n' 'The pinned dispatcher prepares this query even when priced dispatch is disabled:'
        sed -n '2017,2047p' "$source/crates/obsr-db/src/build/jobs.rs"
        printf '%s\n' 'The current database migration removes a column the query names (SQLSTATE 42703):'
        cat "$repo/crates/obsr-db/migrations/20261223001000_build_jobs_drop_constraints.sql"
    } >"$report/live-downgrade-blocker.txt"
    printf '%s\n' "$source" >"$prepared"
    trap - EXIT
)

record_pod() {
    local ns=$1 component=$2 image=$3 out=$4
    kubectl -n "$ns" get pods -l "app.kubernetes.io/component=$component" -o json |
        jq -e --arg name "$component" --arg image "$image" '
            [.items[] | select(.metadata.deletionTimestamp == null)
                | .metadata.name as $pod
                | (.spec.containers[] | select(.name == $name) | .image) as $configured
                | .status.containerStatuses[]?
                | select(.name == $name and .ready)
                | {pod: $pod, configured: $configured, image, imageID}] |
            select(length > 0 and ($name != "worker" or length == 1)
                and all(.[]; .configured == $image and (.imageID | length > 0)))
        ' >"$out"
}

deploy_worker() {
    local script=$1 worker_tag=$2 jobs=$3
    shift 3
    "$script" deploy-worker --reset-values \
        --set-string global.image.registry= --set-string "worker.image.tag=$worker_tag" \
        --set-string worker.image.pullPolicy=Never \
        --set-string worker.config.worker.pool=qa-sizing-protocol \
        --set worker.config.worker.slots=1 --set "worker.config.worker.jobs=$jobs" \
        --set worker.config.cache.size=268435456 \
        "$@"
    kubectl -n obsr-workers rollout status daemonset/obsr-worker --timeout=300s
}

require_workspace_size() {
    local location=$1 stats=$2 type block_size blocks
    read -r type block_size blocks <<<"$stats"
    # GNU stat's fundamental block size and total blocks are f_frsize and f_blocks.
    if [[ $type != tmpfs ]] || ((block_size * blocks != workspace_bytes)); then
        die "$location must be a 1 GiB tmpfs (filesystem, block size, blocks: $stats)."
    fi
    printf '%s: %s (%s bytes)\n' "$location" "$stats" "$workspace_bytes"
}

old_worker() {
    owned_cluster
    mkdir -p "$report"
    local stats legacy
    legacy=$(legacy_kind)
    [[ -L $legacy/.state ]] || ln -s "$state" "$legacy/.state"
    stats=$("$engine" exec -i "$node" sh -se -- "$workspace" "$workspace_bytes" <<'SCRIPT'
mkdir -m 0755 -- "$1"
mount -t tmpfs -o "size=$2,mode=0755" obsr-sizing-rev1 "$1"
mountpoint -q -- "$1"
stat -f -c '%T %S %b' -- "$1"
SCRIPT
    )
    require_workspace_size "$node:$workspace" "$stats" >"$report/old-worker-workspace.txt"
    "$kind_script" load-image "obsr-worker:$tag"
    deploy_worker "$legacy/obsr-kind.sh" "$tag" 1 \
        --set-string "worker.workspace.hostPath=$workspace"
    stats=$(kubectl -n obsr-workers exec ds/obsr-worker -c worker -- \
        stat -f -c '%T %S %b' -- /var/lib/obsr-worker/roots)
    require_workspace_size /var/lib/obsr-worker/roots "$stats" >>"$report/old-worker-workspace.txt"
    record_pod obsr dispatcher obsr-backend:smoke "$report/old-worker-dispatcher.json"
    record_pod obsr-workers worker "obsr-worker:$tag" "$report/old-worker-worker.json"
}

restore_worker() {
    owned_cluster
    deploy_worker "$kind_script" smoke 1 \
        --set worker.config.capacity.cpu_millis=2000 \
        --set worker.config.capacity.memory=2048 \
        --set worker.config.capacity.disk=9216 \
        --set worker.config.build.vm.memory=768 \
        --set worker.config.build.vm.disk=640 \
        --set worker.config.build.logsizelimit=16777216
    record_pod obsr-workers worker obsr-worker:smoke "$report/restored-worker.json"
    "$engine" exec -i "$node" sh -se -- "$workspace" <<'SCRIPT'
mountpoint -q -- "$1"
umount -- "$1"
rmdir -- "$1"
SCRIPT
}

old_dispatcher() (
    (( $# > 0 )) || die 'The legacy phase requires a harness command.'
    fresh_cluster
    local source legacy result=0
    legacy=$(legacy_kind)
    source=${legacy%/deploy/kind}
    mkdir -p "$report"
    # shellcheck disable=SC2329
    cleanup() {
        "$env_script" collect "$report/old-dispatcher-cluster" || :
        local down=0
        "$env_script" down || down=$?
        rm -rf -- "$source"
        rm -f -- "$prepared"
        return "$down"
    }
    trap 'result=$?; cleanup || { (( result != 0 )) || result=1; }; exit "$result"' EXIT
    # Fresh dependencies, and only the pinned chart/migrator and control plane.
    # The old chart has no access to the previous PostgreSQL or storage PVCs.
    unset OBSR_E2E_P2_KIND_CONFIG OBSR_E2E_SIZING_KIND_CONFIG
    "$env_script" up
    owned_cluster
    [[ -L $legacy/.state ]] || ln -s "$state" "$legacy/.state"
    "$kind_script" load-image "obsr-admin:$tag" "obsr-backend:$tag" \
        "obsr-api:$tag" "obsr-publisher:$tag" obsr-worker:smoke
    "$legacy/obsr-kind.sh" deploy -f "$legacy/values-storage.yaml" \
        -f "$legacy/values-build.yaml" -f "$source/crates/obsr-compat-qa/e2e/values-e2e.yaml" \
        --set-string global.image.registry= \
        --set-string "migrations.image.tag=$tag" --set-string "api.image.tag=$tag" \
        --set-string "dispatcher.image.tag=$tag" --set-string "scheduler.image.tag=$tag" \
        --set-string "signer.image.tag=$tag" --set-string "publisher.image.tag=$tag" \
        --set-string "srcstore.image.tag=$tag" --set-string "repostore.image.tag=$tag" \
        --set-string "srcstore.shards[0].externalOrigin=https://storage.$domain:8443" \
        --set-string "repostore.shards[0].externalOrigin=https://storage.$domain:8443"
    kubectl -n obsr rollout status statefulset --timeout=300s
    kubectl -n obsr rollout status deployment --timeout=300s
    deploy_worker "$legacy/obsr-kind.sh" smoke 2 \
        --set-string worker.config.build.vm_type=kvm \
        --set worker.config.build.native_kvm.input_mib=4096 \
        --set worker.config.build.vm.disk=512 --set worker.config.build.vm.memory=1024
    record_pod obsr api "obsr-api:$tag" "$report/old-dispatcher-api.json"
    record_pod obsr dispatcher "obsr-backend:$tag" "$report/old-dispatcher-dispatcher.json"
    record_pod obsr scheduler "obsr-backend:$tag" "$report/old-dispatcher-scheduler.json"
    record_pod obsr srcstore "obsr-backend:$tag" "$report/old-dispatcher-srcstore.json"
    record_pod obsr repostore "obsr-backend:$tag" "$report/old-dispatcher-repostore.json"
    record_pod obsr-workers worker obsr-worker:smoke "$report/old-dispatcher-worker.json"
    OBSR_E2E_PROTOCOL_MODE=old-dispatcher "$@"
)

case ${1:-}:${2:-} in
    prepare:) prepare ;;
    switch:old-worker) [[ $# == 2 ]] || die 'Unexpected old-worker arguments.'; old_worker ;;
    switch:old-dispatcher) shift 2; old_dispatcher "$@" ;;
    restore:old-worker) [[ $# == 2 ]] || die 'Unexpected restore arguments.'; restore_worker ;;
    scratch:*) shift; scratch "$@" ;;
    *) die 'Usage: sizing-protocol.sh {prepare|switch old-worker|switch old-dispatcher COMMAND...|restore old-worker|scratch ACTION}' ;;
esac
