#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
state=$repo/deploy/kind/.state
engine=${KIND_EXPERIMENTAL_PROVIDER:-docker}
env_script=(bash "$here/env.sh")
kind_script=$repo/deploy/kind/obsr-kind.sh
domain=${OBSR_DEV_DOMAIN:-obsr.localhost}
node=obsr-dev-control-plane

die() { printf 'worker-drain: %s\n' "$*" >&2; exit 1; }

owned_cluster() {
    local id
    [[ -s $state/kubeconfig && -s $OBSR_E2E_WORK/private/cluster-owner ]] || return 1
    id=$("$engine" inspect --format '{{.Id}}' "$node") || return 1
    [[ $id == "$(<"$OBSR_E2E_WORK/private/cluster-owner")" ]]
}

record_pods() {
    local ns=$1 component=$2 image=$3 count=$4
    kubectl -n "$ns" get pods -l "app.kubernetes.io/component=$component" -o json |
        jq -e --arg name "$component" --arg image "$image" --argjson count "$count" '
            [.items[] | select(.metadata.deletionTimestamp == null)
                | {pod: .metadata.name, uid: .metadata.uid, node: .spec.nodeName,
                    configured: (.spec.containers[] | select(.name == $name) | .image),
                    status: (.status.containerStatuses[] | select(.name == $name)
                        | {ready, imageID, containerID, restartCount})}]
            | select(length == $count and all(.[]; .configured == $image
                and .status.ready and (.status.imageID | length > 0)))
        ' >"$OBSR_DRAIN_REPORT/$component-pods.json"
}

case ${1:-current} in
    protocol|lifecycle|db)
        owned_cluster || die 'refusing to act outside the run-owned cluster'
        export KUBECONFIG=$state/kubeconfig
        action=$1
        shift
        case $action in
            db)
                # shellcheck source=worker-drain-db.sh
                source "$here/worker-drain-db.sh"
                drain_db "$@"
                ;;
            protocol)
                # shellcheck source=worker-drain-protocol.sh
                source "$here/worker-drain-protocol.sh"
                drain_protocol "$@"
                ;;
            lifecycle)
                # shellcheck source=worker-drain-lifecycle.sh
                source "$here/worker-drain-lifecycle.sh"
                drain_lifecycle "$@"
                ;;
        esac
        exit
        ;;
    admin-login)
        exec "${env_script[@]}" "$@"
        ;;
    current|current-wire|current-process|pre-withdrawal|pre-disconnect|pre-exit) mode=${1:-current} ;;
    *) die 'usage: worker-drain.sh [current|current-wire|current-process|pre-withdrawal|pre-disconnect|pre-exit]' ;;
esac
[[ $# -le 1 ]] || die 'choose one matrix run'
expect_kvm=0
case $mode in
    current|current-process)
        [[ ${OBSR_E2E_KVM_BOOT_RPM:-} == /* && -s $OBSR_E2E_KVM_BOOT_RPM &&
           ${OBSR_E2E_KVM_BOOT_SHA256:-} =~ ^[a-f0-9]{64}$ ]] ||
            die 'native drain builds require OBSR_E2E_KVM_BOOT_RPM and OBSR_E2E_KVM_BOOT_SHA256'
        expect_kvm=1
        ;;
esac

cd -- "$repo"
clean_revision() {
    local current
    current=$(git status --porcelain=v1 --untracked-files=all)
    [[ -z $current ]] || die 'commit or set aside worktree changes before collecting revision evidence'
    [[ $(git rev-parse HEAD) == "$revision" ]] || die 'checkout revision changed during the matrix'
}
revision=$(git rev-parse HEAD)
tree=$(git rev-parse 'HEAD^{tree}')
clean_revision
clusters=$(kind get clusters)
if [[ -e $state ]] || grep -Fxq obsr-dev <<<"$clusters"; then
    die 'refusing to reuse an existing obsr-dev cluster or kind state'
fi

work_root=$(realpath -m -- "${OBSR_E2E_WORK:-target/compat/worker-drain}")
mkdir -p -- "$work_root"
export OBSR_E2E_WORK
OBSR_E2E_WORK=$(mktemp -d "$work_root/$mode.XXXXXXXX")
export OBSR_DRAIN_HOOK=$here/worker-drain.sh OBSR_DRAIN_STATE=$state
export OBSR_DRAIN_API=https://api.$domain:8443 OBSR_DRAIN_CA=$state/ca.crt
export OBSR_DRAIN_REPORT=$OBSR_E2E_WORK/report
export OBSR_DRAIN_MODE=$mode OBSR_DRAIN_TOKEN_TTL=90 OBSR_DRAIN_LEASE_SECONDS=60
mkdir -p -- "$OBSR_DRAIN_REPORT" "$OBSR_E2E_WORK/private"
printf 'Evidence: %s\n' "$OBSR_DRAIN_REPORT"

pg_pid=
cluster_started=0
cleanup() {
    local rc=$1
    if ! (clean_revision); then rc=1; fi
    if [[ -n $pg_pid ]]; then
        kill "$pg_pid" 2>/dev/null || true
        wait "$pg_pid" 2>/dev/null || true
    fi
    if (( cluster_started )) && owned_cluster; then
        "${env_script[@]}" collect "$OBSR_DRAIN_REPORT/cluster" || rc=1
        "${env_script[@]}" down || rc=1
    elif [[ -e $state ]]; then
        printf '%s\n' 'Kind startup did not establish ownership; inspect the failed startup before cleanup.' >&2
    fi
    rm -rf -- "$OBSR_E2E_WORK/private"
    exit "$rc"
}
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

roles=(admin backend api publisher)
control_tag=drain-${revision:0:12}
worker_tag=$control_tag
control_kind=$kind_script
control_values=$repo/deploy/kind
control_revision=$revision
worker_revision=$revision
case $mode in
    pre-withdrawal)
        # Before the first commit of PR #590 (Ready(0) projection).
        control_revision=307062439baf863a5a9f13d47a537fc3144d2466
        control_tag=drain-${control_revision:0:12}
        ;;
    pre-disconnect)
        # Before the second commit of PR #590 (disconnect withdrawal).
        control_revision=214f93db251db03762882fd6a72e5e8f8a0f847d
        control_tag=drain-${control_revision:0:12}
        ;;
    pre-exit)
        # Parent of PR #585. Change only the worker image.
        worker_revision=d008dbdf466514f3f67bb4bb12c6a6b0d059bdaa
        worker_tag=drain-${worker_revision:0:12}
        ;;
esac

build_legacy() {
    local source=$1 rev=$2 tag=$3 role containerfile
    shift 3
    mkdir -- "$source"
    git archive "$rev" | tar -x -C "$source"
    containerfile=$source/deploy/container/Containerfile
    # Shared target caches use the same `/src` paths in both build contexts.
    sed -i "s/id=cargo-target-/id=cargo-target-$tag-/g" "$containerfile"
    for role in "$@"; do
        "$engine" build -f "$containerfile" --target "$role" \
            --build-arg "OBSR_GIT_COMMIT=${rev:0:12}" \
            -t "obsr-$role:$tag" "$source"
    done
}

printf 'test=%s\ntest_tree=%s\nworktree=clean\ncontrol=%s\nworker=%s\nmode=%s\n' \
    "$revision" "$tree" "$control_revision" "$worker_revision" "$mode" >"$OBSR_DRAIN_REPORT/revisions.txt"
cargo build --locked -p obsr-compat-qa -p obsr-admin
target=$(cargo metadata --locked --no-deps --format-version 1 | jq -er .target_directory)
export OBSR_DRAIN_QA_BIN=$target/debug/obsr-compat-qa
export OBSR_DRAIN_ADMIN_BIN=$target/debug/obsr-admin
case $mode in
    current|current-process) "$kind_script" build-images "$control_tag" "${roles[@]}" worker ;;
    current-wire) "$kind_script" build-images "$control_tag" "${roles[@]}" ;;
    pre-withdrawal|pre-disconnect)
        legacy=$OBSR_E2E_WORK/private/legacy-control
        build_legacy "$legacy" "$control_revision" "$control_tag" "${roles[@]}"
        control_values=$legacy/deploy/kind
        control_kind=$control_values/obsr-kind.sh
        ln -s -- "$state" "$control_values/.state"
        ;;
    pre-exit)
        "$kind_script" build-images "$control_tag" "${roles[@]}"
        legacy_worker=$OBSR_E2E_WORK/private/legacy-worker
        build_legacy "$legacy_worker" "$worker_revision" "$worker_tag" worker
        ln -s -- "$state" "$legacy_worker/deploy/kind/.state"
        ;;
esac
images=()
for role in "${roles[@]}"; do images+=("obsr-$role:$control_tag"); done
if [[ $mode == current || $mode == current-process || $mode == pre-exit ]]; then
    images+=("obsr-worker:$worker_tag")
fi
"$engine" image inspect --format '{{.RepoTags}} {{.Id}}' "${images[@]}" \
    >"$OBSR_DRAIN_REPORT/images.txt"

# Do not inherit any alternate/multi-node QA topology.
unset OBSR_E2E_P2_KIND_CONFIG OBSR_E2E_SIZING_KIND_CONFIG
if OBSR_E2E_EXPECT_KVM=$expect_kvm "${env_script[@]}" up 2>&1 | tee "$OBSR_DRAIN_REPORT/startup.log"; then
    cluster_started=1
else
    # If startup got as far as writing a kubeconfig, its CA must belong to
    # this node before cleanup can remove a partially provisioned cluster.
    if owned_cluster &&
        kubectl --kubeconfig "$state/kubeconfig" config view --raw \
            -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' |
            base64 -d | cmp -s - <("$engine" exec "$node" cat /etc/kubernetes/pki/ca.crt); then
        cluster_started=1
    fi
    die 'kind startup failed'
fi
owned_cluster || die 'kind ownership verification failed'
export KUBECONFIG=$state/kubeconfig
bash "$OBSR_DRAIN_HOOK" lifecycle prepare-idp
"$kind_script" load-image "${images[@]}"
"$control_kind" deploy -f "$control_values/values-storage.yaml" -f "$control_values/values-build.yaml" \
    -f "$here/values-e2e.yaml" \
    --set-string global.image.registry= \
    --set-string "migrations.image.tag=$control_tag" --set-string "api.image.tag=$control_tag" \
    --set-string "dispatcher.image.tag=$control_tag" --set-string "scheduler.image.tag=$control_tag" \
    --set-string "signer.image.tag=$control_tag" --set-string "publisher.image.tag=$control_tag" \
    --set-string "srcstore.image.tag=$control_tag" --set-string "repostore.image.tag=$control_tag" \
    --set-string "srcstore.shards[0].externalOrigin=https://storage.$domain:8443" \
    --set-string "repostore.shards[0].externalOrigin=https://storage.$domain:8443" \
    --set dispatcher.replicas=2 \
    --set-string dispatcher.config.dispatcher.max_connection_age=10m \
    --set-string dispatcher.config.dispatcher.heartbeat_ttl=9s \
    --set-string "dispatcher.config.dispatcher.lease_duration=${OBSR_DRAIN_LEASE_SECONDS}s"
kubectl -n obsr rollout status statefulset --timeout=300s
kubectl -n obsr rollout status deployment --timeout=300s
record_pods obsr dispatcher "obsr-backend:$control_tag" 2
record_pods obsr api "obsr-api:$control_tag" 1
kubectl -n obsr-deps get pods -l 'cnpg.io/cluster=obsr-pg,cnpg.io/instanceRole=primary' -o json |
    jq -er '[.items[] | select(.metadata.deletionTimestamp == null and .status.phase == "Running"
        and any(.status.containerStatuses[]?; .name == "postgres" and .ready))
        | .metadata.name] | select(length == 1) | .[0]' >"$OBSR_E2E_WORK/private/postgres-pod"

# Port-forward only the owned cluster to a kernel-assigned loopback port.
# Do not put credentials in command arguments, logs, or saved read models.
forward=$OBSR_E2E_WORK/private/postgres-forward.log
kubectl -n obsr-deps port-forward --address=127.0.0.1 service/obsr-pg-rw :5432 >"$forward" 2>&1 &
pg_pid=$!
port=
deadline=$((SECONDS+15))
until [[ $port =~ ^[0-9]+$ ]]; do
    port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) -> 5432$/\1/p' "$forward")
    [[ -n $port ]] && break
    (( SECONDS < deadline )) || die 'owned PostgreSQL port-forward did not become ready'
    sleep 0.1
done
password_file=$OBSR_E2E_WORK/private/postgres-password
kubectl -n obsr-deps get secret obsr-pg-app -o jsonpath='{.data.password}' |
    base64 -d >"$password_file"
[[ -s $password_file ]] || die 'missing contained PostgreSQL password'
# The CLI must come from the current checkout even when a historical control
# plane is deployed. It is the only client that mutates worker availability.
export OBSR_DRAIN_ADMIN_CONFIG=$OBSR_E2E_WORK/private/worker-admin.yaml
jq -n --arg url "postgresql://obsr@127.0.0.1:$port/obsr" --arg file "$password_file" \
    '{database: {url: $url, password_file: $file, ssl_mode: "require"}}' >"$OBSR_DRAIN_ADMIN_CONFIG"
bash "$OBSR_DRAIN_HOOK" lifecycle bootstrap

run_cases() {
    local filter=$1
    shift
    clean_revision
    printf 'cargo test --locked -p obsr-compat-qa --test worker_drain -- --ignored --test-threads=1 %s %s\n' \
        "$filter" "$*" >>"$OBSR_DRAIN_REPORT/commands.txt"
    cargo test --locked -p obsr-compat-qa --test worker_drain -- \
        --ignored --test-threads=1 "$filter" "$@" 2>&1 | tee -a "$OBSR_DRAIN_REPORT/tests.log"
}

test_status=0
case $mode in
    pre-withdrawal) run_cases protocol::ready_zero_with_spare_slot_preserves_lease --exact; exit ;;
    pre-disconnect) run_cases protocol::dropped_final_zero_is_revoked_by_disconnect --exact; exit ;;
    current-wire) run_cases protocol::; exit ;;
    # Wire work is routed only to qa-drain-protocol.
    current) run_cases protocol:: || test_status=$? ;;
esac

deadline=$((SECONDS + OBSR_DRAIN_LEASE_SECONDS + 30))
until [[ $(bash "$OBSR_DRAIN_HOOK" db wire-clean) == true ]]; do
    (( SECONDS < deadline )) || die 'wire projects or live wire leases remain before worker deployment'
    sleep 1
done
printf 'true\n' >"$OBSR_DRAIN_REPORT/wire-clean-before-worker.json"

worker_deployer=$kind_script
if [[ $mode == pre-exit ]]; then
    # Use the archived values too: the historical image predates native KVM.
    worker_deployer=$legacy_worker/deploy/kind/obsr-kind.sh
fi
"$worker_deployer" deploy-worker --set-string global.image.registry= \
    --set-string "worker.image.tag=$worker_tag" --set-string worker.config.worker.pool=qa-drain-build \
    --set worker.config.worker.slots=2 --set worker.config.worker.jobs=1
if [[ $mode != pre-exit ]]; then
    kubectl -n obsr-workers set env daemonset/obsr-worker -c worker \
        RUST_LOG=info,obsr_worker::session=debug
fi
kubectl -n obsr-workers rollout status daemonset/obsr-worker --timeout=300s
record_pods obsr-workers worker "obsr-worker:$worker_tag" 1
if [[ $mode == pre-exit ]]; then
    run_cases lifecycle::management_exit_after_report --exact
else
    run_cases lifecycle::management_exit_after_report --exact || test_status=$?
    run_cases lifecycle:: --skip lifecycle::management_exit_after_report || test_status=$?
    exit "$test_status"
fi
