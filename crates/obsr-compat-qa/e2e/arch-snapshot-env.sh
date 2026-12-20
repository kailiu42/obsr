#!/usr/bin/env bash
set -euo pipefail

die() { printf 'arch-snapshot-env: %s\n' "$*" >&2; exit 1; }
[[ $# == 1 && -n $1 ]] || die 'usage: arch-snapshot-env.sh ENGINE'
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo=$(cd -- "$here/../../.." && pwd -P)
engine=$1
work=${OBSR_E2E_WORK:-$repo/target/compat/e2e}
kubeconfig=${KUBECONFIG:-$repo/deploy/kind/.state/kubeconfig}
owner_file=$work/private/cluster-owner

[[ -s $owner_file && -s $kubeconfig ]] || die 'missing e2e ownership ledger or Kind kubeconfig'
owner=$(<"$owner_file")
[[ $owner =~ ^[0-9a-f]{64}$ ]] || die 'no Kind control plane recorded in e2e ownership ledger'
context=$(kubectl --kubeconfig "$kubeconfig" config current-context) ||
    die 'cannot read the owned Kind kubeconfig context'
[[ $context =~ ^kind-([a-z0-9][a-z0-9-]*)$ ]] || die 'expected a Kind kubeconfig context'
cluster=${BASH_REMATCH[1]}
k() { kubectl --kubeconfig "$kubeconfig" --context "$context" --request-timeout=10s "$@"; }

kind_node() {
    "$engine" container inspect "$1" | jq -er --arg name "/$1" --arg cluster "$cluster" '
        select(length == 1) | .[0]
        | select(.Name == $name and .State.Status == "running"
            and .Config.Labels["io.x-k8s.kind.cluster"] == $cluster)
        | .Id | select(test("^[0-9a-f]{64}$"))
    '
}

control=$(kind_node "$cluster-control-plane") || die 'cannot identify the running Kind control plane'
[[ $control == "$owner" ]] || die 'Kind control plane does not match the e2e ownership ledger'

# A context name alone is not an ownership check for an explicit KUBECONFIG.
node_ca=$("$engine" exec "$control" cat /etc/kubernetes/pki/ca.crt | sha256sum) ||
    die 'cannot read the owned Kind control plane CA'
config_ca=$(k config view --minify --flatten --raw -o json |
    jq -er '.clusters[0].cluster | select(.["insecure-skip-tls-verify"] != true)
        | .["certificate-authority-data"] | strings | select(length > 0)' |
    base64 --decode | sha256sum) || die 'cannot read a verifying CA from the Kind kubeconfig'
[[ $node_ca == "$config_ca" ]] || die 'kubeconfig CA does not match the owned Kind control plane'

# Match oracle/common.sh's project key for the checkout that owns the oracle
# state, which a disposable replay may link from a pinned worktree.
oracle_dir=$(realpath -e -- "$repo/target/compat-oracle") || die 'cannot locate the Compose oracle state'
[[ $oracle_dir == */target/compat-oracle ]] || die 'Compose oracle state is not in a checkout target directory'
project_id=$(printf '%s' "${oracle_dir%/target/compat-oracle}" | cksum)
project="obsr-compat-oracle-${project_id%% *}"
upstream=$("$engine" ps --quiet --no-trunc \
    --filter "label=com.docker.compose.project=$project" \
    --filter 'label=com.docker.compose.service=backend') ||
    die 'cannot list the Compose oracle backend'
[[ $upstream =~ ^[0-9a-f]{64}$ ]] || die "expected exactly one running backend for Compose project $project"
"$engine" container inspect "$upstream" | jq -e --arg id "$upstream" --arg project "$project" '
    select(length == 1) | .[0]
    | .Id == $id and .State.Status == "running"
        and .Config.Labels["com.docker.compose.project"] == $project
        and .Config.Labels["com.docker.compose.service"] == "backend"
        and ((.Config.Labels["com.docker.compose.oneoff"] // "") | ascii_downcase) != "true"
' >/dev/null || die 'Compose oracle backend identity changed'

# Compose records a registry digest when available. Docker run needs the
# running container's local image ID, not a bare registry-manifest digest.
oracle_image=$("$engine" container inspect "$upstream" --format '{{.Image}}') ||
    die 'cannot determine the running oracle backend image'
recorded_image=$(jq -er '.backend | strings' "$oracle_dir/images.json") ||
    die 'cannot read the oracle backend image provenance'
"$engine" image inspect "$oracle_image" | jq -e --arg expected "$recorded_image" '
    select(length == 1) | .[0]
    | .Id == $expected or any(.RepoDigests[]?; split("@")[-1] == $expected)
' >/dev/null || die 'running oracle backend image does not match startup provenance'

one_pod() {
    k -n "$1" get pods -l "$2" -o json | jq -ec --arg container "$3" '
        .items | select(length == 1) | .[0]
        | select(.metadata.deletionTimestamp == null and .status.phase == "Running"
            and any(.status.containerStatuses[]?; .name == $container and .ready))
    '
}

pg=$(one_pod obsr-deps 'cnpg.io/cluster=obsr-pg,cnpg.io/instanceRole=primary' postgres |
    jq -er '.metadata.name') || die 'expected exactly one ready obsr-pg primary'
# Use peer authentication inside the database pod; neither fetch nor pass a password.
target=$(k -n obsr-deps exec "$pg" -c postgres -- env \
    PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=5000' \
    psql -XqAtw -v ON_ERROR_STOP=1 -h /controller/run -U postgres -d obsr -F $'\t' -c "
        SELECT r.id, s.name
        FROM public.repositories AS r
        JOIN public.projects AS p ON p.id = r.project_id
        JOIN public.storage_shards AS s ON s.id = p.repo_shard_id AND s.kind = 'repo'
        JOIN public.repository_architectures AS a ON a.repository_id = r.id
        WHERE p.name = 'obsr-e2e:archbase' AND p.deleted_at IS NULL
          AND r.name = 'standard' AND a.arch = 'x86_64'
    ") || die 'cannot query the Arch base repository ID and shard'
[[ $target =~ ^([1-9][0-9]*)$'\t'([a-z0-9-]+)$ ]] ||
    die 'expected exactly one live obsr-e2e:archbase/standard/x86_64 repository on an OBSR shard'
repository=${BASH_REMATCH[1]}
shard=${BASH_REMATCH[2]}

selector="app.kubernetes.io/instance=obsr,app.kubernetes.io/part-of=obsr,app.kubernetes.io/component=repostore,obsr.io/storage-shard=$shard"
pod=$(one_pod obsr "$selector" repostore) || die "expected exactly one ready repostore pod for shard $shard"
attachment=$(jq -er '
    .spec as $spec
    | [$spec.containers[] | select(.name == "repostore") | .volumeMounts[]
        | select(.name == "data" and .readOnly != true
            and (.subPath // "") == "" and (.subPathExpr // "") == "")]
    | select(length == 1) | .[0] as $mount
    | [$spec.volumes[] | select(.name == $mount.name) | .persistentVolumeClaim.claimName | strings]
    | select(length == 1)
    | [$spec.nodeName, $mount.mountPath, .[0]]
    | select(all(.[]; type == "string" and length > 0)) | @tsv
' <<<"$pod") || die 'repostore pod has no unique writable data PVC mount or no scheduled node'
IFS=$'\t' read -r node pod_root pvc <<<"$attachment"
pod=$(jq -er '.metadata.name' <<<"$pod")
node_container=$(kind_node "$node") || die "repostore node $node is not part of the owned Kind cluster"

binding=$(k -n obsr get pvc "$pvc" -o json | jq -er '
    select(.status.phase == "Bound" and .spec.storageClassName == "standard")
    | [.spec.volumeName, .metadata.uid]
    | select(all(.[]; type == "string" and length > 0)) | @tsv
') || die "repostore PVC $pvc is not bound to a standard PV"
IFS=$'\t' read -r pv pvc_uid <<<"$binding"
node_root=$(k get pv "$pv" -o json | jq -er --arg pvc "$pvc" --arg uid "$pvc_uid" '
    select(.status.phase == "Bound" and .spec.storageClassName == "standard"
        and .metadata.annotations["pv.kubernetes.io/provisioned-by"] == "rancher.io/local-path"
        and (.spec.claimRef | .namespace == "obsr" and .name == $pvc and .uid == $uid))
    | (.spec.hostPath.path // .spec.local.path) | strings
    | select(test("^/[^/[:cntrl:]]+(/[^/[:cntrl:]]+)*$") and (split("/") | all(. != "." and . != "..")))
') || die "PV $pv is not the bound local-path volume for repostore PVC $pvc"

repo_exec() { k -n obsr exec "$pod" -c repostore -- "$@"; }
pod_inode=$(repo_exec stat -c '%d:%i' -- "$pod_root") || die 'cannot inspect repostore data mount'
pv_inode=$("$engine" exec "$node_container" stat -c '%d:%i' -- "$node_root") ||
    die 'cannot inspect the local-path PV on the Kind node'
[[ $pod_inode == "$pv_inode" ]] || die 'Kind node PV path does not match the repostore data mount'

# Create only missing directories below the existing roots, and never follow
# a symlink under either root. Keep existing directories and their contents intact.
# shellcheck disable=SC2016
prepare='
    dir=$1
    shift
    if [ ! -d "$dir" ] || [ -L "$dir" ]; then
        printf "invalid observation root: %s\n" "$dir" >&2
        exit 1
    fi
    for component do
        dir=$dir/$component
        if [ -L "$dir" ]; then
            printf "refusing symlink in observation path: %s\n" "$dir" >&2
            exit 1
        fi
        [ -d "$dir" ] || mkdir -- "$dir"
    done
    exec stat -c "%d:%i" -- "$dir"
'
upstream_path=/srv/obs/build/obsr-e2e:archbase/standard/x86_64
obsr_path=$node_root/build/$repository/x86_64
"$engine" exec --user obsrun:obsrun "$upstream" sh -ec "$prepare" sh \
    /srv/obs build obsr-e2e:archbase standard x86_64 >/dev/null ||
    die 'cannot prepare the Arch base observation directory as obsrun in the oracle backend'
obsr_inode=$(repo_exec sh -ec "$prepare" sh "$pod_root" build "$repository" x86_64) ||
    die 'cannot prepare the Arch base observation directory as the repostore service user'
node_inode=$("$engine" exec "$node_container" stat -c '%d:%i' -- "$obsr_path") ||
    die 'cannot inspect the OBSR observation directory on the Kind node'
[[ $obsr_inode == "$node_inode" ]] || die 'Kind node observation directory does not match repostore'

jq -cn --arg upstream "$upstream" --arg upstream_path "$upstream_path" --arg image "$oracle_image" \
    --arg obsr "$node_container" --arg obsr_path "$obsr_path" '
    {image: $image, upstream: {container: $upstream, directory: $upstream_path},
     obsr: {container: $obsr, directory: $obsr_path}}
'
