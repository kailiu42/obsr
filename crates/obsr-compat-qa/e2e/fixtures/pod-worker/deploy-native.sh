# shellcheck shell=bash disable=SC2016,SC2154
# Sourced by deploy.sh; only for the isolated two-VM QA deployment.

scratch_inputs() {
    certified=$(realpath -- "${OBSR_QA_SCRATCH_CERTIFIED:?provide the approved native scratch artifact directory}")
    [[ ${SCRATCH_MODE:-} == "$mode" ]] || die 'build VM runtime does not match the requested run'
    local revision sums hash
    revision=$(git -C "$repo" rev-parse HEAD)
    [[ $(<"$certified/commit") == "$revision" ]] || die 'certified native bundle belongs to another checkout revision'
    scratch_platform=$repo/deploy/obsr-scratch
    SCRATCH_RUNTIME=obsr-scratch-$mode
    # The profile is reviewed and pinned before this run; never learn a
    # permissive profile from the first Job actually submitted.
    profile_digest=$(jq -er --arg rt "$SCRATCH_RUNTIME" --arg storage "$STORAGE_IP" '
        select(.workerUsernames == {"qa-pod-worker":"system:serviceaccount:obsr:obsr-pod-worker"})
        | .profiles as $profiles | select($profiles | keys == [$rt])
        | $profiles[$rt]
        | select(
            [.jobPodSpec,.podSpec,.preflight.jobPodSpec,.preflight.podSpec]
            | all(.runtimeClassName == $rt and .hostAliases[0].ip == $storage)
        )
        | .digest | select(test("^sha256:[a-f0-9]{64}$"))
    ' "$certified/admission.json")
    sums=$(jq -cS --arg rt "$SCRATCH_RUNTIME" '.profiles[$rt] | del(.digest)' "$certified/admission.json" | sha256sum)
    [[ $profile_digest == sha256:"${sums%% *}" ]] || die 'reviewed profile digest mismatch'
    sums=$(tar -xOf "$certified/pod-worker.tar" index.json | sha256sum)
    worker_image="$registry/obsr-pod-worker@sha256:${sums%% *}"
    jq -e --arg rt "$SCRATCH_RUNTIME" --arg image "${worker_image%@*}:$tag@${worker_image#*@}" '
        .profiles[$rt]
        | [.jobPodSpec,.podSpec,.preflight.jobPodSpec,.preflight.podSpec]
        | all([.initContainers[]?,.containers[]] | length > 0 and all(.image == $image))
    ' "$certified/admission.json" >/dev/null || die 'reviewed profile has the wrong worker image'
    hash=$(<"$certified/webhook.tar.sha256")
    [[ $hash =~ ^[0-9a-f]{64}$ ]] || die 'invalid approved webhook archive checksum'
    printf '%s  %s\n' "$hash" "$certified/webhook.tar" | sha256sum --check --status ||
        die 'approved webhook archive checksum mismatch'
    sums=$(tar -xOf "$certified/webhook.tar" index.json | sha256sum)
    webhook_image="$registry/obsr-scratch-webhook@sha256:${sums%% *}"
    geometry=$certified/geometry.json
    jq -e '
        keys == ["1073741824","2147483648"]
        and all(to_entries[];
            (.key | tonumber) as $bytes
            | .value
            | all(.length,.advertisedBlocks,.freeBlocks,.inodes,.journalBlocks;
                type == "number" and . > 0 and floor == .)
            and .advertisedBlocks * 4096 == $bytes and .freeBlocks <= .advertisedBlocks
            and .length > $bytes and .length % 4096 == 0)
    ' "$geometry" >/dev/null || die 'missing exact 1 GiB and 2 GiB certified ext4 geometries'
}

scratch_ca() {
    local role=$1
    openssl req -new -x509 -nodes -newkey rsa:3072 -sha256 -days 2 \
        -subj "/CN=OBSR disposable QA $role CA" \
        -addext 'basicConstraints=critical,CA:true,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout "$pki/$role-ca.key" -out "$pki/$role-ca.pem"
}

scratch_leaf() {
    local role=$1 issuer=$2 usage=$3 san=$4
    openssl req -new -nodes -newkey rsa:2048 -sha256 -subj "/CN=OBSR QA $role" \
        -keyout "$pki/$role-key.pem" -out "$pki/$role.csr"
    openssl x509 -req -sha256 -days 1 -in "$pki/$role.csr" -CA "$pki/$issuer-ca.pem" \
        -CAkey "$pki/$issuer-ca.key" -set_serial "0x$(openssl rand -hex 16)" -out "$pki/$role.pem" \
        -extfile <(printf 'extendedKeyUsage=%s\nsubjectAltName=%s\n' "$usage" "$san")
}

scratch_guest_file() {
    local node=$1 local_file=$2 path=$3 mode=$4
    local guest=/home/ubuntu/obsr-qa-scratch-file
    vm put "$work" "$node" "$local_file" "$guest"
    vm ssh "$work" "$node" sudo install -o root -g root -m "$mode" "$guest" "$path"
    vm ssh "$work" "$node" rm -- "$guest"
}

scratch_install() {
    local pki=$state/pki kube_api=https://$CONTROL_IP:6443
    local worker_uri=spiffe://obsr-qa.invalid/scratch/worker
    local admission_uri=spiffe://obsr-qa.invalid/scratch/admission
    local service=obsr-scratch-webhook.obsr-scratch-system.svc
    local file role vg_uuid boot_id api_source attempt pool=native-v1
    local node_sa=obsr-scratch-node-qa node_settings=/etc/obsr-scratch
    local unit=obsr-scratch-node state_root=/var/lib/obsr-scratch gate=/run/obsr-scratch/gate.sock
    if [[ $mode == kata ]]; then
        pool=kata-v1
        unit=obsr-scratch-kata-node
        node_settings=/etc/obsr-scratch/kata
        state_root=/var/lib/obsr-scratch-kata
        gate=/run/obsr-scratch-kata/shim.sock
    fi
    broker=https://$BUILD_IP:9443
    node_uid=$(jq -er --arg build "$BUILD_NODE" '.items[] | select(.metadata.name == $build) | .metadata.uid' <<<"$nodes")
    boot_id=$(jq -er --arg build "$BUILD_NODE" '.items[] | select(.metadata.name == $build) | .status.nodeInfo.bootID' <<<"$nodes")
    k cordon "$BUILD_NODE"
    k taint node "$BUILD_NODE" "scratch.obsr.build/pool=$pool:NoSchedule"
    k label node "$BUILD_NODE" "scratch.obsr.build.node-restriction.kubernetes.io/pool=$pool"
    k apply -f "$scratch_platform/namespaces.yaml"
    # In addition to the control-node IP, the broker may see directly routed
    # Pods from the trusted VM. Never allow cni0 or the build-node Pod CIDR.
    vm ssh "$work" build sudo nft -f - <<EOF
insert rule inet obsr_qa node_input iifname "flannel.1" ip saddr $control_cidr ip daddr $BUILD_IP tcp dport 9443 accept
EOF
    mkdir -p "$pki" "$work/private/scratch-worker"
    for role in webhook-server apiserver-client node-server worker-client admission-client; do
        scratch_ca "$role"
    done
    scratch_leaf serving webhook-server serverAuth "DNS:$service"
    scratch_leaf apiserver apiserver-client clientAuth "URI:spiffe://obsr-qa.invalid/scratch/apiserver"
    scratch_leaf node node-server serverAuth "IP:$BUILD_IP"
    scratch_leaf admission admission-client clientAuth "URI:$admission_uri"
    scratch_leaf worker worker-client clientAuth "URI:$worker_uri"
    cat "$pki/worker-client-ca.pem" "$pki/admission-client-ca.pem" >"$pki/node-client-ca.pem"
    cat "$pki/worker.pem" "$pki/worker-key.pem" >"$work/private/scratch-worker/identity.pem"
    cp "$pki/node-server-ca.pem" "$work/private/scratch-worker/ca.crt"
    secret_file obsr obsr-pod-worker-scratch \
        --from-file="identity.pem=$work/private/scratch-worker/identity.pem" \
        --from-file="ca.crt=$work/private/scratch-worker/ca.crt"

    vm ssh "$work" control sudo install -d -o root -g root -m 0700 /etc/kubernetes/obsr-scratch
    scratch_guest_file control "$scratch_platform/apiserver-admission.yaml" /etc/kubernetes/obsr-scratch/admission.yaml 0600
    scratch_guest_file control "$scratch_platform/apiserver-webhook-kubeconfig.yaml" /etc/kubernetes/obsr-scratch/webhook-kubeconfig.yaml 0600
    for file in apiserver.pem apiserver-key.pem; do
        scratch_guest_file control "$pki/$file" "/etc/kubernetes/obsr-scratch/$file" 0600
    done
    vm ssh "$work" control sudo bash -s <<'GUEST'
set -Eeuo pipefail
install -d -m 0700 /etc/rancher/k3s/config.yaml.d
printf '%s\n' 'kube-apiserver-arg+:' \
    '  - admission-control-config-file=/etc/kubernetes/obsr-scratch/admission.yaml' \
    >/etc/rancher/k3s/config.yaml.d/99-obsr-scratch.yaml
systemctl restart k3s
GUEST
    k wait --for=condition=Ready "node/$CONTROL_NODE" "node/$BUILD_NODE" --timeout=90s
    k -n obsr-scratch-system get configmap kube-root-ca.crt -o jsonpath='{.data.ca\.crt}' >"$pki/kube-ca.pem"

    SCRATCH_NODES_JSON=$(jq -cn --arg node "$BUILD_NODE" '[$node]')
    export SCRATCH_NODES_JSON
    envsubst '${SCRATCH_NODES_JSON}' <"$scratch_platform/access.yaml.tmpl" | k apply -f -
    SCRATCH_NODE_NAME=$BUILD_NODE SCRATCH_NODE_SA=$node_sa \
        envsubst '${SCRATCH_NODE_NAME} ${SCRATCH_NODE_SA}' <"$scratch_platform/node-access.yaml.tmpl" | k apply -f -
    k -n obsr-scratch-system create token "$node_sa" --duration=4h >"$pki/kube-token"
    vg_uuid=$(vm ssh "$work" build sudo /usr/sbin/lvm vgs --noheadings -o vg_uuid obsr_scratch | tr -d '[:space:]')
    [[ $vg_uuid =~ ^[-A-Za-z0-9]+$ ]] || die 'no dedicated scratch VG UUID'
    jq -n --arg listen "$BUILD_IP:9443" --arg api "$kube_api" --arg name "$BUILD_NODE" \
        --arg uid "$node_uid" --arg vg "$vg_uuid" --arg runtime "$SCRATCH_RUNTIME" \
        --arg path "$node_settings" --arg root "$state_root" --arg gate "$gate" \
        --arg worker "$worker_uri" --arg webhook "$admission_uri" \
        --slurpfile geometry "$geometry" --slurpfile admission "$certified/admission.json" '{
          enabled:true,
          tls:{listen:$listen,cert:($path+"/node.pem"),key:($path+"/node-key.pem"),clientCa:($path+"/node-client-ca.pem")},
          kube:{url:$api,ca:($path+"/kube-ca.pem"),token:($path+"/kube-token")},
          nodeName:$name,nodeUID:$uid,runtime:$runtime,
          stateDir:($root+"/state"),volumeRoot:($root+"/volumes"),kubeletRoot:"/var/lib/kubelet",
          vgName:"obsr_scratch",vgUUID:$vg,mkfsConfig:($path+"/mke2fs.conf"),watermarkBytes:1073741824,
          geometry:$geometry[0],admission:$admission[0],
          peers:{($worker):{kind:"worker",namespace:"obsr-scratch-builds",owner:"qa-pod-worker"},($webhook):{kind:"admission"}},
          gateSocket:$gate,driverSocket:"/var/lib/kubelet/plugins/scratch.obsr.build/csi.sock",
          registrationSocket:"/var/lib/kubelet/plugins_registry/scratch.obsr.build-reg.sock",
          kubeletEndpoint:"/var/lib/kubelet/plugins/scratch.obsr.build/csi.sock"
        }' >"$pki/node.json"
    vm ssh "$work" build sudo install -d -o root -g root -m 0700 \
        "$node_settings" "$state_root" "$state_root/state" "$state_root/volumes" \
        /var/lib/kubelet/plugins/scratch.obsr.build
    for file in node.json node.pem node-key.pem node-client-ca.pem kube-ca.pem kube-token; do
        scratch_guest_file build "$pki/$file" "$node_settings/$file" 0600
    done
    scratch_guest_file build "$certified/mke2fs.conf" "$node_settings/mke2fs.conf" 0600
    local unit_file=$scratch_platform/$unit.service
    if [[ $mode == kata ]]; then unit_file=$scratch_platform/kata/$unit.service; fi
    scratch_guest_file build "$unit_file" "/etc/systemd/system/$unit.service" 0644
    vm ssh "$work" build sudo systemctl daemon-reload
    vm ssh "$work" build sudo systemctl start "$unit"
    for ((attempt = 0; attempt < 30; attempt++)); do
        if k get csinode "$BUILD_NODE" -o json | jq -e 'any(.spec.drivers[]; .name == "scratch.obsr.build")' >/dev/null; then
            break
        fi
        sleep 1
    done
    (( attempt < 30 )) || die 'native CSI driver did not register on the exact build Node'

    jq -n --arg api "$kube_api" --arg node "$BUILD_NODE" --arg uid "$node_uid" --arg broker "$broker" \
        --slurpfile admission "$certified/admission.json" '{
          enabled:true,
          tls:{listen:"0.0.0.0:8443",cert:"/etc/obsr-scratch/serving.pem",key:"/etc/obsr-scratch/serving-key.pem",clientCa:"/etc/obsr-scratch/apiserver-client-ca.pem"},
          kube:{url:$api,ca:"/var/run/obsr-scratch/kube-api/ca.crt",token:"/var/run/obsr-scratch/kube-api/token"},
          admission:$admission[0],nodes:{($node):{uid:$uid,url:$broker}},
          clientCert:"/etc/obsr-scratch/admission.pem",clientKey:"/etc/obsr-scratch/admission-key.pem",
          nodeCa:"/etc/obsr-scratch/node-server-ca.pem"
        }' >"$pki/webhook.json"
    local -a files=()
    for file in webhook.json serving.pem serving-key.pem apiserver-client-ca.pem \
        admission.pem admission-key.pem node-server-ca.pem; do
        files+=(--from-file="$file=$pki/$file")
    done
    secret_file obsr-scratch-system obsr-scratch-webhook "${files[@]}"
    SCRATCH_WEBHOOK_IMAGE=$webhook_image SCRATCH_APISERVER_SOURCE_CIDR=$CONTROL_IP/32 \
        SCRATCH_APISERVER_DESTINATION_CIDR=$CONTROL_IP/32 SCRATCH_APISERVER_PORT=6443 \
        SCRATCH_NODE_CIDR=$BUILD_IP/32 \
        envsubst '${SCRATCH_WEBHOOK_IMAGE} ${SCRATCH_APISERVER_SOURCE_CIDR} ${SCRATCH_APISERVER_DESTINATION_CIDR} ${SCRATCH_APISERVER_PORT} ${SCRATCH_NODE_CIDR}' \
        <"$scratch_platform/webhook.yaml.tmpl" | k apply -f -
    api_source=$(vm ssh "$work" control ip -j -4 address show dev cni0 |
        jq -er '[.[0].addr_info[] | select(.family == "inet") | .local] | select(length == 1) | .[0]')
    k -n obsr-scratch-system patch networkpolicy obsr-scratch-webhook --type=json -p \
        "$(jq -cn --arg cidr "$api_source/32" '[{op:"add",path:"/spec/ingress/0/from/-",value:{ipBlock:{cidr:$cidr}}}]')"
    k -n obsr-scratch-system rollout status deployment/obsr-scratch-webhook --timeout=120s
    SCRATCH_STORAGE_CIDR=$STORAGE_IP/32 envsubst '${SCRATCH_STORAGE_CIDR}' \
        <"$scratch_platform/workload-network.yaml.tmpl" | k apply -f -
    SCRATCH_WEBHOOK_CA_B64=$(base64 -w0 <"$pki/webhook-server-ca.pem") envsubst '${SCRATCH_WEBHOOK_CA_B64}' \
        <"$scratch_platform/validating-webhook.yaml.tmpl" | k apply -f -
    if [[ $mode == userns ]]; then
        k apply -f "$scratch_platform/runtime.yaml"
    else
        # The CSI object is shared; never install the userns RuntimeClass on a Kata-only run.
        sed '/^---$/,$d' "$scratch_platform/runtime.yaml" | k apply -f -
        k apply -f "$scratch_platform/kata/runtime.yaml"
    fi
    k uncordon "$BUILD_NODE"
    jq -n --arg runtime "$SCRATCH_RUNTIME" --arg digest "$profile_digest" --arg node "$BUILD_NODE" \
        --arg uid "$node_uid" --arg boot "$boot_id" --arg broker "$broker" --slurpfile geometry "$geometry" '{
          runtime:$runtime,profile_digest:$digest,node_name:$node,node_uid:$uid,boot_id:$boot,
          broker_url:$broker,input_bytes:1073741824,output_bytes:1073741824,geometry:$geometry[0]
        }' >"$work/scratch.json"
    jq '{
      podWorker:{config:(({
        kubernetes:({
        native:{
          runtime,profile_digest,node_name,node_uid,broker_url,
          geometry:(.geometry | map_values({length,free_blocks:.freeBlocks,inodes,journal_blocks:.journalBlocks}))
        }
      } + (if .runtime == "obsr-scratch-userns" then {apparmor_profile:"obsr-pod-build"} else {} end))
      }) + (if .runtime == "obsr-scratch-kata" then {capacity:{cpu_millis:2500,memory:896}} else {} end))}
    }' "$work/scratch.json" >"$state/native-values.json"
}
