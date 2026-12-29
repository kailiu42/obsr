#!/usr/bin/env bash
# Ubuntu 24.04 amd64 host: qemu-system-x86, qemu-utils, xorriso,
# openssh-client, curl, ca-certificates, python3, coreutils, util-linux.
# Requires unprivileged read/write access to real /dev/kvm.
set +x
set -Eeuo pipefail
umask 077
ulimit -c 0

die() { printf 'pod-worker VM: %s\n' "$*" >&2; exit 1; }
usage() {
    die 'usage: vm.sh up WORK [userns|kata] | vm.sh {down|broker} WORK | vm.sh ssh WORK {control|build} [COMMAND...] | vm.sh put WORK {control|build} LOCALFILE REMOTEFILE | vm.sh tunnel WORK HOSTPORT CONTROL_PORT'
}

[[ $# -ge 2 ]] || usage
action=$1
work=$2
shift 2
[[ $work == /* && $work != / ]] || die 'WORK must be an absolute private directory'
if [[ $action == down && ! -e $work && ! -L $work ]]; then
    exit 0
fi
[[ -d $work && ! -L $work && -O $work && $(stat -c %a -- "$work") == 700 ]] ||
    die 'WORK must be a real directory owned by the caller with mode 0700'
work=$(realpath -- "$work")
vm=$work/.obsr-pod-worker-vm
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
profile=$here/../../../../../deploy/worker/apparmor/obsr-pod-build.apparmor

control_node=obsr-qa-control
build_node=obsr-qa-build
control_ip=192.168.252.1
build_ip=192.168.252.2
storage_ip=192.168.252.3
ubuntu_url=https://cloud-images.ubuntu.com/releases/noble/release-20261213
ubuntu_image=ubuntu-24.04-server-cloudimg-amd64.img
ubuntu_sha=ce8aacfc51dca2628edf87901336f21d0443bb9961d8523e727f33d76c2c77e2
# OBSR-334: Kubernetes 1.37.0, containerd 2.3.4, runc 1.4.2.
k3s_version=v1.37.0+k3s1
k3s_url=https://github.com/k3s-io/k3s/releases/download/${k3s_version/+/%2B}
k3s_sha=39eed8f53f277497dfc2542f66eab0ed68a94dfc598946dbebfb50366916c7a2
airgap=k3s-airgap-images-amd64.tar.zst
airgap_sha=0b4ff0d6e233de54be4e16cb5aa298fd53ad88f66ad8ae31093b5ef4dcefcdd0

fetch() {
    local url=$1 sha=$2 dest=$3
    curl --disable --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' --connect-timeout 15 --max-time 300 --output "$dest.part" "$url"
    printf '%s  %s\n' "$sha" "$dest.part" | sha256sum --check --status ||
        die "SHA-256 mismatch for $url"
    mv -- "$dest.part" "$dest"
}

ssh_options() {
    local role=$1
    [[ $role == control || $role == build ]] || usage
    port=$(<"$vm/$role.port")
    options=(-F /dev/null -i client -o BatchMode=yes -o IdentitiesOnly=yes
        -o IdentityAgent=none -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null
        -o UserKnownHostsFile=known_hosts -o ConnectTimeout=5
        -o ServerAliveInterval=15 -o ServerAliveCountMax=2)
}

guest() (
    local port options
    ssh_options "$1"
    shift
    cd -- "$vm"
    ssh "${options[@]}" -p "$port" ubuntu@127.0.0.1 "$@"
)

put() (
    local port options src
    [[ $3 =~ ^/home/ubuntu/[[:alnum:]_./-]+$ && $3 != *'/../'* && $3 != */.. ]] ||
        die 'REMOTEFILE must be a file path under /home/ubuntu'
    ssh_options "$1"
    src=$(realpath -- "$2")
    cd -- "$vm"
    scp -q "${options[@]}" -P "$port" -- "$src" "ubuntu@127.0.0.1:$3"
)

allocate_ports() {
    # Hold all reservations until the numbers are collected. QEMU refuses to
    # start if a port is taken before it binds; SSH and API identities are pinned.
    python3 - <<'PY'
import socket

sockets = [socket.socket() for _ in range(3)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
print(*(sock.getsockname()[1] for sock in sockets))
PY
}

create_seed() {
    local role=$1 node=$2 ip=$3 mac=$4
    mkdir "$role.seed"
    ssh-keygen -q -t ed25519 -N '' -f "$role.seed/host"
    printf '[127.0.0.1]:%s %s\n' "$(<"$role.port")" "$(<"$role.seed/host.pub")" >> known_hosts
    cat > "$role.seed/user-data" <<EOF
#cloud-config
hostname: $node
manage_etc_hosts: true
disable_root: true
ssh_pwauth: false
ssh_authorized_keys:
  - $(<client.pub)
ssh_deletekeys: true
ssh_genkeytypes: [ed25519]
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$role.seed/host")
  ed25519_public: $(<"$role.seed/host.pub")
ssh:
  emit_keys_to_console: false
ssh_publish_hostkeys:
  enabled: false
package_update: false
package_upgrade: false
EOF
    cat > "$role.seed/network-config" <<EOF
version: 2
ethernets:
  qa-access:
    match: {macaddress: "52:54:00:00:aa:00"}
    set-name: access0
    addresses: [10.0.2.15/24]
    link-local: []
  qa-lan:
    match: {macaddress: "$mac"}
    set-name: lan0
    addresses: [$ip/29${5:+, $5/29}]
    link-local: []
EOF
    printf 'instance-id: %s\nlocal-hostname: %s\n' "$(<"$role.uuid")" "$node" > "$role.seed/meta-data"
    rm -- "$role.seed/host" "$role.seed/host.pub"
    xorriso -as mkisofs -quiet -volid cidata -joliet -rock \
        -output "$role.seed.iso" "$role.seed"
    rm -r -- "$role.seed"
}

launch() {
    local role=$1 memory=$2 mac=$3 lan_server=$4
    local forward base=base.img
    local -a storage=()
    forward="hostfwd=tcp:127.0.0.1:$(<"$role.port")-10.0.2.15:22"
    if [[ $role == control ]]; then
        forward+=",hostfwd=tcp:127.0.0.1:$(<api.port)-10.0.2.15:6443"
    else
        base=build.img
        qemu-img create -q -f qcow2 scratch.qcow2 24G
        storage=(-drive 'file=scratch.qcow2,format=qcow2,if=none,id=scratch'
            -device 'virtio-blk-pci,drive=scratch,serial=obsr-qa-scratch')
    fi
    qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$role.qcow2" 64G
    qemu-system-x86_64 -accel kvm -cpu host \
        -machine q35,vmport=off,dump-guest-core=off,mem-merge=off -smp 4 -m "$memory" \
        -uuid "$(<"$role.uuid")" -name "$role" -daemonize -pidfile "$role.pid" \
        -display none -monitor none -serial "file:$role.console" \
        -drive "file=$role.qcow2,format=qcow2,if=virtio" \
        "${storage[@]}" \
        -drive "file=$role.seed.iso,format=raw,media=cdrom,readonly=on" \
        -netdev "user,id=access,restrict=on,ipv6=off,$forward" \
        -device virtio-net-pci,netdev=access,mac=52:54:00:00:aa:00 \
        -netdev "stream,id=lan,server=$lan_server,addr.type=unix,addr.path=lan.sock" \
        -device "virtio-net-pci,netdev=lan,mac=$mac" 9>&-
}

await_boot() {
    local role=$1 deadline=$((SECONDS + 120))
    while ! guest "$role" true >/dev/null 2>&1; do
        (( SECONDS < deadline )) || die "$role did not boot and present its SSH host key in 120s"
        sleep 2
    done
    if ! guest "$role" 'sudo timeout 180s cloud-init status --wait'; then
        guest "$role" 'sudo cloud-init status --long' >&2 || :
        die "$role cloud-init did not complete cleanly"
    fi
}

prepare_guest() {
    local role=$1 node=$2 ip=$3
    put "$role" "$vm/k3s" /home/ubuntu/k3s
    put "$role" "$vm/$airgap" "/home/ubuntu/$airgap"
    if [[ $role == build && $scratch_mode == userns ]]; then
        put build "$profile" /home/ubuntu/obsr-pod-build.apparmor
    fi
    guest "$role" sudo bash -s -- "$role" "$node" "$ip" "$control_ip" "$storage_ip" "$airgap" "$scratch_mode" <<'GUEST'
set -Eeuo pipefail
umask 077
role=$1 node=$2 ip=$3 control_ip=$4 storage_ip=$5 airgap=$6 scratch_mode=$7
home=/home/ubuntu
[[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]]
[[ -z $(ip -4 route show default) && -z $(ip -6 route show default) ]]
modprobe overlay
modprobe br_netfilter
modprobe vxlan

# These independent rules load before K3s and do not flush its policy chains.
if [[ $role == build ]]; then
    [[ -x /usr/local/libexec/obsr-scratch && -x /usr/sbin/lvm &&
        -x /usr/sbin/dmsetup && -x /usr/sbin/mke2fs && -x /usr/sbin/dumpe2fs ]]
    if [[ $scratch_mode == userns ]]; then
        [[ -x /usr/local/libexec/obsr-scratch-runc &&
            -x /usr/local/libexec/obsr-scratch-mount-check &&
            $(/usr/bin/runc --version) == *'v1.3.6-0-g491b69bab9fa'* &&
            $(cat /sys/module/apparmor/parameters/enabled) == Y ]]
        install -m 0644 "$home/obsr-pod-build.apparmor" /etc/apparmor.d/obsr-pod-build
        apparmor_parser --replace /etc/apparmor.d/obsr-pod-build
        grep -qx 'obsr-pod-build (enforce)' /sys/kernel/security/apparmor/profiles
    else
        [[ -c /dev/kvm && -x /opt/obsr-scratch-kata/bin/containerd-shim-kata-v2 ]] ||
            { printf 'certified patched Kata and nested KVM are required\n' >&2; exit 1; }
    fi
    scratch=/dev/disk/by-id/virtio-obsr-qa-scratch
    [[ -b $scratch && $(lsblk -dn -o TYPE "$scratch") == disk &&
        -z $(wipefs --no-act --noheadings --output TYPE "$scratch") ]]
    pvcreate -- "$scratch"
    vgcreate obsr_scratch "$scratch"
    cat > /etc/obsr-qa-firewall.nft <<EOF
table inet obsr_qa {
    chain pod_egress {
        type filter hook prerouting priority raw; policy accept;
        # Match the original destination before kube-proxy performs any DNAT.
        iifname "cni0" ip daddr $storage_ip tcp dport 443 accept
        iifname "cni0" counter drop
    }
    chain node_input {
        type filter hook input priority filter; policy accept;
        iifname "cni0" counter drop
        ip saddr $control_ip ip daddr $ip tcp dport 9443 accept
        tcp dport 9443 counter drop
    }
    chain pod_forward {
        type filter hook forward priority filter; policy accept;
        iifname "cni0" oifname "lan0" ip daddr $storage_ip tcp dport 443 accept
        iifname "cni0" counter drop
        iifname "lan0" oifname "cni0" ip saddr $storage_ip tcp sport 443 ct state established accept
        oifname "cni0" counter drop
    }
}
EOF
else
    cat > /etc/obsr-qa-firewall.nft <<EOF
table inet obsr_qa {
    chain storage_address {
        type filter hook prerouting priority raw; policy accept;
        iifname "lan0" ip daddr $storage_ip tcp dport 443 accept
        iifname "lan0" ip daddr $storage_ip counter drop
    }
    chain node_input {
        type filter hook input priority filter; policy accept;
        iifname "lan0" ct state established,related accept
        iifname "lan0" ip daddr $control_ip tcp dport 6443 accept
        iifname "lan0" ip daddr $control_ip udp dport 8472 accept
        iifname "lan0" ip daddr $storage_ip tcp dport 443 accept
        iifname "lan0" counter drop
    }
}
EOF
fi
cat > /etc/systemd/system/obsr-qa-firewall.service <<'EOF'
[Unit]
Description=OBSR QA guest network boundary
[Service]
Type=oneshot
ExecStart=/usr/sbin/nft -f /etc/obsr-qa-firewall.nft
RemainAfterExit=yes
EOF
install -m 0755 "$home/k3s" /usr/local/bin/k3s
install -d -m 0700 /etc/rancher/k3s /var/lib/rancher/k3s/agent/images
mv -- "$home/$airgap" /var/lib/rancher/k3s/agent/images/
chown root:root "/var/lib/rancher/k3s/agent/images/$airgap"
chmod 0600 "/var/lib/rancher/k3s/agent/images/$airgap"
rm -- "$home/k3s"

cat > /etc/rancher/k3s/config.yaml <<EOF
node-name: $node
node-ip: $ip
flannel-iface: lan0
kubelet-arg:
  - pod-max-pids=1024
  - root-dir=/var/lib/kubelet
EOF
mode=agent
if [[ $role == control ]]; then
    mode=server
    cat >> /etc/rancher/k3s/config.yaml <<'EOF'
tls-san: [127.0.0.1]
write-kubeconfig-mode: "0600"
node-label: [obsr.io/qa-node=control]
disable: [traefik, servicelb, metrics-server]
EOF
else
    cat >> /etc/rancher/k3s/config.yaml <<EOF
server: https://$control_ip:6443
token-file: /etc/rancher/k3s/join-token
container-runtime-endpoint: unix:///run/containerd/containerd.sock
EOF
    # The native startup hook pins containerd's /run/containerd task paths;
    # K3s's embedded containerd uses /run/k3s/containerd and cannot substitute.
    [[ -s /etc/containerd/config.toml ]]
    systemctl enable --now containerd.service
    /usr/local/bin/k3s ctr --address /run/containerd/containerd.sock version |
        awk '$1 == "Server:" {server=1} server && $1 == "Version:" && $2 == "v2.3.4" {ok=1} END {exit !ok}'
    /usr/local/bin/k3s ctr --address /run/containerd/containerd.sock -n k8s.io images import \
        "/var/lib/rancher/k3s/agent/images/$airgap"
fi
cat > /etc/systemd/system/k3s.service <<EOF
[Unit]
Description=OBSR QA K3s $mode
After=network-online.target obsr-qa-firewall.service
Wants=network-online.target
Requires=obsr-qa-firewall.service
[Service]
Type=notify
ExecStart=/usr/local/bin/k3s $mode
Delegate=yes
TasksMax=infinity
KillMode=process
Restart=on-failure
RestartSec=5s
TimeoutStartSec=240s
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
GUEST
}

kube() {
    guest control sudo k3s kubectl --request-timeout=12s "$@"
}

await_node() {
    local node=$1 deadline=$((SECONDS + 90))
    until kube get "node/$node" >/dev/null 2>&1; do
        (( SECONDS < deadline )) || die "$node did not register in 90s"
        sleep 2
    done
    guest control sudo k3s kubectl wait --for=condition=Ready "node/$node" --timeout=180s
}

bring_up() (
    scratch_mode=$1
    certified=$(realpath -- "${OBSR_QA_SCRATCH_CERTIFIED:?provide the approved native scratch artifact directory}")
    for tool in qemu-system-x86_64 qemu-img xorriso ssh ssh-keygen scp curl python3; do
        command -v "$tool" >/dev/null || die "missing dependency: $tool"
    done
    [[ $(uname -m) == x86_64 && -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]] ||
        die 'amd64 with readable and writable /dev/kvm is required; TCG is not supported'
    [[ -r $profile ]] || die 'repository AppArmor profile not found'
    mkdir "$vm"
    cd -- "$vm"

    printf 'Downloading pinned Ubuntu and K3s artifacts\n' >&2
    fetch "$ubuntu_url/$ubuntu_image" "$ubuntu_sha" base.img
    chmod 0400 base.img
    # A stock Ubuntu guest is not a certified scratch node. The approved
    # image contains the host kernel/tools/handler for exactly this mode.
    image_sha=$(<"$certified/build.img.sha256")
    [[ $image_sha =~ ^[0-9a-f]{64}$ ]] || die 'invalid approved build image digest'
    printf '%s  %s\n' "$image_sha" "$certified/build.img" | sha256sum --check --status ||
        die 'approved build image checksum mismatch'
    cp --reflink=auto -- "$certified/build.img" build.img
    chmod 0400 build.img
    fetch "$k3s_url/k3s" "$k3s_sha" k3s
    fetch "$k3s_url/$airgap" "$airgap_sha" "$airgap"

    local ports control_port build_port api_port
    ports=$(allocate_ports)
    read -r control_port build_port api_port <<< "$ports"
    printf '%s\n' "$control_port" > control.port
    printf '%s\n' "$build_port" > build.port
    printf '%s\n' "$api_port" > api.port
    cat /proc/sys/kernel/random/uuid > control.uuid
    cat /proc/sys/kernel/random/uuid > build.uuid
    ssh-keygen -q -t ed25519 -N '' -f client
    create_seed control "$control_node" "$control_ip" 52:54:00:00:bb:01 "$storage_ip"
    create_seed build "$build_node" "$build_ip" 52:54:00:00:bb:02

    printf 'Starting two KVM guests on a QA-only LAN\n' >&2
    launch control 8192 52:54:00:00:bb:01 on
    launch build 6144 52:54:00:00:bb:02 off
    await_boot control
    await_boot build
    prepare_guest control "$control_node" "$control_ip"
    prepare_guest build "$build_node" "$build_ip"
    guest control sudo systemctl enable --now k3s.service

    printf 'Preparing the trusted control node before admitting the build node\n' >&2
    await_node "$control_node"
    kube label "node/$control_node" obsr.io.node-restriction.kubernetes.io/qa-control=true
    local deployment deadline
    for deployment in coredns local-path-provisioner; do
        deadline=$((SECONDS + 90))
        until kube -n kube-system get "deployment/$deployment" >/dev/null 2>&1; do
            (( SECONDS < deadline )) || die "$deployment did not appear in 90s"
            sleep 2
        done
        kube -n kube-system patch "deployment/$deployment" --type=merge \
            -p "'{\"spec\":{\"template\":{\"spec\":{\"nodeSelector\":{\"obsr.io.node-restriction.kubernetes.io/qa-control\":\"true\"}}}}}'"
        guest control sudo k3s kubectl -n kube-system rollout status \
            "deployment/$deployment" --timeout=120s
    done

    # Transfer the secure K3s join token over the authenticated SSH sessions;
    # it is never saved on the host or included in a process's arguments.
    guest control sudo cat /var/lib/rancher/k3s/server/node-token |
        guest build 'sudo install -m 0600 /dev/null /etc/rancher/k3s/join-token && sudo tee /etc/rancher/k3s/join-token >/dev/null'
    guest build sudo systemctl enable --now k3s.service
    await_node "$build_node"
    kube label "node/$build_node" obsr.io.node-restriction.kubernetes.io/build=true
    # Keep the admin credential file private and expose only the verified,
    # loopback-bound API endpoint. The serving certificate covers 127.0.0.1.
    guest control sudo cat /etc/rancher/k3s/k3s.yaml |
        sed "s#^\( *server: \)https://127\.0\.0\.1:6443\$#\1https://127.0.0.1:$api_port#" > kubeconfig
    grep -q "^ *server: https://127\\.0\\.0\\.1:$api_port\$" kubeconfig ||
        die 'unexpected K3s API endpoint in guest kubeconfig'
    cat > nodes.env <<EOF
CONTROL_NODE=$control_node
BUILD_NODE=$build_node
CONTROL_IP=$control_ip
BUILD_IP=$build_ip
STORAGE_IP=$storage_ip
K3S_VERSION=$k3s_version
SCRATCH_MODE=$scratch_mode
EOF
    mv -- kubeconfig nodes.env "$work/"
    printf 'KUBECONFIG=%q\nNode metadata: %s/nodes.env\n' "$work/kubeconfig" "$work"
)

destroy() {
    [[ -d $vm && ! -L $vm ]] || return 0
    # PID files alone are unsafe after a crash/PID reuse. Match a per-guest UUID
    # and pin the process with a pidfd before signaling it.
    python3 - "$vm" <<'PY' || return 1
import os
from pathlib import Path
import select
import signal
import sys

directory = Path(sys.argv[1])
for role in ("build", "control"):
    try:
        pid = int((directory / (role + ".pid")).read_text())
        uuid = (directory / (role + ".uuid")).read_bytes().strip()
        fd = os.pidfd_open(pid)
    except (FileNotFoundError, ProcessLookupError):
        continue
    try:
        try:
            argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            if not any(arg == b"-uuid" and next_arg == uuid for arg, next_arg in zip(argv, argv[1:])):
                continue
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            poll = select.poll()
            poll.register(fd, select.POLLIN)
            if not poll.poll(5000):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
                if not poll.poll(2000):
                    raise RuntimeError(f"QEMU {role} did not exit")
        except (FileNotFoundError, ProcessLookupError):
            pass
    finally:
        os.close(fd)
PY
    rm -f -- "$work/kubeconfig" "$work/nodes.env"
    rm -r -- "$vm"
}

finish_up() {
    local status=$?
    if (( status != 0 )); then
        printf 'VM provisioning failed (status %s); destroying disposable VM state\n' "$status" >&2
        destroy || printf 'VM cleanup failed; use vm.sh down with the same WORK\n' >&2
    fi
}

case $action in
    up|down)
        [[ $# == 0 || ($action == up && $# == 1 && ($1 == userns || $1 == kata)) ]] || usage
        exec 9<"$work"
        flock -w 30 9 || die 'another VM lifecycle command owns WORK'
        if [[ $action == down ]]; then
            destroy
        else
            for file in "$vm" "$work/kubeconfig" "$work/nodes.env"; do
                [[ ! -e $file && ! -L $file ]] || die 'WORK already contains VM state; use a new WORK'
            done
            trap finish_up EXIT
            trap 'exit 130' INT
            trap 'exit 143' TERM
            timeout --kill-after=15s 20m "$BASH" "$here/vm.sh" _provision "$work" "${1:-userns}"
        fi
        ;;
    _provision)
        [[ $# == 1 && -e /proc/$$/fd/9 ]] || usage
        bring_up "$1"
        ;;
    ssh)
        [[ $# -ge 1 ]] || usage
        guest "$@"
        ;;
    put)
        [[ $# == 3 ]] || usage
        put "$@"
        ;;
    broker)
        [[ $# == 0 && ! -e $vm/broker.sock && ! -L $vm/broker.sock ]] || usage
        ssh_options control
        cd -- "$vm"
        exec ssh "${options[@]}" -p "$port" -o ExitOnForwardFailure=yes \
            -o StreamLocalBindMask=0177 -N -L "broker.sock:$build_ip:9443" ubuntu@127.0.0.1
        ;;
    tunnel)
        [[ $# == 2 ]] || usage
        for port in "$@"; do
            [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || die 'invalid tunnel port'
        done
        ssh_options control
        cd -- "$vm"
        exec ssh "${options[@]}" -p "$port" -o ExitOnForwardFailure=yes -N \
            -L "127.0.0.1:$1:127.0.0.1:$2" ubuntu@127.0.0.1
        ;;
    *) usage ;;
esac
