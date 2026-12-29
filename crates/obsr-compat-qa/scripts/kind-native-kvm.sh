#!/usr/bin/env bash
# Shared preflight for disposable native KVM Kind lanes. Do not run QEMU
# or open the devices on a node that has not passed cluster ownership checks.

# This script expands inside the target node, not on the probe runner.
# shellcheck disable=SC2016
kind_kvm_probe='
    test "$(stat -fc %T /sys/fs/cgroup)" = cgroup2fs
    test -n "$(cat /sys/fs/cgroup/cgroup.controllers)"
    for device in /dev/kvm /dev/vhost-vsock; do
        test -c "$device"
        (exec 3<>"$device")
    done
'

kind_kvm_host() {
    if ! sh -ec "$kind_kvm_probe"; then
        echo 'Native KVM QA requires cgroup v2 and openable /dev/kvm and /dev/vhost-vsock.' >&2
        return 1
    fi
}

kind_kvm_nodes() {
    local engine=$1 node
    shift
    for node in "$@"; do
        if ! "$engine" exec "$node" sh -ec "$kind_kvm_probe"; then
            printf 'Kind node %s cannot use cgroup v2, KVM or vhost-vsock.\n' "$node" >&2
            return 1
        fi
    done
}
