#!/usr/bin/env bash
# Passive snapshot only; run in the disposable node's host mount namespace.
set -euo pipefail
export LC_ALL=C

if [[ $# != 1 && $# != 3 ]] || [[ ! ${1:-} =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.+-]*$ ]]; then
    printf 'Usage: bash storage-observe.sh VG [reservationID podUID]\n' >&2
    exit 2
fi
vg=$1
id=${2:-}
pod=${3:-}
if [[ $# == 3 ]] && { [[ ! $id =~ ^[0-9a-f]{32}$ ]] || [[ ! $pod =~ ^[0-9a-f-]{36}$ ]]; }; then
    printf 'Invalid reservation ID or Pod UID\n' >&2
    exit 2
fi

date -u
printf '\nDedicated VG capacity:\n'
vgs --units b --nosuffix -o vg_name,vg_uuid,vg_extent_size,vg_free -- "$vg"
printf '\nScratch LVs (name, UUID, size, major, minor, attributes):\n'
lvs --noheadings --units b --nosuffix -o lv_name,lv_uuid,lv_size,lv_kernel_major,lv_kernel_minor,lv_attr \
    -- "$vg" | awk -v id="$id" '$1 ~ /^obsr_[0-9a-f]+_[dia]$/ && (id == "" || index($1, "obsr_" id "_") == 1)'
printf '\nBounded mappings and open counts:\n'
dmsetup info -c --noheadings --separator ' ' -o name,major,minor,open,uuid |
    awk -v id="$id" '$1 ~ /^obsr_[0-9a-f]+_[dia]$/ && (id == "" || index($1, "obsr_" id "_") == 1)'
printf '\nMatching CSI, scratch or Pod mounts in the host view:\n'
findmnt --kernel --list --noheadings -o TARGET,SOURCE,FSTYPE |
    awk -v id="$id" -v pod="$pod" '(id && index($0, "obsr_" id "_")) ||
         (pod && index($1, "/var/lib/kubelet/pods/" pod "/") == 1) ||
         (!id && ($0 ~ /obsr_[0-9a-f]+_[dia]/ || $1 ~ /scratch\.obsr\.build/))'
if [[ -n $pod ]]; then
    printf '\nPod CSI volume entries (a path can outlive its mount):\n'
    for volume in "/var/lib/kubelet/pods/$pod/volumes/kubernetes.io~csi/"*; do
        [[ ! -e $volume ]] || printf '%s\n' "$volume"
    done
fi
