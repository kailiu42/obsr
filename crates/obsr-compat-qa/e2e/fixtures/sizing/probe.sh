#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
scenario=$1 makefile=$2
shift 2
jobs=
while (($#)); do
    case $1 in
        -j) jobs=$2; shift ;;
        -j[0-9]*) jobs=${1#-j} ;;
    esac
    shift
done
[[ $jobs =~ ^[1-9][0-9]*$ ]]
group=$(awk -F: '$1 == 0 {print $3}' /proc/self/cgroup)
cg=/sys/fs/cgroup$group
if [[ ! -r $cg/memory.max ]]; then
    cg=/sys/fs/cgroup
fi
memory=$(<"$cg/memory.max")
read -r quota period <"$cg/cpu.max"
echo "sizing-probe: jobs=$jobs memory=$memory cpu=$quota/$period page=$(getconf PAGESIZE)"
case $scenario in
    control) ;;
    oom)
        # Hold the charged working set long enough to be sampled; on OOM
        # leave the build shell alive for one memory.events sample.
        [[ $memory =~ ^[0-9]+$ && $memory -ge 402653184 && $memory -le 1073741824 ]]
        ./probe memory || { rc=$?; sleep 3; exit "$rc"; }
        ;;
    disk)
        volume=/tmp/obsr-sizing-volume
        mkdir -m 0755 -- "$volume"
        trap 'rm -f "$volume"/obsr-sizing-{ballast,payload} /tmp/obsr-sizing-disk-{ready,first,next}' EXIT
        touch /tmp/obsr-sizing-disk-ready
        echo 'sizing-probe: disk ready'
        for ((i=0; i<90; i++)); do
            [[ ! -f /tmp/obsr-sizing-disk-first && ! -f /tmp/obsr-sizing-disk-next ]] || break
            sleep 1
        done
        [[ -f /tmp/obsr-sizing-disk-first || -f /tmp/obsr-sizing-disk-next ]]
        type=$(stat -f -c %T "$volume")
        size=$(df -B1 --output=size "$volume" | tail -1)
        echo "sizing-probe: disk backing $type $size"
        [[ $type == tmpfs && $size -eq 67108864 ]]
        if [[ -f /tmp/obsr-sizing-disk-first ]]; then
            # This file is inside the scanned RPM build root (not the tmpfs).
            # Keep it present across a 30-second disk sampling interval.
            dd if=/dev/zero of=./obsr-sizing-sample bs=1M count=64 status=none
            ./probe disk "$volume/obsr-sizing-ballast"
            # A real ENOSPC must be observed by both the fixture and the worker.
            rc=0
            ./probe disk "$volume/obsr-sizing-payload" || rc=$?
            [[ $rc == 28 ]]
            sleep 32
            exit 1
        fi
        ./probe disk "$volume/obsr-sizing-payload"
        ;;
    race)
        if ((jobs > 1)); then
            export SIZING_PARALLEL=1
        fi
        make -f "$makefile" "-j$jobs"
        ;;
    compile)
        printf '%s\n' '#error SIZING_EXPECTED_COMPILER_ERROR' > broken.c
        cc -c broken.c
        ;;
    *) exit 2 ;;
esac
