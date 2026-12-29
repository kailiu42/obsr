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
# Let the public read model observe the live grant even for short recipes.
sleep 5
case $scenario in
    control) ;;
    oom)
        [[ $memory =~ ^[0-9]+$ && $memory -ge 402653184 && $memory -le 1073741824 ]]
        # memory.oom.group can kill rpmbuild and this shell together. The
        # successful larger-grant control must finish this exact workload.
        echo 'sizing-probe: touching 448 MiB'
        ./probe memory
        echo 'sizing-probe: touched 448 MiB'
        ;;
    disk)
        stat -f -c 'sizing-probe: disk backing %T' .
        echo 'sizing-probe: disk ready'
        # The driver samples the real sparse KVM backing disk during this window.
        sleep 20
        payload=obsr-sizing-allocation
        trap 'rm -f -- "$payload"' EXIT
        fallocate -l 1700M -- "$payload"
        blocks=$(stat -c %b -- "$payload")
        ((blocks * 512 >= 1700 * 1024 * 1024))
        echo "sizing-probe: allocated $((blocks * 512)) bytes"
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
