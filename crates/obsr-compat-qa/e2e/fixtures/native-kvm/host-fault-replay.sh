#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=/dev/null
source "$here/../../native-kvm.sh"

scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
target=obsr-qa-kvm-test/standard/qa-kvm-host
export wait_seconds=3

# Replay the independent receipt and public API response at the shell driver
# boundary. Some packages have already published a later successful result.
command_build() {
    [[ $1 == "$target" && $2 == rebuild ]] || die 'unexpected rebuild target'
    jq -n --arg target "$target" --arg outcome "$attempt_outcome" --argjson requeues "$requeues" '
        {target: $target, requeues: $requeues, result: {
            id: {job_id: 42, attempt: 1, lease_id: 5}, outcome: $outcome,
            boot_failure: null, sequence: 3
        }}
    ' >"$work/incoming/host-fault-attempt.json"
    printf '<status code="ok"/>\n'
}

result() {
    [[ $1 == "$target" ]] || die 'unexpected result target'
    printf '<resultlist><result><status package="qa-kvm-host" code="%s"/></result></resultlist>\n' \
        "$public_status"
}

for public_status in scheduled succeeded; do
    work="$scratch/$public_status"
    mkdir -p -- "$work"/{http,incoming}
    attempt_outcome=badhost requeues=1 pool_case host_fault "$target" badhost
    cmp "$work/incoming/host-fault-attempt.json" "$work/http/host_fault-first-attempt.json"
    grep -Fq "code=\"$public_status\"" "$work/http/host_fault-result.xml"
done

for invalid in failed not-requeued; do
    work="$scratch/$invalid"
    mkdir -p -- "$work"/{http,incoming}
    attempt_outcome=badhost requeues=1
    case $invalid in
        failed) attempt_outcome=failed ;;
        not-requeued) requeues=0 ;;
    esac
    if (pool_case host_fault "$target" badhost) 2>"$work/error.txt"; then
        die "accepted invalid first attempt: $invalid"
    fi
    grep -Fq 'invalid first-attempt badhost/requeue receipt' "$work/error.txt"
    [[ ! -e $work/http/host_fault-first-attempt.json ]]
done
