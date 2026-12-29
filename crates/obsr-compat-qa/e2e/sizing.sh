#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
work=$(realpath -m -- "${OBSR_E2E_WORK:-$repo/target/compat/e2e}")
export OBSR_E2E_WORK=$work
domain=${OBSR_DEV_DOMAIN:-obsr.localhost}
api=https://api.$domain:8443
state=$repo/deploy/kind/.state

case ${1:-} in
    run) ;;
    *) printf 'Usage: %s run\n' "$0" >&2; exit 2 ;;
esac
[[ ${OBSR_E2E_KVM_BOOT_RPM:-} == /* && -s $OBSR_E2E_KVM_BOOT_RPM &&
   ${OBSR_E2E_KVM_BOOT_SHA256:-} =~ ^[a-f0-9]{64}$ ]] || {
    printf '%s\n' 'Native sizing requires OBSR_E2E_KVM_BOOT_RPM and OBSR_E2E_KVM_BOOT_SHA256.' >&2
    exit 1
}
cd -- "$repo"
export PATH="$work/bin:$PATH"
export OBSR_E2E_SIZING=1

env_script=(bash "$here/env.sh")
protocol=(bash "$here/sizing-protocol.sh")
if [[ ${OBSR_E2E_SIZING_PREBUILT:-0} != 1 ]]; then
    "${env_script[@]}" tools
    cargo build --locked -p obsr-compat-qa -p obsr-osc
    "${env_script[@]}" images
fi
mkdir -p "$work/report"
"${protocol[@]}" prepare
git rev-parse HEAD > "$work/report/commit.txt"
engine=${KIND_EXPERIMENTAL_PROVIDER:-docker}
"$engine" image inspect --format '{{.RepoTags}} {{.Id}}' \
    obsr-{admin,backend,api,publisher,worker}:smoke > "$work/report/images.txt"

run=("$repo/target/debug/obsr-compat-qa" --root "$here/.." e2e run --scenario sizing
    --api "$api" --download-url "https://download.$domain:8443/repositories"
    --token-url "https://id.$domain:8443/realms/obsr/protocol/openid-connect/token"
    --secret-file "$work/private/client-secret" --ca "$state/ca.crt"
    --cache "$work/cache" --osc "$repo/target/debug/osc")

# The two clusters use the same fixed ports. Collect and release the current
# cluster before starting the isolated legacy schema and control plane.
current() (
    # shellcheck disable=SC2329 # Invoked by the EXIT trap.
    cleanup() {
        local rc=$1
        "${env_script[@]}" collect || rc=1
        "${env_script[@]}" down || rc=1
        exit "$rc"
    }
    trap 'cleanup "$?"' EXIT
    "${env_script[@]}" up || exit "$?"
    "${env_script[@]}" deploy || exit "$?"
    "${run[0]}" --report-dir "$work/report" "${run[@]:1}"
)
status=0
current || status=$?
legacy_report=$(mktemp -d "$work/legacy-report.XXXXXXXX")
"${protocol[@]}" switch old-dispatcher \
    "${run[0]}" --report-dir "$legacy_report" "${run[@]:1}" || status=$?
mv -- "$legacy_report" "$work/report/"
exit "$status"
