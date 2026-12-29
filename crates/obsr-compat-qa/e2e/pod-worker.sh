#!/usr/bin/env bash
# shellcheck source-path=SCRIPTDIR
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
fixtures=$here/fixtures/pod-worker
vm=(bash "$fixtures/vm.sh")
tools=${OBSR_E2E_WORK:-$repo/target/compat/e2e}
report=${OBSR_QA_POD_REPORT:-$repo/target/compat/e2e-pod-worker/report}

die() { printf 'pod-worker e2e: %s\n' "$*" >&2; exit 1; }

login_fixture() (
    local action=$1 work=$2 api=$3 domain state scratch
    [[ -p /dev/stdout && -O $work && -f $work/mode && -f $work/kubeconfig ]] ||
        die 'fixture login requires the private runner workspace and piped stdout'
    [[ $api == https://api.qa-pod-worker.localhost:8443 ]] || die 'wrong fixture API'
    state=$work
    domain=qa-pod-worker.localhost
    scratch=$(mktemp -d "$work/private/login.XXXXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT
    # shellcheck source=/dev/null
    source "$work/private/credentials.env"
    # shellcheck source=../scripts/kind-login.sh
    source "$here/../scripts/kind-login.sh"
    case $action in
        admin-login) login admin "$OBSR_ADMIN_PASSWORD" "$state" "$domain" "$scratch" ;;
        writer-login) login alice "$OBSR_ALICE_PASSWORD" "$state" "$domain" "$scratch" ;;
        reader-login) login bob "$OBSR_BOB_PASSWORD" "$state" "$domain" "$scratch" ;;
    esac
)

scenario=pod-worker
scope=with_isolation_review
usage='usage: pod-worker.sh userns [--lifecycle-only | --scenario arch|debian|alpine] | kata PRIVATE_VM_WORK [--scenario arch|debian|alpine]'
case ${1:-} in
    admin-login|writer-login|reader-login)
        [[ $# == 3 ]] || die 'internal fixture login arguments'
        login_fixture "$@"
        exit
        ;;
    userns)
        if [[ $# == 2 && $2 == --lifecycle-only ]]; then
            scenario=pod-worker-lifecycle
            scope=lifecycle_only
        elif [[ $# == 3 && $2 == --scenario && ($3 == arch || $3 == debian || $3 == alpine) ]]; then
            scenario=$3
            scope=package_compatibility
        elif [[ $# != 1 ]]; then
            die "$usage"
        fi
        ;;
    kata)
        scenario=pod-worker-vm
        if [[ $# == 4 && $3 == --scenario && ($4 == arch || $4 == debian || $4 == alpine) ]]; then
            scenario=$4
            scope=package_compatibility
        elif [[ $# != 2 ]]; then
            die "$usage"
        fi
        ;;
    *) die "$usage" ;;
esac

mode=$1
: "${OBSR_QA_SCRATCH_CERTIFIED:?set the explicitly approved native scratch artifact directory}"
cd -- "$repo"
mkdir -p -- "$tools" "$report"
tools=$(realpath -- "$tools")
report=$(realpath -- "$report")
export OBSR_E2E_WORK=$tools PATH="$tools/bin:$PATH"
[[ -z $(find "$report" -mindepth 1 -maxdepth 1 -print -quit) ]] ||
    die 'report directory is not empty'
write_status() {
    printf '{"mode":"%s","scope":"%s","scenario":"%s","status":"%s"}\n' "$mode" "$scope" "$scenario" "$1" >"$report/run.json"
}
write_status not_completed
for service in api id build download; do
    getent ahostsv4 "$service.qa-pod-worker.localhost" |
        awk '$1 !~ /^127\./ {bad=1} END{exit (NR == 0 || bad)}' ||
        die "$service.qa-pod-worker.localhost must resolve to loopback"
done
if [[ $mode == userns ]]; then
    printf '{"mode":"kata","status":"human-optional","executed":false}\n' >"$report/kata.json"
    work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/obsr-pod-worker.XXXXXXXX")
else
    work=$(realpath -- "$2")
    [[ -O $work && -d $work/.obsr-pod-worker-vm && -s $work/kubeconfig && -s $work/nodes.env ]] ||
        die 'Kata requires a fresh private workspace provisioned by vm.sh'
    for output in private raw ca.crt commit mode deploy.env scratch.json; do
        [[ ! -e $work/$output && ! -L $work/$output ]] || die "Kata workspace already has $output"
    done
fi
mkdir -p -- "$work/private"
forward=
broker_forward=
cleanup() {
    local status=$1
    set +e
    if [[ -n $forward ]]; then
        kill "$forward" 2>/dev/null
        wait "$forward" 2>/dev/null
    fi
    if [[ -n $broker_forward ]]; then
        kill "$broker_forward" 2>/dev/null
        wait "$broker_forward" 2>/dev/null
    fi
    if [[ -s $work/raw/report.json ]]; then
        jq '{steps: [.steps[] | {id,status}]}' "$work/raw/report.json" >"$report/report.json" || status=1
    fi
    if [[ $scope == package_compatibility && -d $work/raw ]]; then
        # The Rust runner puts redacted distro artifacts here; its
        # credential-bearing work tree is the separate sibling private/ directory.
        cp -a -- "$work/raw" "$report/$scenario" || status=1
    fi
    for name in pod.rpm.build pod.arch.build pod.debian.build pod.alpine.build \
        pod.rpm.install pod.arch.install pod.debian.install pod.alpine.install \
        pod.oom pod.disk pod.restart pod.cancel pod.isolation; do
        if [[ -s $work/raw/$name.json ]]; then
            cp -- "$work/raw/$name.json" "$report/" || status=1
        fi
    done
    if "${vm[@]}" down "$work"; then
        # vm.sh tracks and verifies the processes it owns before releasing them.
        if [[ $mode == userns ]]; then
            rm -rf -- "$work"
        else
            rm -rf -- "$work/private" "$work/raw"
            rm -f -- "$work/ca.crt" "$work/commit" "$work/mode" "$work/deploy.env" "$work/scratch.json"
        fi
    else
        printf 'Could not confirm disposal of the private VM workspace.\n' >&2
        status=1
    fi
    local result=failed
    if (( status == 0 )); then result=passed; fi
    write_status "$result"
    exit "$status"
}
trap 'cleanup "$?"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

export OBSR_QA_POD_SCOPE="$report/pod-scope.json"
git rev-parse HEAD >"$work/commit"
cp -- "$work/commit" "$report/commit.txt"
printf '%s\n' "$mode" >"$work/mode"
[[ -x $tools/bin/kubectl && -x $tools/bin/helm ]] || bash "$here/env.sh" tools
cargo build --locked -p obsr-compat-qa -p obsr-osc
cargo build --locked -p obsr-solv --example arch-solv
if [[ $mode == userns ]]; then
    "${vm[@]}" up "$work" userns
fi
bash "$fixtures/deploy.sh" "$work" "$mode"
# shellcheck source=/dev/null
source "$work/deploy.env"
[[ $API_URL == https://api.qa-pod-worker.localhost:8443 ]] || die 'unexpected fixture API endpoint'
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}.qa-pod-worker.localhost,127.0.0.1"
export no_proxy="${no_proxy:+$no_proxy,}.qa-pod-worker.localhost,127.0.0.1"
kubectl --kubeconfig "$work/kubeconfig" -n kube-system port-forward \
    --address 127.0.0.1 service/rke2-traefik 8443:8443 >"$work/private/port-forward.log" 2>&1 &
forward=$!
"${vm[@]}" broker "$work" >"$work/private/broker-forward.log" 2>&1 &
broker_forward=$!
for ((attempt = 0; attempt < 20; attempt++)); do
    if [[ -S $work/.obsr-pod-worker-vm/broker.sock ]]; then break; fi
    sleep 1
done
(( attempt < 20 )) || die 'private scratch broker tunnel did not start'

issuer=${ISSUER_URL%/}
curl --disable -fsS --max-time 5 --retry 30 --retry-all-errors --retry-max-time 60 \
    --noproxy '*' --cacert "$CA_FILE" "$issuer/.well-known/openid-configuration" |
    jq -e --arg issuer "$issuer" '.issuer == $issuer' >/dev/null

OBSR_QA_POD_WORK=$work target/debug/obsr-compat-qa --root "$here/.." --report-dir "$work/raw" \
    e2e run --scenario "$scenario" --api "$API_URL" \
    --download-url "$DOWNLOAD_URL" --token-url "$issuer/protocol/openid-connect/token" \
    --secret-file "$work/private/client-secret" --ca "$CA_FILE" \
    --cache "$tools/cache" --osc "$repo/target/debug/osc"
