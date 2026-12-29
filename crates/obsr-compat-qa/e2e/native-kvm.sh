#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd -- "$here/../../.." && pwd)
fixtures=$here/fixtures/native-kvm
cd "$repo"

die() { printf '%s\n' "$*" >&2; exit 1; }

usage() {
    cat <<'EOF'
native-kvm.sh protocol [REPORT_ROOT]
native-kvm.sh release WORK DIR TAG COMMIT
native-kvm.sh recipe PACKAGE {normal|hold|tracked}
native-kvm.sh kernel-rpm OUT KERNEL {INITRD|-}
native-kvm.sh pool rotate WORK ORIGIN A_TARGET B_TARGET RPM_A RPM_B
native-kvm.sh pool case WORK LABEL TARGET OUTCOME [ORIGIN RPM]
native-kvm.sh pool xml WORK ORIGIN INSTALL_ONLY_TARGET TRACKED_TARGET MISSING_TARGET
native-kvm.sh pool artifact WORK LABEL TARGET INSTALL_IMAGE_ID GUEST_RELEASE
native-kvm.sh pool verify WORK

ORIGIN = project/repository; TARGET = project/repository/package.
The release and pool workflow covers only x86_64.
Budget cases use budget_{input,memory,disk,output,files}_{within,over}.
Use succeeded for within, failed for over, and scheduled for budget_memory_over.
See e2e/README.md for the isolated pool, authorization and evidence requirements.
EOF
}

verify_release() {
    (( $# == 4 )) || die 'release requires WORK DIR TAG COMMIT'
    local work dir tag=$3 commit=$4 version repo bundle att_dir asset
    work=$(cd -- "$1" && pwd)
    dir=$(cd -- "$2" && pwd)
    [[ $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] ||
        die "TAG must be vX.Y.Z, got: $tag"
    version=${tag#v}
    [[ $commit =~ ^[0-9a-f]{40}$ ]] ||
        die "COMMIT must be a 40-char lowercase SHA, got: $commit"
    [[ -f ${OBSR_QA_KVM_TRUSTED_ROOT:-} ]] ||
        die 'set OBSR_QA_KVM_TRUSTED_ROOT to a pre-provisioned Sigstore trusted_root.jsonl file'
    repo=${OBSR_QA_KVM_RELEASE_REPO:-kailiu42/obsr}
    bundle=${OBSR_QA_KVM_RELEASE_BUNDLE:-$dir/obsr-$version.sigstore.json}
    [[ -f $bundle ]] || die "missing Sigstore bundle: $bundle"
    command -v gh >/dev/null || die 'gh CLI is required for offline provenance verification'

    att_dir="$work/release"
    mkdir -p -- "$att_dir"
    local -a assets=(SHA256SUMS)
    local name
    for name in obsr-native-runner obsr-osc obsr-worker; do
        assets+=("$name-$version-x86_64.tar.gz")
    done
    for asset in "${assets[@]}"; do
        [[ -f "$dir/$asset" ]] || die "missing release asset: $dir/$asset"
        gh attestation verify "$dir/$asset" \
            --bundle "$bundle" \
            --custom-trusted-root "$OBSR_QA_KVM_TRUSTED_ROOT" \
            --repo "$repo" \
            --source-ref "refs/tags/$tag" \
            --source-digest "$commit" \
            --signer-workflow "$repo/.github/workflows/release.yml" \
            --signer-digest "$commit" \
            --deny-self-hosted-runners \
            --predicate-type https://slsa.dev/provenance/v1 \
            --format json >"$att_dir/$asset.json"
    done

    OBSR_QA_KVM_RELEASE_DIR="$dir" \
    OBSR_QA_KVM_RELEASE_VERSION="$version" \
    OBSR_QA_KVM_RELEASE_TAG="$tag" \
    OBSR_QA_KVM_RELEASE_COMMIT="$commit" \
    OBSR_QA_KVM_RELEASE_REPO="$repo" \
    OBSR_QA_KVM_RELEASE_ATTESTATIONS="$att_dir" \
    OBSR_QA_KVM_RELEASE_OUT="$work/release.json" \
        cargo test --locked -p obsr-compat-qa --test e2e_native_kvm live_release_set -- --ignored --nocapture
}

recipe() {
    (( $# == 2 )) || die 'recipe requires a package and a recipe kind'
    [[ $1 =~ ^qa-kvm-[a-z0-9-]+$ ]] || die 'recipe package must start with qa-kvm-'
    local hold=0 tracked=
    case $2 in
        normal) ;;
        hold) hold=180 ;;
        tracked) tracked='BuildRequires: kernel-obs-build' ;;
        *) die "unknown recipe kind: $2" ;;
    esac
    sed -e "s/@NAME@/$1/" -e "s/@TRACKED@/$tracked/" -e "s/@HOLD@/$hold/" \
        "$fixtures/boot-identity.spec"
}

kernel_rpm() (
    (( $# == 3 )) || die 'kernel-rpm requires OUT KERNEL INITRD (or - for the missing member case)'
    local out kernel=$2 initrd=$3 top arch
    arch=$(uname -m)
    [[ $arch == x86_64 || $arch == aarch64 ]] || die "unsupported native architecture: $arch"
    out=$(realpath -- "$1")
    [[ -d $out ]] || die 'OUT must be an existing directory'
    local -a args=()
    top=$(mktemp -d)
    trap 'rm -rf -- "$top"' EXIT
    mkdir -- "$top/SOURCES"
    cp -- "$kernel" "$top/SOURCES/kernel"
    if [[ $initrd == - ]]; then
        args+=(--define 'qa_bad_package 1')
    else
        cp -- "$initrd" "$top/SOURCES/initrd"
    fi
    rpmbuild -bb --target "$arch" --define "_topdir $top" "${args[@]}" "$fixtures/kernel-obs-build.spec"
    local file="$top/RPMS/$arch/kernel-obs-build-1-1.$arch.rpm"
    [[ ! -e "$out/${file##*/}" ]] || die 'refusing to replace an existing locked RPM'
    mv -- "$file" "$out/"
)

check_origin() {
    [[ $1 =~ ^obsr-qa-kvm-[a-zA-Z0-9:_-]+/[a-zA-Z0-9_.-]+$ ]] &&
        [[ ${1#*/} != . && ${1#*/} != .. ]] || die "invalid dedicated origin: $1"
}

check_target() {
    check_origin "${1%/*}"
    [[ ${1##*/} =~ ^qa-kvm-[a-z0-9-]+$ ]] || die "invalid dedicated package: $1"
}

api() { timeout 300 "$osc" -A "$OBSR_QA_KVM_API" api "$@"; }

build_path() { printf '/build/%s/%s/%s' "${1%/*}" "$arch" "${1##*/}"; }

result() {
    local origin=${1%/*}
    api "/build/${origin%/*}/_result?repository=${origin#*/}&arch=$arch&package=${1##*/}"
}

result_code() {
    local origin=${1%/*}
    xmllint --xpath "string(/resultlist/result[@project='${origin%/*}'][@repository='${origin#*/}'][@arch='$arch']/status[@package='${1##*/}']/@code)" "$2"
}

status() {
    local xml
    xml=$(result "$1") || return
    result_code "$1" - <<<"$xml"
}

command_build() {
    local origin=${1%/*}
    api -X POST "/build/${origin%/*}?cmd=$2&repository=${origin#*/}&arch=$arch&package=${1##*/}"
}

wait_status() {
    local deadline=$((SECONDS + wait_seconds)) current=
    while (( SECONDS < deadline )); do
        current=$(status "$1")
        case $current in
            "$2") return ;;
            succeeded|failed|unresolvable|broken|disabled|excluded)
                die "$1: expected $2, got terminal status $current" ;;
        esac
        sleep 2
    done
    die "$1: waiting for $2 timed out (last status: $current)"
}

wait_release() {
    local target=$1 release=$2 deadline=$((SECONDS + wait_seconds)) current
    while (( SECONDS < deadline )); do
        if api "$(build_path "$target")/_log?nostream=1" >"$work/http/rotation-a-inflight.log" 2>/dev/null &&
            grep -Fxq "qa-native-kvm: package=${target##*/} release=$release" "$work/http/rotation-a-inflight.log"; then
            [[ $(status "$target") == building ]] || die "$target: A finished before the rotation"
            return
        fi
        current=$(status "$target")
        case $current in
            succeeded|failed|broken|unresolvable) die "$target did not emit the locked release before finishing ($current)" ;;
        esac
        sleep 2
    done
    die "$target: waiting for the recipe's in-flight marker timed out"
}

job_history() {
    api "/build/${1%/*}/$arch/_jobhistory?package=${1##*/}"
}

snapshot() {
    local target=$1 label=$2 base result_file="$work/http/$2-result.xml"
    result "$target" >"$result_file"
    job_history "$target" >"$work/http/$label-history.xml"
    if [[ $label == budget_memory_over ]]; then
        # This captures public status, not proof the dispatcher evaluated the job.
        [[ $(result_code "$target" "$result_file") == scheduled ]] ||
            die "$target: expected scheduled in the captured result"
        return
    fi
    base=$(build_path "$target")
    api "$base" >"$work/http/$label-binaries.xml"
    api "$base/_log?nostream=1" >"$work/http/$label.log"
}

upload_locked() {
    local origin=$1 rpm=$2 label=$3 sha actual filename descriptor
    filename=${rpm##*/}
    [[ $filename =~ ^kernel-obs-build-[a-zA-Z0-9_.+~^-]+\.$arch\.rpm$ ]] ||
        die "invalid kernel fixture filename: $filename"
    sha=$(jq -er --arg label "$label" '.[$label].rpm.sha256 | select(test("^[a-f0-9]{64}$"))' "$work/expected.json")
    descriptor=$(jq -er --arg label "$label" '.[$label].rpm.repository' "$work/expected.json")
    [[ $origin == "$descriptor" ]] || die "$label: origin differs from the lock"
    actual=$(sha256sum -- "$rpm")
    [[ ${actual%% *} == "$sha" ]] || die "$label: local RPM differs from the lock"
    local path="/build/$origin/$arch/_repository/$filename"
    api -X PUT -f "$rpm" "$path" >"$work/http/$label-import.xml"
    # Work with the bytes exposed by this repository, not just a PUT success.
    actual=$(api "$path" | sha256sum)
    [[ ${actual%% *} == "$sha" ]] || die "$label: repository did not serve the locked RPM"
    printf '%s  %s\n' "$sha" "$filename" >"$work/http/$label-repository.sha256"
}

rotate() {
    (( $# == 5 )) || die 'rotate requires ORIGIN A_TARGET B_TARGET RPM_A RPM_B'
    local origin=$1 a=$2 b=$3 rpm_a=$4 rpm_b=$5 header_a header_b release
    check_origin "$origin"
    check_target "$a"
    check_target "$b"
    [[ $a != "$b" && ${rpm_a##*/} == "${rpm_b##*/}" ]] ||
        die 'rotation requires different packages and the same RPM filename'
    header_a=$(rpm -qp --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}' "$rpm_a")
    header_b=$(rpm -qp --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}' "$rpm_b")
    [[ $header_a == "$header_b" && $header_a == kernel-obs-build-*."$arch" ]] ||
        die 'rotation inputs must be the same kernel-obs-build NEVRA on this architecture'
    jq -e --arg nevra "$header_a" '
        .project_a.rpm.nevra == $nevra and .project_b.rpm.nevra == $nevra
        and .project_a.rpm.sha256 != .project_b.rpm.sha256
    ' "$work/expected.json" >/dev/null || die 'rotation lock must identify both distinct RPMs'
    release=$(jq -er '.project_a.guest_release | select(length > 0)' "$work/expected.json")
    upload_locked "$origin" "$rpm_a" project_a
    command_build "$a" rebuild >"$work/http/project_a-rebuild.xml"
    wait_release "$a" "$release"
    upload_locked "$origin" "$rpm_b" project_b
    [[ $(status "$a") == building ]] || die 'A stopped building before B was submitted'
    command_build "$b" rebuild >"$work/http/project_b-rebuild.xml"
    result "$a" >"$work/http/rotation-a-after-b-submit.xml"
    [[ $(xmllint --xpath "string(/resultlist/result[@arch='$arch']/status[@package='${a##*/}']/@code)" \
        "$work/http/rotation-a-after-b-submit.xml") == building ]] ||
        die 'rotation did not overlap A and B submission'
    wait_status "$b" succeeded
    wait_status "$a" succeeded
    snapshot "$a" project_a
    snapshot "$b" project_b
    grep -Fxq "qa-native-kvm: package=${a##*/} release=$release" "$work/http/project_a.log"
    grep -Fxq "qa-native-kvm-held: package=${a##*/} release=$release" "$work/http/project_a.log"
    release=$(jq -er '.project_b.guest_release | select(length > 0)' "$work/expected.json")
    grep -Fxq "qa-native-kvm: package=${b##*/} release=$release" "$work/http/project_b.log"
}

record_budget_target() {
    local label=$1 target=$2 record history
    [[ ! -e $work/http/$label-target.txt ]] || die "$label already has a target in WORK"
    for record in "$work/http"/budget_*-target.txt; do
        [[ -f $record ]] || continue
        [[ $(<"$record") != "$target" ]] || die "$target was already used for a budget case"
    done
    history=$(job_history "$target")
    [[ $(xmllint --xpath 'count(/jobhistlist[not(*)])' - <<<"$history") == 1 ]] ||
        die "$target: expected empty job history before running a budget case"
    (set -o noclobber; printf '%s\n' "$target" >"$work/http/$label-target.txt")
}

pool_case() {
    (( $# == 3 || $# == 5 )) || die 'case requires LABEL TARGET OUTCOME [ORIGIN RPM]'
    local label=$1 target=$2 outcome=$3 required=
    shift 3
    check_target "$target"
    case $label in
        bad_package|missing_vsock|incomplete_handshake|early_exit)
            [[ $# == 2 && $outcome == failed ]] || die "$label requires its locked RPM and a Failed outcome"
            check_origin "$1"
            upload_locked "$1" "$2" "$label"
            ;;
        budget_input_within|budget_memory_within|budget_disk_within|budget_output_within|budget_files_within)
            required=succeeded ;;
        budget_input_over|budget_disk_over|budget_output_over|budget_files_over)
            required=failed ;;
        budget_memory_over)
            required=scheduled ;;
        fallback|pinned|recovery_bad_package|recovery_missing_vsock|recovery_incomplete_handshake|recovery_early_exit|host_fault|recipe_failure|oom|cancel)
            (( $# == 0 )) || die "$label does not upload a candidate"
            ;;
        *) die "unknown pool case: $label" ;;
    esac
    if [[ -n $required ]]; then
        [[ $# == 0 && $outcome == "$required" ]] || die "$label requires $required without an RPM upload"
        record_budget_target "$label" "$target"
    else
        case $outcome in succeeded|failed|broken|unresolvable|disabled|excluded) ;; *) die "invalid outcome: $outcome" ;; esac
    fi
    command_build "$target" rebuild >"$work/http/$label-rebuild.xml"
    if [[ $label == cancel ]]; then
        wait_status "$target" building
        command_build "$target" abortbuild >"$work/http/$label-abort.xml"
    fi
    wait_status "$target" "$outcome"
    snapshot "$target" "$label"
}

pool_xml() {
    (( $# == 4 )) || die 'xml requires ORIGIN INSTALL_ONLY_TARGET TRACKED_TARGET MISSING_TARGET'
    local origin=$1
    check_origin "$origin"
    shift
    local name target
    for name in install-only tracked missing; do
        target=$1
        shift
        check_target "$target"
        api "$(build_path "$target")/_buildinfo" >"$work/http/$name-buildinfo.xml"
    done
    wait_status "$target" unresolvable
    result "$target" >"$work/http/missing-result.xml"
    api "$(build_path "$target")/_history" >"$work/http/missing-history.xml"
    OBSR_QA_KVM_XML_DIR="$work/http" OBSR_QA_KVM_ARCH="$arch" OBSR_QA_KVM_ORIGIN="$origin" \
        cargo test --locked -p obsr-compat-qa --test e2e_native_kvm live_buildinfo -- --ignored --nocapture
}

pool_artifact() {
    (( $# == 4 )) || die 'artifact requires LABEL TARGET INSTALL_IMAGE_ID GUEST_RELEASE'
    local label=$1 target=$2 image=$3 release=$4 file listing dir package=${2##*/} image_arch
    [[ $label =~ ^[a-z][a-z0-9_-]*$ && $image =~ ^sha256:[a-f0-9]{64}$ && -n $release ]] ||
        die 'artifact requires a safe label, a local image ID, and the locked guest release'
    check_target "$target"
    [[ $(status "$target") == succeeded ]] || die "$target is not a successful build"
    image_arch=$(docker image inspect --format '{{.Architecture}}' "$image")
    [[ $image_arch == amd64 ]] ||
        die "installation image architecture $image_arch does not match $arch"
    dir="$work/http"
    listing="$dir/$label-install-binaries.xml"
    api "$(build_path "$target")" >"$listing"
    local binary="/binarylist/binary[starts-with(@filename,'$package-') and contains(@filename,'.noarch.rpm')]"
    [[ $(xmllint --xpath "count($binary)" "$listing") == 1 ]] ||
        die "$target must have exactly one probe RPM"
    file=$(xmllint --xpath "string($binary/@filename)" "$listing")
    [[ $file =~ ^[a-zA-Z0-9._+-]+\.noarch\.rpm$ ]] || die "invalid artifact filename: $file"
    api "$(build_path "$target")/$file" >"$dir/$file"
    (cd "$dir" && sha256sum -- "$file") >"$dir/$label-install.sha256"
    docker run --rm --network none --pull never --mount "type=bind,src=$dir/$file,dst=/probe.rpm,readonly" \
        "$image" sh -eu -c '
            test "$(rpm -qp --qf "%{NAME}" /probe.rpm)" = "$1"
            rpm -i /probe.rpm
            actual=$(cat "/usr/share/$1/kernel-release")
            printf "installed release=%s\n" "$actual"
            test "$actual" = "$2"
        ' sh "$package" "$release" >"$dir/$label-install.txt"
}

pool() {
    (( $# >= 2 )) || die 'pool requires a phase and existing WORK evidence directory'
    local phase=$1 work arch wait_seconds=${OBSR_QA_KVM_WAIT_SECONDS:-600}
    work=$(cd -- "$2" && pwd)
    shift 2
    if [[ $phase == verify ]]; then
        (( $# == 0 )) || die 'verify takes only WORK'
        local origin
        jq -e '.version == 2' "$work/expected.json" >/dev/null ||
            die 'WORK/expected.json must be a v2 lock (RFC-0009)'
        [[ -f "$work/release.json" ]] ||
            die 'WORK/release.json is missing; run native-kvm.sh release first'
        arch=$(jq -er '.arch' "$work/expected.json")
        [[ $arch == x86_64 ]] || die 'pool verification requires an x86_64 lock'
        origin=$(jq -er '.project_b.rpm.repository' "$work/expected.json")
        check_origin "$origin"
        OBSR_QA_KVM_EVIDENCE="$work" OBSR_QA_KVM_XML_DIR="$work/http" \
            OBSR_QA_KVM_ARCH="$arch" OBSR_QA_KVM_ORIGIN="$origin" \
            cargo test --locked -p obsr-compat-qa --test e2e_native_kvm \
                -- --ignored --nocapture live_buildinfo live_pool_evidence
        return
    fi
    [[ ${OBSR_QA_KVM_ISOLATED:-} == 1 && ${OBSR_QA_KVM_API:-} == https://* ]] ||
        die 'run only on an explicitly authorized disposable pool with an HTTPS OBSR_QA_KVM_API'
    local osc=${OBSR_QA_KVM_OSC:-}
    [[ $osc == /* && -f $osc && -x $osc ]] ||
        die 'set OBSR_QA_KVM_OSC to the absolute path of the executable obsr-osc file; build it with: cargo build --locked -p obsr-osc'
    arch=$(uname -m)
    [[ $arch == x86_64 ]] || die "pool requires an x86_64 worker host, got: $arch"
    [[ -c /dev/kvm && -c /dev/vhost-vsock ]] || die 'run on the native KVM worker host'
    [[ $wait_seconds =~ ^[1-9][0-9]{0,4}$ ]] || die 'invalid OBSR_QA_KVM_WAIT_SECONDS'
    jq -e --arg arch "$arch" '.version == 2 and .arch == $arch' "$work/expected.json" >/dev/null ||
        die 'WORK/expected.json must be a v2 lock for this architecture'
    mkdir -p "$work/http"
    case $phase in
        rotate) rotate "$@" ;;
        case) pool_case "$@" ;;
        xml) pool_xml "$@" ;;
        artifact) pool_artifact "$@" ;;
        *) die "unknown pool phase: $phase" ;;
    esac
}

case ${1:-} in
    protocol) shift; (( $# <= 1 )) || die 'protocol takes at most REPORT_ROOT'
        bash "$fixtures/protocol.sh" "${1:-$repo/target/compat/e2e/report/native-kvm}" ;;
    release) shift; verify_release "$@" ;;
    recipe) shift; recipe "$@" ;;
    kernel-rpm) shift; kernel_rpm "$@" ;;
    pool) shift; pool "$@" ;;
    -h|--help) usage ;;
    *) usage >&2; exit 2 ;;
esac
