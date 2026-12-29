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
native-kvm.sh initrd-inventory WORK RPM SOURCE_URL
native-kvm.sh recipe PACKAGE {normal|hold|tracked}
native-kvm.sh kernel-rpm OUT KERNEL {INITRD|-}
native-kvm.sh pool rotate WORK ORIGIN A_TARGET B_TARGET RPM_A RPM_B
native-kvm.sh pool case WORK LABEL TARGET OUTCOME [ORIGIN RPM]
native-kvm.sh pool xml WORK ORIGIN INSTALL_ONLY TRACKED MISSING_KERNEL LEAP BOOTSTRAP MISSING_AGENT
native-kvm.sh pool artifact WORK LABEL TARGET INSTALL_IMAGE_ID GUEST_RELEASE
native-kvm.sh pool verify WORK
native-kvm.sh project-boot contract WORK
native-kvm.sh project-boot capture WORK LABEL TARGET
native-kvm.sh project-boot verify WORK

ORIGIN = project/repository; TARGET = project/repository/package.
Release verification checks both architectures. Use a separate native WORK
per architecture for pool acceptance (x86_64 or aarch64).
Budget cases use budget_{input,memory,disk,output,files}_{within,over}.
Use succeeded for within, failed for over, and scheduled for budget_memory_over.
Use badhost for host_fault; it requires a first-attempt collector receipt.
See e2e/README.md for the isolated pool, authorization and evidence requirements.
EOF
}

verify_release() {
    (( $# == 4 )) || die 'release requires WORK DIR TAG COMMIT'
    local work dir tag=$3 commit=$4 version repo bundle att_dir asset arch
    local gh_cli=${MULTICA_GH_PATH:-gh}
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
    bundle=${OBSR_QA_KVM_RELEASE_BUNDLE:-}
    [[ -f $bundle ]] ||
        die 'set OBSR_QA_KVM_RELEASE_BUNDLE to the downloaded Sigstore JSONL bundle outside DIR'
    command -v "$gh_cli" >/dev/null || die 'gh CLI is required for offline provenance verification'

    att_dir="$work/release"
    mkdir -p -- "$att_dir"
    local -a assets=(SHA256SUMS)
    local name
    for arch in x86_64 aarch64; do
        for name in obsr-osc obsr-worker; do
            assets+=("$name-$version-$arch.tar.gz")
        done
    done
    for asset in "${assets[@]}"; do
        [[ -f "$dir/$asset" ]] || die "missing release asset: $dir/$asset"
    done
    for asset in "${assets[@]}"; do
        "$gh_cli" attestation verify "$dir/$asset" \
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

initrd_inventory() (
    (( $# == 3 )) || die 'initrd-inventory requires WORK RPM SOURCE_URL'
    (( EUID != 0 )) || die 'inspect project boot inputs as an unprivileged user'
    export LC_ALL=C
    local work rpm source=$3 nevra arch scratch member entry digest
    work=$(cd -- "$1" && pwd)
    rpm=$(realpath -- "$2")
    [[ $source =~ ^https://[^[:space:]]+$ ]] || die 'use a public HTTPS sample URL'
    nevra=$(rpm -qp --qf '%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}' "$rpm")
    arch=${nevra##*.}
    [[ $nevra == kernel-obs-build-* && ($arch == x86_64 || $arch == aarch64) ]] ||
        die "not a native kernel-obs-build RPM: $nevra"
    scratch=$(mktemp -d -- "$work/.initrd.XXXXXXXX")
    trap 'rm -rf -- "$scratch"' EXIT
    rpm2cpio "$rpm" | cpio --quiet -it >"$scratch/rpm-members.txt"
    for member in .build.kernel.kvm .build.initrd.kvm; do
        entry=$(awk -v name="$member" '$0 == name || $0 == "./"name || $0 == "/"name {print}' \
            "$scratch/rpm-members.txt")
        [[ -n $entry && $entry != *$'\n'* ]] || die "expected exactly one $member in the RPM"
        rpm2cpio "$rpm" | cpio --quiet -i --to-stdout -- "$entry" >"$scratch/$member"
        [[ -s $scratch/$member ]] || die "empty RPM member: $member"
    done
    lsinitrd "$scratch/.build.initrd.kvm" >"$scratch/initrd-list.txt" \
        2>"$scratch/initrd-errors.txt" || die 'could not list the raw project initrd'
    if [[ -s $scratch/initrd-errors.txt ]] ||
        ! grep -Eq '^[dl-][rwxStTs-]{9}[[:space:]]' "$scratch/initrd-list.txt"; then
        die 'invalid or empty initrd listing; do not classify tools as missing'
    fi
    file -b -- "$scratch/.build.kernel.kvm" >"$scratch/kernel-format.txt"
    printf 'source=%s\nnevra=%s\narch=%s\n' "$source" "$nevra" "$arch" >"$scratch/identity.txt"
    digest=$(sha256sum <"$rpm")
    printf '%s  %s\n' "${digest%% *}" "${rpm##*/}" >"$scratch/SHA256SUMS"
    (cd -- "$scratch" && sha256sum .build.kernel.kvm .build.initrd.kvm >>SHA256SUMS)
    local output="$work/initrd-inventory"
    mkdir -- "$output"
    mv -- "$scratch"/{identity.txt,SHA256SUMS,rpm-members.txt,initrd-list.txt,kernel-format.txt} "$output/"
)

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
    local origin=$1 rpm=$2 label=$3 sha actual filename descriptor locked
    filename=${rpm##*/}
    [[ $filename =~ ^kernel-obs-build-[a-zA-Z0-9_.+~^-]+\.$arch\.rpm$ ]] ||
        die "invalid kernel fixture filename: $filename"
    locked=$(jq -er --arg label "$label" '
        (.[$label] // .failures[$label]).rpm
        | select(.sha256 | test("^[a-f0-9]{64}$")) | [.sha256, .repository] | @tsv
    ' "$work/expected.json")
    IFS=$'\t' read -r sha descriptor <<<"$locked"
    [[ $origin == "$descriptor" ]] || die "$label: origin differs from the lock"
    actual=$(sha256sum <"$rpm")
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

capture_host_fault() {
    local target=$1 receipt="$work/incoming/host-fault-attempt.json"
    local capture="$work/http/host_fault-first-attempt.json"
    [[ ! -e $receipt && ! -L $receipt && ! -e $capture ]] ||
        die 'host_fault requires a fresh first-attempt receipt and capture'
    command_build "$target" rebuild >"$work/http/host_fault-rebuild.xml"
    local deadline=$((SECONDS + wait_seconds))
    while (( SECONDS < deadline )); do
        if [[ -f $receipt ]]; then
            jq -e -s --arg target "$target" '
                def positive_integer: type == "number" and . > 0 and floor == .;
                length == 1 and (.[0] |
                    .target == $target and .requeues == 1 and
                    (.result | .outcome == "badhost" and has("boot_failure") and
                        .boot_failure == null and (.sequence | positive_integer) and
                        .id.attempt == 1 and (.id.job_id | positive_integer) and
                        (.id.lease_id | positive_integer)))
            ' "$receipt" >/dev/null || die "$target: invalid first-attempt badhost/requeue receipt"
            cp -- "$receipt" "$capture"
            # This snapshot can already reflect a later attempt; it is not evidence
            # of the first attempt or of its requeue.
            result "$target" >"$work/http/host_fault-result.xml"
            return
        fi
        sleep 2
    done
    die "$target: timed out waiting for first-attempt badhost/requeue evidence"
}

pool_case() {
    (( $# == 3 || $# == 5 )) || die 'case requires LABEL TARGET OUTCOME [ORIGIN RPM]'
    local label=$1 target=$2 outcome=$3 required=
    shift 3
    check_target "$target"
    case $label in
        host_fault)
            [[ $# == 0 && $outcome == badhost ]] || die 'host_fault requires badhost and no RPM upload'
            capture_host_fault "$target"
            return
            ;;
        bad_package|corrupt_initrd|missing_vsock|incomplete_handshake|early_exit)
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
        kernel_missing|missing_tool_supplier|kernel_wrong_isa|\
        agent_bad|agent_wrong_isa|agent_protocol|recipe_failure|oom)
            required=failed ;;
        leap|bootstrap|all_tools|partial_tools|\
        recovery_kernel_missing|recovery_bad_package|recovery_corrupt_initrd|\
        recovery_missing_tool_supplier|recovery_kernel_wrong_isa|\
        recovery_agent_bad|recovery_agent_wrong_isa|recovery_agent_protocol|\
        recovery_missing_vsock|recovery_incomplete_handshake|recovery_early_exit)
            required=succeeded ;;
        cancel)
            (( $# == 0 )) || die "$label does not upload a candidate"
            ;;
        *) die "unknown pool case: $label" ;;
    esac
    if [[ -n $required ]]; then
        [[ $# == 0 && $outcome == "$required" ]] || die "$label requires $required without an RPM upload"
        if [[ $label == budget_* ]]; then
            record_budget_target "$label" "$target"
        fi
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
    (( $# == 7 )) || die 'xml requires ORIGIN INSTALL_ONLY TRACKED MISSING_KERNEL LEAP BOOTSTRAP MISSING_AGENT'
    local origin=$1
    check_origin "$origin"
    shift
    local name target
    for name in install-only tracked missing leap bootstrap missing-agent; do
        target=$1
        shift
        check_target "$target"
        if [[ $name == missing || $name == missing-agent ]]; then
            wait_status "$target" unresolvable
            result "$target" >"$work/http/$name-result.xml"
            api "$(build_path "$target")/_history" >"$work/http/$name-history.xml"
        fi
        api "$(build_path "$target")/_buildinfo" >"$work/http/$name-buildinfo.xml"
    done
    OBSR_QA_KVM_XML_DIR="$work/http" OBSR_QA_KVM_ARCH="$arch" OBSR_QA_KVM_ORIGIN="$origin" \
        cargo test --locked -p obsr-compat-qa --test e2e_native_kvm live_buildinfo -- --ignored --nocapture
}

pool_artifact() {
    (( $# == 4 )) || die 'artifact requires LABEL TARGET INSTALL_IMAGE_ID GUEST_RELEASE'
    local label=$1 target=$2 image=$3 release=$4 file listing dir package=${2##*/} image_arch expected_image_arch
    [[ $label =~ ^[a-z][a-z0-9_-]*$ && $image =~ ^sha256:[a-f0-9]{64}$ && -n $release ]] ||
        die 'artifact requires a safe label, a local image ID, and the locked guest release'
    check_target "$target"
    [[ $(status "$target") == succeeded ]] || die "$target is not a successful build"
    image_arch=$(docker image inspect --format '{{.Architecture}}' "$image")
    case $arch in
        x86_64) expected_image_arch=amd64 ;;
        aarch64) expected_image_arch=arm64 ;;
    esac
    [[ $image_arch == "$expected_image_arch" ]] ||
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
        jq -e '.version == 3' "$work/expected.json" >/dev/null ||
            die 'WORK/expected.json must be a v3 lock (OBSR-704)'
        [[ -f "$work/release.json" ]] ||
            die 'WORK/release.json is missing; run native-kvm.sh release first'
        arch=$(jq -er '.arch' "$work/expected.json")
        [[ $arch == x86_64 || $arch == aarch64 ]] || die 'invalid lock architecture'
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
        die 'set OBSR_QA_KVM_OSC to the absolute path of the verified release bin/osc'
    arch=$(uname -m)
    [[ $arch == x86_64 || $arch == aarch64 ]] || die "unsupported native architecture: $arch"
    [[ -c /dev/kvm && -c /dev/vhost-vsock ]] || die 'run on the native KVM worker host'
    [[ $wait_seconds =~ ^[1-9][0-9]{0,4}$ ]] || die 'invalid OBSR_QA_KVM_WAIT_SECONDS'
    jq -e --arg arch "$arch" '.version == 3 and .arch == $arch' "$work/expected.json" >/dev/null ||
        die 'WORK/expected.json must be a v3 lock for this architecture'
    local osc_digest release_osc
    osc_digest=$(sha256sum <"$osc")
    release_osc=$(jq -er --arg arch "$arch" '
        .packages["obsr-osc-\(.version)-\($arch).tar.gz"].files["bin/osc"]
        | select(test("^[a-f0-9]{64}$"))
    ' "$work/release.json")
    [[ ${osc_digest%% *} == "$release_osc" ]] ||
        die 'OBSR_QA_KVM_OSC does not match the verified release for this architecture'
    mkdir -p "$work/http"
    case $phase in
        rotate) rotate "$@" ;;
        case) pool_case "$@" ;;
        xml) pool_xml "$@" ;;
        artifact) pool_artifact "$@" ;;
        *) die "unknown pool phase: $phase" ;;
    esac
}

project_boot_capture() (
    local work=$1 label=$2 target=$3 arch=x86_64 osc=${OBSR_QA_KVM_OSC:-}
    local base capture code file
    [[ ${OBSR_QA_KVM_ISOLATED:-} == 1 && ${OBSR_QA_KVM_API:-} == https://* ]] ||
        die 'capture requires an authorized isolated staging slice and HTTPS OBSR_QA_KVM_API'
    [[ $osc == /* && -f $osc && -x $osc ]] ||
        die 'set OBSR_QA_KVM_OSC to the absolute path of Rust osc for the deployed revision'
    [[ $label =~ ^[a-z][a-z0-9_-]*$ ]] || die "invalid project boot capture label: $label"
    check_origin "${target%/*}"
    [[ ${target##*/} =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.+-]*$ ]] ||
        die "invalid staging package: ${target##*/}"
    [[ ! -e "$work/$label" && ! -L "$work/$label" ]] || die "capture already exists: $label"
    capture=$(mktemp -d -- "$work/.project-boot.XXXXXXXX")
    trap 'rm -rf -- "$capture"' EXIT
    base=$(build_path "$target")
    printf '%s\n' "$target" >"$capture/target"
    result "$target" >"$capture/result.xml"
    code=$(result_code "$target" "$capture/result.xml")
    case $code in
        succeeded|failed|unresolvable) ;;
        *) die "$target: refusing to capture a nonterminal or unknown result: $code" ;;
    esac
    job_history "$target" >"$capture/history.xml"
    api "/build/${target%/*}/_buildconfig" >"$capture/buildconfig"
    api "$base/_buildinfo" >"$capture/buildinfo.xml"
    if [[ $code != unresolvable ]]; then
        api "$base/_log?nostream=1" >"$capture/build.log"
    fi
    api "$base" >"$capture/binaries.xml"
    if [[ $code == succeeded ]]; then
        mkdir -- "$capture/artifacts"
        # Use the XML parser for filenames, never interpret a server-supplied URL.
        local count i downloaded=0
        count=$(xmllint --xpath 'count(/binarylist/binary)' "$capture/binaries.xml")
        for (( i=1; i<=count; i++ )); do
            file=$(xmllint --xpath \
                "string(/binarylist/binary[$i]/@filename)" "$capture/binaries.xml")
            [[ $file =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.+~^-]*$ ]] ||
                die "unsafe staged artifact filename: $file"
            case $file in
                *.rpm|*.deb|*.pkg.tar.zst|*.apk)
                    [[ ! -e "$capture/artifacts/$file" ]] || die "duplicate artifact: $file"
                    api "$base/$file" >"$capture/artifacts/$file"
                    [[ -s "$capture/artifacts/$file" ]] || die "empty artifact: $file"
                    downloaded=1
                    ;;
            esac
        done
        (( downloaded )) || die "$target: no native artifact"
    fi
    result "$target" | cmp -s "$capture/result.xml" - ||
        die "$target: result changed during capture"
    job_history "$target" | cmp -s "$capture/history.xml" - ||
        die "$target: history changed during capture"
    mv -T --no-clobber -- "$capture" "$work/$label"
    [[ ! -d $capture ]] || die "capture already exists: $label"
)

project_boot() {
    (( $# >= 2 )) || die 'project-boot requires a phase and existing WORK directory'
    local phase=$1 work
    work=$(cd -- "$2" && pwd)
    shift 2
    case $phase in
        contract)
            (( $# == 0 )) || die 'project-boot contract takes only WORK'
            local fixture_dir="$work/fixtures" driver="$fixtures/project-boot"
            python3 "$driver/fixtures.py" generate "$fixture_dir"
            python3 "$driver/fixtures.py" verify "$fixture_dir"
            cargo build --locked -p obsr-osc --bin osc
            local target_dir
            target_dir=$(cargo metadata --locked --no-deps --format-version 1 |
                jq -er '.target_directory')
            python3 "$driver/cli-contract.py" "$target_dir/debug/osc" "$fixture_dir"
            cargo test --locked -p obsr-osc --test local_kvm_parity
            ;;
        capture)
            (( $# == 2 )) || die 'project-boot capture requires WORK LABEL TARGET'
            project_boot_capture "$work" "$1" "$2"
            ;;
        verify)
            (( $# == 0 )) || die 'project-boot verify takes only WORK'
            OBSR_QA_PROJECT_BOOT_EVIDENCE="$work" \
                cargo test --locked -p obsr-compat-qa --test e2e_native_kvm \
                live_project_boot_evidence -- --ignored --nocapture
            ;;
        *) die "unknown project-boot phase: $phase" ;;
    esac
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    case ${1:-} in
        protocol) shift; (( $# <= 1 )) || die 'protocol takes at most REPORT_ROOT'
            bash "$fixtures/protocol.sh" "${1:-$repo/target/compat/e2e/report/native-kvm}" ;;
        release) shift; verify_release "$@" ;;
        initrd-inventory) shift; initrd_inventory "$@" ;;
        recipe) shift; recipe "$@" ;;
        kernel-rpm) shift; kernel_rpm "$@" ;;
        project-boot) shift; project_boot "$@" ;;
        pool) shift; pool "$@" ;;
        -h|--help) usage ;;
        *) usage >&2; exit 2 ;;
    esac
fi
