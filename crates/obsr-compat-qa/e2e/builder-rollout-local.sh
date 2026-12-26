#!/usr/bin/env bash
# Run only on a disposable local build host, with an isolated test OBS API.
set -euo pipefail
umask 077

usage() {
    cat <<'USAGE'
Usage: builder-rollout.sh local FORMAT BACKEND
  FORMAT: rpm | deb | arch | apk     BACKEND: podman | kvm
  A missing prerequisite is NOT RUN (exit 77); a failed assertion is an error.

Use a dedicated Linux build account and disposable OBS API with fixed
sources, config and dependency repositories for the entire drill. Set:
  OBSR_ROLLOUT_OSC, OBSR_ROLLOUT_QA     Real obsr osc and obsr-compat-qa executables
  OBSR_ROLLOUT_LOCAL_API              Canonical test API URL (origin includes /)
  OBSR_ROLLOUT_LOCAL_OSCRC            Test-only osc config (or use its API token
                                     via OSC_ACCESS_TOKEN; no system keyring)
  OBSR_ROLLOUT_LOCAL_CHECKOUT         Real package checkout (patch, or Arch which)
  OBSR_ROLLOUT_LOCAL_UNKNOWN_CHECKOUT Another buildable package at that API, same
                                     repo/arch/format, outside the qualified scope
  OBSR_ROLLOUT_LOCAL_REPOSITORY, OBSR_ROLLOUT_LOCAL_ARCH
  OBSR_ROLLOUT_LOCAL_BUNDLE           Independently measured v1 differential bundle
  OBSR_ROLLOUT_LOCAL_GROUP_KEY         Exact local group key JSON from v1 report
  OBSR_ROLLOUT_LOCAL_LEGACY_SHA256      SHA-256 of pinned external /usr/bin/build
  OBSR_ROLLOUT_LOCAL_BINARY           Exact main package filename, common to both engines
  OBSR_ROLLOUT_LOCAL_INSTALL_IMAGE    Preloaded distro image at name@sha256:digest,
                                     containing runtime deps, not the package
  OBSR_ROLLOUT_LOCAL_OUT              New directory for private logs and receipts
  OBSR_ROLLOUT_LOCAL_TIMEOUT          Seconds per build/install (default 1800)
  OBSR_ROLLOUT_LOCAL_TTL              Qualification lifetime (default 28800 seconds)

Pin the obs-build toolchain, including its backend helpers, on the host.
Neither backend fetches an install image. Podman is needed for the offline
installation checks on both backends. Run Podman builds rootless with
OBSR_LOCAL_PODMAN_ROOTS (a dedicated capped reflink mount),
OBSR_LOCAL_PODMAN_IMAGE and OBSR_LOCAL_PODMAN_RUNNER_SHA256; set
OBSR_BUILDER_RUNNER if the runner is not alongside osc.
For KVM, provide /dev/kvm, /dev/vhost-vsock, QEMU, a writable raw-reflink
OBSR_LOCAL_KVM_REFLINK_DIR and the native osc host-managed runner/kernel/initrd
(see OBSR_NATIVE_KVM_{RUNNER,FALLBACK_KERNEL,FALLBACK_INITRD} in osc).

Before running, collect matching inputs/limits, outcomes, artifacts, offline
installs and resource observations from real legacy and native runs. For
initial native data use the obsr-builder local runner APIs directly with the
same locked inputs and profile; osc itself cannot bypass its activation gate.
See obsr-builder/tests/local_root.rs for direct Podman and KVM setup and the QA
v1 collector contract. Seal each run (`builder seal-run --run RAW --out SEALED`)
and point the v1 bundle's explicit legacy/candidate pairs at the
sealed manifests. `builder capture` only validates the four legacy exports;
its self-comparison is not differential or bootstrap evidence. Bind the runs
to the exact local scope, with both executable digests in input.osc_sha256
(candidate osc) and input.obs_build_sha256 (legacy tool), and use the digest
of the expanded buildconfig bytes as the group's configuration. Use
`kvm:<BootPlan::composition_sha256()>` or the `podman:<fingerprint>` from
Podman::load in osc's commands/build/session.rs (image/runner digests, arch,
effective podman unshare UID/GID maps, obsr-oci-v2 bootstrap), not an
individual kernel, image or runner digest as the profile. A successful osc
build validates that profile and writes it to _obsr_native_root_v1.

The routine preserves all fresh roots under a printed temporary directory
on the backend filesystem. Dispose of them with the dedicated environment;
do not recursively remove live VM mounts or Podman subordinate-ID trees.
USAGE
}

not_run() { printf 'NOT RUN local %s/%s: %s\n' "$format" "$backend" "$*" >&2; exit 77; }
fail() { printf 'FAIL local %s/%s: %s\n' "$format" "$backend" "$*" >&2; exit 1; }

if [[ ${1-} == --help && $# == 1 ]]; then usage; exit 0; fi
if [[ $# != 2 ]]; then usage >&2; exit 2; fi
format=$1 backend=$2
case "$format" in
    rpm) extension=.rpm; sample='patch' ;;
    deb) extension=.deb; sample='patch' ;;
    arch) extension=.pkg.tar; sample='which' ;;
    apk) extension=.apk; sample='patch' ;;
    *) usage >&2; exit 2 ;;
esac
case "$backend" in
    podman) roots_var=OBSR_LOCAL_PODMAN_ROOTS; backend_label=Podman ;;
    kvm) roots_var=OBSR_LOCAL_KVM_REFLINK_DIR; backend_label=Kvm ;;
    *) usage >&2; exit 2 ;;
esac

[[ $(uname -s) == Linux ]] || not_run 'requires Linux'
for tool in curl jq podman realpath sha256sum timeout; do
    command -v "$tool" >/dev/null || not_run "missing $tool"
done
for var in OBSR_ROLLOUT_OSC OBSR_ROLLOUT_QA "$roots_var"; do
    [[ -n ${!var-} ]] || not_run "set $var"
done
for key in API OSCRC CHECKOUT UNKNOWN_CHECKOUT REPOSITORY ARCH BUNDLE GROUP_KEY LEGACY_SHA256 BINARY INSTALL_IMAGE OUT; do
    var=OBSR_ROLLOUT_LOCAL_$key
    [[ -n ${!var-} ]] || not_run "set $var"
done

api=$OBSR_ROLLOUT_LOCAL_API
repo=$OBSR_ROLLOUT_LOCAL_REPOSITORY
arch=$OBSR_ROLLOUT_LOCAL_ARCH
binary=$OBSR_ROLLOUT_LOCAL_BINARY
image=$OBSR_ROLLOUT_LOCAL_INSTALL_IMAGE
legacy_sha=$OBSR_ROLLOUT_LOCAL_LEGACY_SHA256
deadline=${OBSR_ROLLOUT_LOCAL_TIMEOUT:-1800}
ttl=${OBSR_ROLLOUT_LOCAL_TTL:-28800}
[[ $deadline =~ ^[1-9][0-9]{0,5}$ && $ttl =~ ^[1-9][0-9]{0,6}$ ]] ||
    fail 'TIMEOUT and TTL must be positive numbers of seconds'
(( ttl > 10 * (deadline + 30) )) || fail 'TTL must cover all qualification and revocation checks'
[[ $api =~ ^https?://[^/@?#[:space:]]+(/[^@?#[:space:]]*)?$ &&
   ${api,,} != https://api.opensuse.org* && ${api,,} != http://api.opensuse.org* ]] ||
    fail 'set a canonical HTTP(S) URL for the dedicated test API, not the public OBS API'
[[ $binary =~ ^[A-Za-z0-9][A-Za-z0-9_+.:~-]*$ ]] || fail 'BINARY must be a package basename'
[[ $image =~ ^[^[:space:]@]+@sha256:[a-f0-9]{64}$ ]] || fail 'pin INSTALL_IMAGE by SHA-256 digest'
[[ $legacy_sha =~ ^[a-f0-9]{64}$ ]] || fail 'LEGACY_SHA256 must be a lowercase SHA-256 digest'
[[ $arch == "$(uname -m)" && ( $arch == x86_64 || $arch == aarch64 ) ]] ||
    not_run 'native build requires the supported host architecture'

osc=$(realpath -e -- "$OBSR_ROLLOUT_OSC") && [[ -f $osc && -x $osc ]] || not_run 'candidate osc is unavailable'
qa=$(realpath -e -- "$OBSR_ROLLOUT_QA") && [[ -f $qa && -x $qa ]] || not_run 'QA executable is unavailable'
oscrc=$(realpath -e -- "$OBSR_ROLLOUT_LOCAL_OSCRC") && [[ -f $oscrc ]] || not_run 'test oscrc is unavailable'
checkout=$(realpath -e -- "$OBSR_ROLLOUT_LOCAL_CHECKOUT") && [[ -d $checkout/.osc ]] || not_run 'package checkout is unavailable'
unknown=$(realpath -e -- "$OBSR_ROLLOUT_LOCAL_UNKNOWN_CHECKOUT") && [[ -d $unknown/.osc ]] || not_run 'unknown checkout is unavailable'
bundle=$(realpath -e -- "$OBSR_ROLLOUT_LOCAL_BUNDLE") && [[ -f $bundle/bundle.json ]] || not_run 'no v1 differential bundle'
group=$(realpath -e -- "$OBSR_ROLLOUT_LOCAL_GROUP_KEY") && [[ -f $group ]] || not_run 'group key is unavailable'
root_base=$(realpath -e -- "${!roots_var}") && [[ -d $root_base && -w $root_base ]] || not_run "$roots_var is unavailable"
[[ -f /usr/bin/build && -x /usr/bin/build ]] || not_run 'pinned legacy obs-build is not installed'

digest() { sha256sum <"$1" | cut -d ' ' -f 1; }
[[ $(digest /usr/bin/build) == "$legacy_sha" ]] || fail '/usr/bin/build does not match LEGACY_SHA256'
osc_sha=$(digest "$osc")

bounded() { timeout --kill-after=30s "${deadline}s" "$@"; }
podman_local() { bounded podman --remote=false "$@"; }

if [[ $backend == kvm ]]; then
    [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm && -c /dev/vhost-vsock && -w /dev/vhost-vsock ]] ||
        not_run 'KVM/vhost-vsock devices are unavailable to this account'
    command -v "qemu-system-$arch" >/dev/null || not_run "missing qemu-system-$arch"
    for path in "${OBSR_NATIVE_KVM_RUNNER-/usr/lib/obsr/native-runner.cpio}" \
        "${OBSR_NATIVE_KVM_FALLBACK_KERNEL-/boot/kernel.obs.guest}" \
        "${OBSR_NATIVE_KVM_FALLBACK_INITRD-/boot/initrd.obs.guest}"; do
        [[ $path == /* && -f $path && -r $path ]] || not_run 'native KVM runner/kernel/initrd is unavailable'
    done
else
    (( EUID != 0 )) || not_run 'Podman needs a rootless build account'
    [[ -n ${OBSR_LOCAL_PODMAN_IMAGE:-} && -n ${OBSR_LOCAL_PODMAN_RUNNER_SHA256:-} ]] ||
        not_run 'native Podman image and runner digest are required'
    [[ -r ${OBSR_BUILDER_RUNNER:-${osc%/*}/obsr-builder-runner} ]] || not_run 'native Podman runner is unavailable'
    [[ $(stat -c %d -- "$root_base") != "$(stat -c %d -- "$root_base/..")" ]] ||
        not_run 'Podman roots must be a dedicated capped filesystem mount'
    podman_local image exists "$OBSR_LOCAL_PODMAN_IMAGE" || not_run 'native Podman image is not preloaded'
fi
podman_local image exists "$image" || not_run 'offline install image is not preloaded'
curl -q --silent --show-error --max-time 10 --output /dev/null -- "$api" ||
    not_run 'test API is unreachable'

project=$(<"$checkout/.osc/_project") package=$(<"$checkout/.osc/_package")
[[ $package == "$sample" && -n $project ]] || fail "expected a real $sample checkout"
for wc in "$checkout" "$unknown"; do
    wc_api=$(<"$wc/.osc/_apiurl")
    [[ ${wc_api%/} == "${api%/}" ]] || fail 'both checkouts must point at the dedicated test API'
done
unknown_project=$(<"$unknown/.osc/_project") unknown_package=$(<"$unknown/.osc/_package")
[[ -n $unknown_project && -n $unknown_package &&
   ( $unknown_project != "$project" || $unknown_package != "$package" ) ]] ||
    fail 'unknown checkout must be outside the exact qualification scope'
profile=$(jq -er --arg f "$format" --arg a "$arch" --arg b "$backend" '
    select(.format == $f and .arch == $a and .candidate_engine == "native") |
    .profile | select(startswith($b + ":") and test(":[a-f0-9]{64}$"))
' "$group") || fail 'group key does not match the requested format, arch and backend'

out=$(realpath -m -- "$OBSR_ROLLOUT_LOCAL_OUT")
for wc in "$checkout" "$unknown"; do
    [[ $out/ != "$wc/"* ]] || fail 'OUT must not be inside either checkout'
done
mkdir -- "$out" || fail 'OUT must be a new directory with an existing parent'
roots=$(mktemp -d "$root_base/obsr-rollout-$format.XXXXXXXX")
printf 'Local evidence: %s\nDisposable build roots: %s\n' "$out" "$roots"
printf 'reflink probe\n' >"$roots/.probe"
if ! cp --reflink=always -- "$roots/.probe" "$roots/.probe-copy"; then
    not_run 'backend root filesystem does not support reflinks'
fi
rm -- "$roots/.probe" "$roots/.probe-copy"

cp -a -- "$checkout" "$out/checkout"
cp -a -- "$unknown" "$out/unknown-checkout"
mkdir -- "$out/cache"
printf '%s  osc\n%s  /usr/bin/build\n' "$osc_sha" "$legacy_sha" >"$out/tools.sha256"
jq -n --arg api "$api" --arg project "$project" --arg repository "$repo" --arg package "$package" \
    '{api:$api, project:$project, repository:$repository, package:$package}' >"$out/scope.json"

bounded "$qa" builder compare --bundle "$bundle" --report-dir "$out/compare" ||
    fail 'v1 differential comparison failed; inspect the report'
jq -e --slurpfile group "$group" --arg legacy "$legacy_sha" '
    [.pairs[] | select(.group == $group[0])] |
    length > 0 and all(.[]; .legacy_run.input.obs_build_sha256 == $legacy)
' "$out/compare/builder-report.json" >/dev/null || fail 'v1 group does not bind the pinned legacy obs-build executable'
qualified=$out/qualification.json
bounded "$qa" builder local-qualify --bundle "$bundle" --group-key "$group" \
    --scope "$out/scope.json" --ttl "$ttl" --out "$qualified" || fail 'group did not qualify'
jq -e --slurpfile scope "$out/scope.json" --arg osc "$osc_sha" --arg backend "$backend" \
    --arg arch "$arch" --arg format "$format" --arg profile "$profile" '
    .version == 2 and (.combinations | length) == 1 and
    (.combinations[0] | ({api, project, repository, package} == $scope[0]) and
      .candidate == $osc and .backend == $backend and .architecture == $arch and
      .format == $format and .profile == $profile)
' "$qualified" >/dev/null || fail 'v2 qualification is not bound to this executable, profile and scope'

export LC_ALL=C
unset OBSR_OSC_LOCAL_NATIVE_COMPARISONS OBSR_OSC_LOCAL_RPM_COMPARISONS
osc_test() {
    bounded "$osc" --config "$oscrc" -A "$api" --no-keyring --no-pager --traceback \
        --setopt "packagecachedir=$out/cache" --setopt "build-type=$backend" \
        --setopt build-cmd=/usr/bin/build --setopt su-wrapper=sudo "$@"
}
osc_build() {
    local phase=$1 wc=$2 root=$3 record=$4
    shift 4
    local status=0
    (
        cd -- "$wc" || exit
        if [[ -n $record ]]; then export OBSR_OSC_LOCAL_NATIVE_COMPARISONS=$record; fi
        osc_test build --clean --root "$root" "$@" "$repo" "$arch"
    ) >"$out/$phase.stdout" 2>"$out/$phase.stderr" || status=$?
    printf '%s\n' "$status" >"$out/$phase.exit"
    return "$status"
}

match() { grep -Fq -- "$2" "$out/$1.stderr" || fail "$1: missing diagnostic: $2"; }
no_native() {
    local phase=$1 root=$2
    if grep -Fq 'Using qualified native' "$out/$phase.stderr" ||
        grep -q '^Published artifacts: ' "$out/$phase.stdout" ||
        [[ -e $root/.obsr-local-v1 || -e $root/_obsr_native_root_v1 ]]; then
        fail "$phase: unexpected native selection or publication"
    fi
}

legacy_products() {
    local phase=$1 root=$2 products
    no_native "$phase" "$root"
    products=$(realpath -e -- "$root/.mount/.build.packages") ||
        fail "$phase: legacy obs-build did not emit .build.packages"
    [[ $products/ == "$root/.mount/"* ]] || fail "$phase: legacy products escaped the build root"
    printf '%s\n' "$products"
}

artifact() {
    local products=$1 product
    product=$(find "$products" -type f -name "$binary" -print) || fail 'cannot enumerate package artifacts'
    [[ -n $product && $product != *$'\n'* ]] || fail "expected a single $binary in $products"
    printf '%s\n' "$product"
}

install_artifact() {
    local phase=$1 product=$2
    printf '%s  %s\n' "$(digest "$product")" "$binary" >"$out/$phase.artifact.sha256"
    # The single-quoted payload is interpreted by the isolated install guest.
    # shellcheck disable=SC2016
    podman_local run --rm --interactive --pull=never --network=none --cap-drop=NET_RAW \
        --security-opt=no-new-privileges --entrypoint=/bin/sh "$image" -ec '
        format=$1 filename=$2 program=$3
        export LC_ALL=C
        cd "$(mktemp -d)"
        cat >"$filename"
        case "$format" in
          rpm)
            ! rpm -q "$program" >&2 || exit 1
            rpm -U "./$filename" >&2
            rpm -q --qf "%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}\n" "$program" ;;
          deb)
            ! dpkg-query -W "$program" >&2 || exit 1
            dpkg -i "./$filename" >&2
            dpkg-query -W "$program" ;;
          arch)
            ! pacman -Q "$program" >&2 || exit 1
            pacman -U --noconfirm "./$filename" >&2
            pacman -Q "$program" ;;
          apk)
            ! apk info --exists "$program" >&2 || exit 1
            apk --no-network --repositories-file /dev/null --allow-untrusted add "./$filename" >&2
            apk info --who-owns "/usr/bin/$program" ;;
        esac
        "/usr/bin/$program" --version
    ' rollout-install "$format" "$binary" "$sample" <"$product" \
        >"$out/$phase.version" 2>"$out/$phase.install.log" || fail "$phase: fresh offline installation failed"
    [[ -s $out/$phase.version ]] || fail "$phase: installed executable did not report its version"
}

wc=$out/checkout
configuration=$(jq -er '.configuration' "$group")
check_configuration() {
    local phase=$1
    (cd -- "$wc" && osc_test buildconfig "$repo") >"$out/$phase.buildconfig" 2>"$out/$phase.config.log" ||
        fail "$phase: could not read live build configuration"
    [[ $(digest "$out/$phase.buildconfig") == "$configuration" ]] ||
        fail "$phase: live build configuration does not match the measured group"
}
check_configuration baseline
osc_build baseline "$wc" "$roots/baseline" '' --engine legacy || fail 'explicit legacy baseline build failed'
products=$(legacy_products baseline "$roots/baseline")
product=$(artifact "$products")
install_artifact baseline "$product"

osc_build no-evidence "$wc" "$roots/no-evidence" '' || fail 'auto without evidence did not build'
products=$(legacy_products no-evidence "$roots/no-evidence")
artifact "$products" >/dev/null

osc_build unknown "$out/unknown-checkout" "$roots/unknown" "$qualified" ||
    fail 'auto for a scope absent from the evidence did not build'
products=$(legacy_products unknown "$roots/unknown")
if [[ $format == arch ]]; then
    unknown_product=$(find "$products" -type f \( -name '*.pkg.tar' -o -name '*.pkg.tar.*' \) -print -quit)
else
    unknown_product=$(find "$products" -type f -name "*$extension" -print -quit)
fi
[[ -n $unknown_product ]] || fail 'unknown checkout did not emit a package of the requested format'

native_root=$roots/native
check_configuration qualified
osc_build qualified "$wc" "$native_root" "$qualified" || fail 'qualified auto build failed'
match qualified "Using qualified native $format backend ($backend_label)"
products=$(sed -n 's/^Published artifacts: //p' "$out/qualified.stdout")
[[ -n $products && $products != *$'\n'* ]] || fail 'qualified build did not report exactly one publication'
products=$(realpath -e -- "$products")
[[ $products/ == "$native_root/"* ]] || fail 'native products escaped their selected root'
entry=$native_root/_obsr_native_root_v1
jq -e --arg profile "$profile" '.profile == $profile' "$entry" >/dev/null ||
    fail 'native root has no registration for the qualified profile'
product=$(artifact "$products")
install_artifact qualified "$product"
cmp -s -- "$out/baseline.version" "$out/qualified.version" || fail 'native and legacy installed behavior differs'
sha256sum -- "$entry" "$product" >"$out/native-before.sha256"

# Inject a process-local configuration fault. Runtime::load must fail and
# osc must write its own revocation. Do not alter installed tools, the v2
# evidence, the healthy native root, or any revocation files.
if (
    if [[ $backend == kvm ]]; then
        export OBSR_NATIVE_KVM_RUNNER="$roots/nonexistent-runner"
    else
        export OBSR_BUILDER_RUNNER="$roots/nonexistent-runner"
    fi
    osc_build fault "$wc" "$roots/fault" "$qualified"
); then
    fail 'backend fault unexpectedly succeeded'
fi
match fault "$roots/nonexistent-runner"
match fault 'native qualification revoked; use a separate legacy root'
no_native fault "$roots/fault"
revocations=$out/cache/native-v2-$EUID/revocations
[[ -d $revocations ]] || fail 'osc did not persist its revocation into the private test cache'
revocation=$(find "$revocations" -maxdepth 1 -type f -print)
[[ -n $revocation && $revocation != *$'\n'* ]] || fail 'expected exactly one osc-generated revocation'
grep -Fq -- "$roots/nonexistent-runner" "$revocation" || fail 'revocation did not record the injected fault'

# The faulting environment was scoped to the previous process. Validate
# revocation against the same executable and unexpired, unchanged evidence.
expired=$(jq -er '.combinations[0].expires_unix_seconds' "$qualified")
(( expired > $(date +%s) )) || fail 'qualification expired before the revocation drill'
if osc_build revoked-native "$wc" "$roots/revoked-native" "$qualified" --engine native; then
    fail 'explicit native build accepted revoked evidence'
fi
match revoked-native "Native $format/$backend_label qualification revoked:"
match revoked-native 'no current qualifying replay evidence'
no_native revoked-native "$roots/revoked-native"

if osc_build protect-native-root "$wc" "$native_root" "$qualified"; then
    fail 'auto reused a native root for legacy fallback'
fi
match protect-native-root "Native $format/$backend_label qualification revoked:"
match protect-native-root 'the selected path is a native build root; choose a separate --root'

check_configuration rollback
osc_build rollback "$wc" "$roots/rollback" "$qualified" || fail 'auto fallback on a fresh legacy root failed'
match rollback "Native $format/$backend_label qualification revoked:"
products=$(legacy_products rollback "$roots/rollback")
sha256sum --check --status "$out/native-before.sha256" || fail 'rollback changed the native output or registration'
product=$(artifact "$products")
install_artifact rollback "$product"
cmp -s -- "$out/baseline.version" "$out/rollback.version" || fail 'legacy fallback differs from the baseline'
printf 'PASS local %s/%s: legacy, qualified native and revocation fallback; evidence at %s\n' "$format" "$backend" "$out"
