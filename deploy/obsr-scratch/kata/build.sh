#!/usr/bin/env bash
set -euo pipefail
umask 077

die() { printf 'kata build: %s\n' "$*" >&2; exit 1; }

if [[ ${1:-} != --check ]] || { [[ $# != 1 ]] && [[ $# != 3 || $2 != --output || -z $3 ]]; }; then
    die 'usage: build.sh --check [--output NEW_DIRECTORY]'
fi

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
[[ $(uname -sm) == 'Linux x86_64' ]] || die 'requires a Linux x86_64 build host'
for tool in git make rustup cc pkg-config install realpath sha256sum protoc; do
    command -v "$tool" >/dev/null || die "missing dependency: $tool"
done
pkg-config --exists libseccomp || die 'missing build dependency: libseccomp development files'

output=${3:-}
if [[ -n $output ]]; then
    # Resolve before changing to the upstream source directory.
    output=$(realpath -m -- "$output")
    [[ ! -e $output ]] || die 'output must be a new directory'
fi
if [[ -n ${CARGO_TARGET_DIR:-} ]]; then
    CARGO_TARGET_DIR=$(realpath -m -- "$CARGO_TARGET_DIR")
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
install -m 0600 -- "$here/versions.lock" "$work/versions.lock"
# shellcheck source=versions.lock
source "$work/versions.lock"
[[ -s $here/patches/$PATCH ]] || die "missing adaptation patch: $PATCH"
install -m 0600 -- "$here/patches/$PATCH" "$work/$PATCH"
git init -q "$work/source"
cd "$work/source"
git fetch --quiet --depth=1 --no-tags "$KATA_REPOSITORY" \
    "refs/tags/$KATA_TAG:refs/tags/$KATA_TAG"
revision=$(git rev-parse --verify "refs/tags/$KATA_TAG^{commit}")
[[ $revision == "$KATA_COMMIT" ]] || die "Kata tag $KATA_TAG no longer matches the lock"
qemu_revision=$(git ls-remote --tags "$QEMU_REPOSITORY" "refs/tags/$QEMU_TAG^{}" |
    awk '{ print $1 }')
[[ $qemu_revision == "$QEMU_COMMIT" ]] || die "QEMU tag $QEMU_TAG no longer matches the lock"
git checkout --quiet --detach "$revision"
awk -v expected="$QEMU_TAG" '
    /^    qemu:/ { qemu=1; next }
    qemu && /^    [^ ]/ { exit }
    qemu && $1 == "version:" && $2 == "\"" expected "\"" { matched=1; exit }
    END { exit !matched }
' versions.yaml || die 'upstream QEMU version differs from the lock'
git apply --index --whitespace=error "$work/$PATCH"

export RUSTUP_TOOLCHAIN="$RUST_TOOLCHAIN"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$work/target}"
target=x86_64-unknown-linux-gnu
runtime_features=(--no-default-features --features qemu)
agent_features=(--features "seccomp,init-data")
cargo=(rustup run "$RUST_TOOLCHAIN" cargo)

# Upstream make renders config.rs/version.rs; cargo --locked is used for
# both builds so any drift from the exact upstream lock is an error.
make -C src/runtime-rs ARCH=x86_64 LIBC=gnu HYPERVISOR=qemu \
    RUNTIME_RS_BACKENDS=qemu static-checks-build
make -C src/agent ARCH=x86_64 LIBC=gnu static-checks-build
"${cargo[@]}" build --locked --target "$target" --release \
    -p runtime-rs --bin containerd-shim-kata-v2 "${runtime_features[@]}"
"${cargo[@]}" build --locked --target "$target" --release \
    -p kata-agent --bin kata-agent "${agent_features[@]}"

adapt_tests() {
    local package=$1
    shift
    local result="$work/$package.tests"
    "${cargo[@]}" test --locked --target "$target" --release \
        -p "$package" "$@" obsr_scratch | tee "$result"
    # Cargo exits successfully on an empty filter; that does not certify the patch.
    grep -Eq '^test result: ok\. [1-9][0-9]* passed;' "$result" ||
        die "no adaptation tests executed in $package"
}
adapt_tests virt_container "${runtime_features[@]}"
adapt_tests kata-agent "${agent_features[@]}"

if [[ -n $output ]]; then
    mkdir -- "$output"
    install -m 0755 -- \
        "$CARGO_TARGET_DIR/$target/release/containerd-shim-kata-v2" \
        "$CARGO_TARGET_DIR/$target/release/kata-agent" "$output/"
    install -m 0644 -- "$work/versions.lock" "$work/$PATCH" "$output/"
    (
        cd "$output"
        sha256sum containerd-shim-kata-v2 kata-agent versions.lock "$PATCH"
    ) > "$output/SHA256SUMS"
fi
printf 'Kata %s (%s): shim, agent and scoped adaptation tests passed. No runtime installed.\n' \
    "$KATA_TAG" "$KATA_COMMIT"
