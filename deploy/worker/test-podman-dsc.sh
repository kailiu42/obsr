#!/usr/bin/env bash
# Run as root in a disposable worker container with nested Podman.
set -euo pipefail

if (( $# != 3 )); then
    echo "Usage: $0 BUILDCONFIG RPMLIST OBSR_SUPPORT_SOURCE_DIR" >&2
    exit 2
fi
config=$(realpath -e -- "$1")
rpmlist=$(realpath -e -- "$2")
sources=$(realpath -e -- "$3")
work=$(mktemp -d /var/tmp/obsr-podman-dsc.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT

# Prime the empty image once; both slots use the same Podman storage.
if ! podman image exists build-scratch:latest; then
    printf 'FROM scratch\n' | podman build -t build-scratch:latest -
fi

build_slot() (
    local slot=$work/$1 hash recipe root deb
    root=$slot/.mount
    mkdir -p "$root" "$slot/.build-srcdir"
    hash=$(printf '%s' "$slot" | md5sum)
    recipe=$slot/.build-srcdir/_service:obsr-${hash%% *}:obsr-support_1.0.dsc
    cp -- "$sources/obsr-support_1.0.dsc" "$recipe"
    cp -- "$sources/obsr-support_1.0.tar.xz" "$slot/.build-srcdir/"

    if ! /usr/bin/build --root "$root" --vm-type podman --clean --arch x86_64 \
        --changelog --baselibs-internal --dist "$config" --rpmlist "$rpmlist" \
        --logfile "$slot/.build.log" "$recipe" >"$slot/console.log" 2>&1; then
        cat "$slot/console.log" >&2
        exit 1
    fi
    # Follow the link that the worker uses, after Podman has removed the container.
    deb=$root/.build.packages/DEBS/obsr-support_1.0_all.deb
    test "$(dpkg-deb -f "$deb" Package)" = obsr-support
    test "$(dpkg-deb -f "$deb" Version)" = 1.0
    test "$(dpkg-deb -f "$deb" Architecture)" = all
    test "$(dpkg-deb --fsys-tarfile "$deb" | tar -xOf - ./usr/share/obsr-support/message.txt)" = support=1
    test ! -e "$root/.build/.podman-toextract.tar"
    test ! -e "$root/.build.podman-oci-hooks"
    sha256sum "$deb"
)

build_slot 0 &
first=$!
build_slot 1 &
second=$!
failed=0
wait "$first" || failed=1
wait "$second" || failed=1
exit "$failed"
