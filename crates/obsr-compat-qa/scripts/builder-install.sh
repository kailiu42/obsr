#!/usr/bin/env bash
# Install a baseline binary into a fresh, offline distro image.
set -euo pipefail

if (( $# != 5 )); then
    printf 'Usage: %s rpm|deb|arch|apk IMAGE_ID PACKAGE_BLOB VERSION ARCH\n' "$0" >&2
    exit 2
fi
format=$1 image=$2 package=$3 version=$4 arch=$5
case "$format" in
    rpm|deb|arch|apk) ;;
    *) exit 2 ;;
esac
[[ $image =~ ^sha256:[a-f0-9]{64}$ && -f $package && ! -L $package ]]
filename=${package##*/}
[[ $filename =~ ^[a-zA-Z0-9_+][a-zA-Z0-9_.+:-]*$ ]]
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$image"

printf 'image=%s network=none filename=%s\n' "$image" "$filename"
sha256sum -- "$package"
script=$(cat <<'INSTALL'
format=$1 filename=$2 version=$3 arch=$4
cd "$(mktemp -d)"
cat >"$filename"
require_absent() {
    if "$@" >/dev/null 2>&1; then
        echo 'test package was already present in the install root' >&2
        exit 1
    fi
}
case "$format" in
    rpm)
        rpm --version
        name=patch
        binary=/usr/bin/patch
        require_absent rpm -q "$name"
        query="%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}"
        test "$(rpm -qp --qf "$query" "./$filename")" = "$name|$version|$arch"
        rpm -qp --requires "./$filename"
        rpm -qp --scripts "./$filename"
        rpm -qpl --dump "./$filename"
        rpm -U "./$filename"
        test "$(rpm -qf --qf "$query" "$binary")" = "$name|$version|$arch"
        ;;
    deb)
        dpkg --version
        binary=/usr/bin/patch
        require_absent dpkg-query -W patch
        dpkg-deb --info "./$filename"
        dpkg-deb --contents "./$filename"
        test "$(dpkg-deb -f "./$filename" Package)" = patch
        test "$(dpkg-deb -f "./$filename" Version)" = "$version"
        test "$(dpkg-deb -f "./$filename" Architecture)" = "$arch"
        dpkg -i "./$filename"
        test "$(dpkg-query -S "$binary")" = "patch: $binary"
        ;;
    arch)
        pacman --version
        binary=/usr/bin/which
        require_absent pacman -Q which
        metadata=$(LC_ALL=C pacman -Qip "./$filename")
        printf "%s\n" "$metadata"
        test "$(pacman -Qp "./$filename")" = "which $version"
        test "$(printf "%s\n" "$metadata" | awk "/^Architecture[[:space:]]*:/ {print \$3}")" = "$arch"
        pacman --noconfirm -U "./$filename"
        test "$(pacman -Qoq "$binary")" = which
        ;;
    apk)
        apk --version
        binary=/usr/bin/patch
        require_absent apk info --installed patch
        apk --no-network --repositories-file /dev/null --allow-untrusted index -o index.tar.gz "./$filename"
        index=$(tar -xOzf index.tar.gz APKINDEX)
        printf "%s\n" "$index"
        printf "%s\n" "$index" | grep -Fx "P:patch"
        printf "%s\n" "$index" | grep -Fx "V:$version"
        printf "%s\n" "$index" | grep -Fx "A:$arch"
        apk --no-network --repositories-file /dev/null --allow-untrusted add "./$filename"
        test "$(apk info --who-owns "$binary")" = "$binary is owned by patch-$version"
        ;;
esac
test -x "$binary"
output=$("$binary" --version)
printf "%s\n" "$output"
case "$format" in
    arch) case "$output" in "GNU which v"*) ;; *) exit 1 ;; esac ;;
    *) case "$output" in "GNU patch "*) ;; *) exit 1 ;; esac ;;
esac
INSTALL
)
status=0
docker run --rm --interactive --pull=never --network=none --cap-drop=NET_RAW \
    --security-opt=no-new-privileges --pids-limit=128 --entrypoint=/bin/sh \
    "$image" -ec "$script" install-builder-package "$format" "$filename" "$version" "$arch" \
    <"$package" || status=$?
printf 'install_exit=%d\n' "$status"
exit "$status"
