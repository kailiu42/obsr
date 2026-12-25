#!/bin/sh
set -eu
export LC_ALL=C

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

equal() {
    [ "$1" = "$2" ] || fail "$3: expected '$2', got '$1'"
    printf '%s: %s\n' "$3" "$1"
}

check() {
    label=$1
    expected=$2
    shift 2
    actual=$("$@") || fail "$label: $1 failed"
    equal "$actual" "$expected" "$label"
}

case "$1" in
    rpm)
        [ ! -e /usr/bin/obsr-e2e-hello ] || fail 'hello already installed'
        rpm --import /trust/project.asc
        signatures=$(rpm -Kv /packages/hello.rpm)
        printf '%s\n' "$signatures" | grep -Ei 'signature.*: OK'
        rpm -i /packages/hello.rpm
        check obsr-e2e-hello '2.0 noarch' rpm -q --qf '%{VERSION} %{ARCH}' obsr-e2e-hello
        check 'installed hello marker' 'Hello from OBSR 2.0' /usr/bin/obsr-e2e-hello
        sha256sum /packages/hello.rpm
        ;;
    debian)
        [ ! -e /usr/bin/obsr-app ] || fail 'obsr-app already installed'
        dpkg -i /packages/obsr-lib/*.deb /packages/obsr-support/*.deb /packages/obsr-app/*.deb
        for package in obsr-app obsr-lib obsr-support; do
            arch=amd64
            [ "$package" != obsr-support ] || arch=all
            actual=$(dpkg-query -W -f='${db:Status-Status} ${Version} ${Architecture}' "$package")
            printf '%s\n' "$actual" | grep -Eq "^installed 1\.0(-[0-9]+(\.[0-9]+)*)? $arch$" ||
                fail "$package: unexpected installed package '$actual'"
            printf '%s: %s\n' "$package" "$actual"
        done
        check 'installed support marker' 'support=1' cat /usr/share/obsr-support/message.txt
        check 'installed obsr-app' 'compiled=1 runtime=1' /usr/bin/obsr-app
        ;;
    arch)
        [ ! -e /usr/bin/obsr-app ] || fail 'obsr-app already installed'
        keyring=$(mktemp -d)
        pacman-key --gpgdir "$keyring" --init
        pacman-key --gpgdir "$keyring" --add /trust/project.asc
        pacman-key --gpgdir "$keyring" --lsign-key "$(cat /trust/fingerprint)"
        cat > /tmp/pod-worker-pacman.conf <<EOF
[options]
Architecture = x86_64
GPGDir = $keyring
SigLevel = Required TrustedOnly
LocalFileSigLevel = Required TrustedOnly
EOF
        pacman --config /tmp/pod-worker-pacman.conf --noconfirm -U /packages/*.pkg.tar.zst
        for file in /packages/*.pkg.tar.zst; do
            stem=${file##*/}
            stem=${stem%.pkg.tar.zst}
            stem=${stem%-*}
            package=${stem%%-1.0-*}
            version=${stem#"$package"-}
            check "$package" "$package $version" pacman -Q -- "$package"
        done
        check 'installed data marker' '1.0' cat /usr/share/obsr/data
        check 'installed obsr-app' 'compiled=1.0 runtime=1.0' /usr/bin/obsr-app
        ;;
    alpine)
        [ ! -e /usr/bin/obsr-app ] || fail 'obsr-app already installed'
        keyring=$(mktemp -d)
        cp /trust/key.pem "$keyring/$(cat /trust/key-name)"
        apk --no-network --keys-dir "$keyring" --repositories-file /dev/null add /packages/*.apk
        for package in obsr-app obsr-lib obsr-data; do
            actual=$(apk --repositories-file /dev/null list --installed "$package")
            equal "${actual%% *}" "$package-1.0-r1" "$package"
        done
        check 'installed data marker' '1.0' cat /usr/share/obsr/data
        check 'installed obsr-app' 'built=1.0 runtime=1.0' /usr/bin/obsr-app
        ;;
    *) fail "unknown package format: $1" ;;
esac
