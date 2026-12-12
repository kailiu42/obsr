#!/bin/sh
set -eu
if [ -f /input/ca.crt ]; then
    cp /input/ca.crt /etc/pki/trust/anchors/obsr-e2e.crt
    update-ca-certificates
fi
case "$1" in
    rpm)
        export LC_ALL=C
        rpm --dbpath /tmp/test-keys --initdb
        if rpm --dbpath /tmp/test-keys -Kv /input/hello.rpm; then
            echo "RPM verified without the project key" >&2
            exit 1
        fi
        rpm --dbpath /tmp/test-keys --import /input/pubkey.asc
        rpm --dbpath /tmp/test-keys -Kv /input/hello.rpm > /tmp/rpm-check
        cat /tmp/rpm-check
        grep -Eiq 'signature.*: OK' /tmp/rpm-check
        ;;
    repomd)
        zypper --non-interactive install gpg2
        export GNUPGHOME
        GNUPGHOME=$(mktemp -d)
        chmod 700 "$GNUPGHOME"
        gpg --batch --import /input/pubkey.asc
        expected=$(gpg --batch --with-colons --show-keys /input/pubkey.asc | awk -F: '$1 == "fpr" {print $10; exit}')
        actual=$(gpg --batch --with-colons --show-keys /input/repomd.xml.key | awk -F: '$1 == "fpr" {print $10; exit}')
        test -n "$expected"
        test "$expected" = "$actual"
        gpg --batch --verify /input/repomd.xml.asc /input/repomd.xml
        ;;
    *) exit 2 ;;
esac
