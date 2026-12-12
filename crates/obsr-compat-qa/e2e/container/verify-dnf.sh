#!/bin/sh
set -eu
if [ -f /input/ca.crt ]; then
    cp /input/ca.crt /etc/pki/ca-trust/source/anchors/obsr-e2e.crt
    update-ca-trust
fi
rpm --import /input/pubkey.asc
url=$(cat /input/repository.url)
cat > /etc/yum.repos.d/obsr-e2e.repo <<EOF
[obsr-e2e]
name=OBSR e2e
baseurl=$url
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///input/pubkey.asc
EOF
dnf -y install obsr-e2e-hello
test "$(obsr-e2e-hello)" = "Hello from OBSR 2.0"
