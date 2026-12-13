#!/bin/sh
set -eu
if [ -f /input/ca.crt ]; then
    cp /input/ca.crt /etc/pki/trust/anchors/obsr-e2e.crt
    update-ca-certificates
fi
rpm --import /input/pubkey.asc
url=$(cat /input/repository.url)
zypper --non-interactive addrepo --check --gpgcheck-strict "$url" obsr-e2e
zypper --non-interactive refresh obsr-e2e
zypper --non-interactive install --from obsr-e2e obsr-e2e-hello
test "$(obsr-e2e-hello)" = "Hello from OBSR 2.0"
