#!/bin/sh
set -eu
if [ -f /input/ca.crt ]; then
    cp /input/ca.crt /etc/pki/trust/anchors/obsr-e2e.crt
    update-ca-certificates
fi
rpm --import /input/pubkey.asc
url=$(cat /input/repository.url)
zypper --non-interactive addrepo --check --gpgcheck-strict "$url" obsr-p2-source
zypper --non-interactive refresh obsr-p2-source
zypper --non-interactive install --from obsr-p2-source obsr-e2e-p2-marker
test "$(rpm -q --qf '%{VERSION}' obsr-e2e-p2-marker)" = "$1"
cmp /input/marker.txt /usr/share/obsr-e2e-p2-marker/marker.txt
