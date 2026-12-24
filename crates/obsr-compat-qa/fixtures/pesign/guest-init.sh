#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Executed as PID 1 by the follow-up Leap guest.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C HOME=/root
mounted=
shutdown() {
    local rc=$?
    if [[ $mounted ]]; then
        printf '%s\n' "$rc" >/mnt/exit-status
        sync
        umount /mnt
    fi
    echo o >/proc/sysrq-trigger
    # The SysRq handler schedules power-off; PID 1 must not exit first.
    sleep infinity
}
trap shutdown EXIT

mount -t ext4 LABEL=obsr-pesign-out /mnt
mounted=yes
printf 'Leap pesign follow-up running under %s\n' "$(uname -r)"

# The unmodified Leap recipe creates a password-protected NSS database
# containing only the public certificate. Supply that recipe's own PIN file
# to pesign when importing the detached PE signature, without a guest TTY.
pesign() {
    local arg
    for arg; do
        if [[ $arg == -R ]]; then
            command pesign --pinfile "$PWD/nss-db/passwd" "$@"
            return
        fi
    done
    command pesign "$@"
}
export -f pesign

name=obsr-pesign-fixture
topdir=/usr/src/packages
# The outer recipe is a build driver, not a source of publishable debug RPMs.
rpmbuild --define '_buildhost obsr-pesign' --define '_build_id_links none' \
    --define 'debug_package %{nil}' \
    --target x86_64 -bb "$topdir/SOURCES/pesign-repackage.spec" </dev/null

# Inputs can remain in SOURCES; no copy of the request or recipe may be emitted.
recursion=$(find "$topdir" -path "$topdir/SOURCES" -prune -o -type f \
    \( -name '*.cpio.rsasign*' -o -name 'pesign-repackage.spec' -o -name 'pesign-repackage.changes' \) -print)
if [[ $recursion ]]; then
    printf 'Recursive pesign output:\n%s\n' "$recursion" >&2
    exit 1
fi
rpms=("$topdir/RPMS/x86_64/$name-1-1.x86_64.rpm"
      "$topdir/OTHER/$name-pass-1-1.noarch.rpm"
      "$topdir/SRPMS/$name-1-1.src.rpm")
actual=$(find "$topdir" -path "$topdir/SOURCES" -prune -o -type f -name '*.rpm' -print | sort)
if [[ $actual != "$(printf '%s\n' "${rpms[@]}" | sort)" ]]; then
    printf 'Unexpected follow-up RPM inventory:\n%s\n' "$actual" >&2
    exit 1
fi
mkdir /mnt/rpms
cp -- "${rpms[@]}" /mnt/rpms/
rpm -qa --qf 'repack-rpm\t%{NAME}-%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\t%{SHA256HEADER}\n' |
    sort >/mnt/toolchain.tsv
