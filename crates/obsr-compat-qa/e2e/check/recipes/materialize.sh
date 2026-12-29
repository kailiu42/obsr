#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 3 ]; then
    echo "usage: sh $0 rpm|debian|arch|alpine FORMAT_VARIANT EMPTY_DEST" >&2
    exit 2
fi
format=$1
variant=$2
dest=$3
case "$format:$variant" in
    rpm:testdep|rpm:bad-postcheck-package)
        mkdir "$dest"
        case "$variant" in
            testdep) cp "$here/rpm/obsr-check-testdep.spec" "$dest/" ;;
            *) cp "$here/rpm/obsr-check-bad-postcheck.spec" "$dest/" ;;
        esac
        exit
        ;;
    rpm:fail|rpm:pass|rpm:no-test|rpm:bad-digest|\
    debian:fail|debian:pass|debian:no-test|debian:bad-digest|debian:ignore-nocheck|\
    arch:fail|arch:pass|arch:no-test|arch:bad-digest|\
    alpine:fail|alpine:pass|alpine:no-test|alpine:bad-digest|\
    alpine:checkroot-fail|alpine:checkroot-pass) ;;
    *) echo "unsupported fixture $format:$variant" >&2; exit 2 ;;
esac
mkdir "$dest"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1767225600
check=yes
ignore=no
options=
root=nonroot
result=fail
case "$variant" in
    pass|checkroot-pass) result=pass ;;
esac
case "$variant" in
    no-test) check=no ;;
    ignore-nocheck) ignore=yes ;;
    checkroot-*) options=checkroot; root=root ;;
esac
cp "$here/obsr-check-probe" "$dest/"
sed -e "s/@RESULT@/$result/" -e "s/@ROOT@/$root/" "$here/run-check" >"$dest/run-check"

render() {
    if [ "$check" = yes ]; then
        sed -e '/^# BEGIN CHECK$/d' -e '/^# END CHECK$/d' "$1"
    else
        sed '/^# BEGIN CHECK$/,/^# END CHECK$/d' "$1"
    fi
}

case "$format" in
    rpm)
        render "$here/rpm/obsr-check-probe.spec" >"$dest/obsr-check-probe.spec"
        ;;
    debian)
        src="$dest/obsr-check-probe-1.0"
        mkdir -p "$src/debian/source"
        mv "$dest/obsr-check-probe" "$dest/run-check" "$src/"
        cp "$here/debian/control" "$here/debian/changelog" "$src/debian/"
        printf '%s\n' '3.0 (native)' >"$src/debian/source/format"
        render "$here/debian/rules" | sed "s/@IGNORE_NOCHECK@/$ignore/" >"$src/debian/rules"
        chmod 755 "$src/debian/rules"
        (cd "$dest"; dpkg-source -b obsr-check-probe-1.0)
        rm -r -- "$src"
        ;;
    arch)
        render "$here/arch/PKGBUILD" >"$dest/PKGBUILD"
        (cd "$dest"; printf 'sha256sums=('; sha256sum obsr-check-probe run-check | cut -d ' ' -f1 | paste -sd ' '; printf ')\n') >>"$dest/PKGBUILD"
        ;;
    alpine)
        render "$here/alpine/APKBUILD" | sed "s/@OPTIONS@/$options/" >"$dest/APKBUILD"
        (cd "$dest"; printf 'sha512sums="\n'; sha512sum obsr-check-probe run-check; printf '"\n') >>"$dest/APKBUILD"
        ;;
esac

if [ "$variant" = bad-digest ]; then
    case "$format" in
        # The RPM digest is supplied by the OBS input manifest, not the spec.
        rpm) ;;
        debian)
            # Leave size, archive contents, and the other digest fields intact.
            dsc="$dest/obsr-check-probe_1.0.dsc"
            awk '
                /^[^[:space:]]/ { sha256 = ($0 == "Checksums-Sha256:") }
                sha256 && $3 == "obsr-check-probe_1.0.tar.xz" {
                    changed += sub(/^ [0-9a-f]/, substr($1, 1, 1) == "0" ? " 1" : " 0")
                }
                { print }
                END { if (changed != 1) exit 1 }
            ' "$dsc" >"$dsc.tmp"
            mv "$dsc.tmp" "$dsc"
            ;;
        *) printf '\n# wrong source digest\n' >>"$dest/run-check" ;;
    esac
fi
