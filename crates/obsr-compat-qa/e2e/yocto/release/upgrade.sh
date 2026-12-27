#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -Eeuo pipefail
umask 077
export LC_ALL=C

usage() {
    cat <<'EOF'
Usage: bash upgrade.sh FORMAT ARCH IMAGE IMAGE_SHA256 SDK SDK_SHA256 \
                       FEED_URL FEED_INDEX_SHA256 TRANSPORT

E13 live collector, on a disposable unprivileged scarthgap/KVM lab runner.
FORMAT is rpm or ipk; ARCH is the guest uname -m (x86_64 or aarch64).
Provide the old QEMU disk image and new SDK installer from private E11 scratch
with SHA-256 values from the independently authenticated E11 publications.
FEED_URL serves the immutable new leaf-package architecture directory (no
credentials, redirects or other feeds); FEED_INDEX_SHA256 is the authenticated
SHA-256 of its raw repodata/repomd.xml (RPM) or uncompressed Packages (IPK).
The guest trusts /etc/obsr-release/feed-key.asc baked into the old image.
IPK requires opkg with gpg and sha256 support and guest gpg.

The reviewed lab-provided executable TRANSPORT implements:
  boot STATE scarthgap kvm ARCH IMAGE FEED_URL
    Boot the exact IMAGE with QEMU and KVM on the designated backend, using a
    disposable writable overlay, never modifying IMAGE. Wait for guest root
    transport availability. Permit network access only to the nominated feed
    and necessary lab infrastructure. Store all VM state under STATE.
  exec STATE COMMAND [ARG ...]
    Run as root in the same guest, preserve argv, relay stdin/stdout/stderr
    unchanged (no transport banners on stdout), and return its real status.
  copy STATE LOCAL GUEST_PATH
    Copy the file, byte for byte, into the guest root filesystem.
  cleanup STATE
    Stop the VM and networking and remove its overlay; safe even after a
    partial boot. STATE is an empty private directory at boot.

OBSR_QA_UPGRADE_TIMEOUT_SECONDS (default 900) bounds each lab/SDK operation.
Output is the E13 upgrade JSON object on stdout; no raw logs are archived.
EOF
}

fail() {
    printf 'yocto release upgrade: %s\n' "$*" >&2
    exit 1
}

if [[ ${1:-} == --help ]]; then usage; exit; fi
[[ $# == 9 ]] || { usage >&2; exit 2; }
(( EUID != 0 )) || fail 'run the SDK installer on an unprivileged disposable lab runner'
format=$1
arch=$2
image_sha256=$4
sdk_sha256=$6
url=$7
index_sha256=$8
case $format in rpm|ipk) ;; *) fail 'expected rpm or ipk';; esac
case $arch in x86_64|aarch64) ;; *) fail 'unsupported guest architecture';; esac
for digest in "$image_sha256" "$sdk_sha256" "$index_sha256"; do
    [[ $digest =~ ^[a-f0-9]{64}$ ]] || fail 'expected authenticated lowercase SHA-256'
done
feed_url_pattern='^https?://[a-zA-Z0-9._:-]+(/[a-zA-Z0-9._:/~%+-]+)*/*$'
[[ $url =~ $feed_url_pattern ]] || fail 'expected a credential-free HTTP(S) feed directory URL'
image=$(realpath -e -- "$3" 2>/dev/null) && [[ -f $image ]] || fail 'missing old QEMU image'
installer=$(realpath -e -- "$5" 2>/dev/null) && [[ -f $installer ]] || fail 'missing new SDK installer'
driver=$(realpath -e -- "$9" 2>/dev/null) || fail 'missing lab transport'
[[ -f $driver && -x $driver ]] || fail 'expected executable lab transport'
seconds=${OBSR_QA_UPGRADE_TIMEOUT_SECONDS:-900}
[[ $seconds =~ ^[1-9][0-9]{0,3}$ ]] || fail 'invalid operation timeout'

bounded() {
    # Share the enclosing cell's process group so its deadline also reaches
    # the guest transport and SDK descendants.
    timeout --foreground --kill-after=10s "${seconds}s" "$@"
}

sha() {
    local sum
    sum=$(sha256sum <"$1") || return
    printf '%s\n' "${sum%% *}"
}

work=$(mktemp -d -- "${TMPDIR:-/tmp}/obsr-yocto-upgrade.XXXXXXXX")
boot_started=false
stop_guest() {
    timeout --foreground --kill-after=5s 60s "$driver" cleanup "$work/vm" >/dev/null 2>&1
}
cleanup() {
    if "$boot_started"; then
        stop_guest || printf 'yocto release upgrade: guest cleanup failed\n' >&2
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -- "$work/vm" "$work/home"

[[ $(sha "$image") == "$image_sha256" ]] || fail 'old QEMU image digest mismatch'
cp --reflink=auto -- "$installer" "$work/installer"
[[ $(sha "$work/installer") == "$sdk_sha256" ]] || fail 'new SDK installer digest mismatch'

boot_started=true
bounded "$driver" boot "$work/vm" scarthgap kvm "$arch" "$image" "$url" >/dev/null 2>&1 \
    || fail 'old-image QEMU/KVM boot failed'

guest() {
    bounded "$driver" exec "$work/vm" /bin/sh -s -- "$@"
}

# Restrict transport output before interpreting the projection. Guest commands
# send tool logs to stderr, separate from the fixed fields on stdout.
guest_helpers=$(dirname -- "${BASH_SOURCE[0]}")
{
    cat -- "$guest_helpers/upgrade-index.sh" || exit
    cat <<'GUEST'
set -eu
umask 077
export LC_ALL=C
unset OFFLINE_ROOT
exec 3>&1 1>&2
format=$1
arch=$2
feed=$3
expected_index=$4
package=obsr-precise-leaf
key=/etc/obsr-release/feed-key.asc
marker=/usr/bin/obsr-release-marker
tmp=$(mktemp -d /tmp/obsr-release-feed.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
test "$(uname -m)" = "$arch"
test -s "$key"
boot_before=$(cat /proc/sys/kernel/random/boot_id)

check_index() {
    index_hash=$(verified_index_sha256 "$1" "$expected_index")
}

case "$format" in
rpm)
    mkdir "$tmp/repos"
    cat >"$tmp/dnf.conf" <<EOF
[main]
reposdir=$tmp/repos
cachedir=$tmp/cache
persistdir=$tmp/state
logdir=$tmp
plugins=0
metadata_expire=-1
keepcache=1
gpgcheck=1
repo_gpgcheck=1
[obsr-release-new]
name=OBSR new release
baseurl=$feed
gpgkey=file://$key
EOF
    installed() {
        test "$(rpm -qf --qf '%{NAME}' "$marker")" = "$package" || return
        rpm -q --qf '%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n' "$package"
    }
    before=$(installed)
    before_marker=$("$marker")
    test "$before_marker" = leaf=baseline
    dnf -c "$tmp/dnf.conf" -y --refresh makecache
    index=$(find "$tmp/cache" -type f -path '*/repodata/repomd.xml' -print)
    check_index "$index"
    dnf -c "$tmp/dnf.conf" -y upgrade "$package"
    check_index "$index"
    after=$(installed)
    ;;
ipk)
    mkdir "$tmp/conf-dir" "$tmp/gnupg"
    gpg --batch --homedir "$tmp/gnupg" --import "$key"
    cat >"$tmp/opkg.conf" <<EOF
dest root /
option lists_dir $tmp/lists
option cache_dir $tmp/cache
option check_signature 1
option signature_type gpg
option gpg_dir $tmp/gnupg
option gpg_trust_level TrustAny
src/gz obsr-release-new $feed
EOF
    # Retain image architecture priorities, but no old feed definitions.
    opkg print-architecture >"$tmp/arches"
    test -s "$tmp/arches"
    awk '
        NF != 3 || $1 != "arch" || $2 !~ /^[[:alnum:]_-]+$/ || $3 !~ /^[0-9]+$/ { exit 1 }
        { print }
    ' "$tmp/arches" >>"$tmp/opkg.conf"
    new_opkg() {
        OPKG_CONF_DIR="$tmp/conf-dir" opkg -f "$tmp/opkg.conf" "$@"
    }
    installed() {
        new_opkg files "$package" | grep -Fxq "$marker" || return
        new_opkg status "$package" >"$tmp/status" || return
        awk -v pkg="$package" '
            $1 == "Package:" && $2 == pkg { found++ }
            $1 == "Status:" && $NF == "installed" { installed++ }
            $1 == "Version:" && NF == 2 { version = $2; versions++ }
            END {
                if (found != 1 || installed != 1 || versions != 1) exit 1
                print version
            }
        ' "$tmp/status"
    }
    before=$(installed)
    before_marker=$("$marker")
    test "$before_marker" = leaf=baseline
    new_opkg update
    index=$tmp/lists/obsr-release-new
    check_index "$index"
    new_opkg upgrade "$package"
    check_index "$index"
    after=$(installed)
    new_opkg compare-versions "$before" '<<' "$after"
    ;;
esac

after_marker=$("$marker")
test "$after_marker" = leaf=changed
test -n "$before" && test -n "$after" && test "$before" != "$after"
boot_after=$(cat /proc/sys/kernel/random/boot_id)
test "$boot_before" = "$boot_after"
printf '%s\n' "$(uname -m)" "$boot_before" "$before" "$before_marker" \
    "$boot_after" "$after" "$after_marker" "$index_hash" >&3
GUEST
} | guest "$format" "$arch" "${url%/}" "$index_sha256" 2>/dev/null \
    | head -c 8193 >"$work/upgrade.txt" || fail 'guest feed upgrade or index trust check failed'

mapfile -t upgrade <"$work/upgrade.txt"
[[ ${#upgrade[@]} == 8 && $(wc -c <"$work/upgrade.txt") -lt 8193 ]] \
    || fail 'invalid package/version observations from guest transport'

sdk=$work/sdk
clean() {
    bounded env -i HOME="$work/home" PATH=/usr/bin:/bin LC_ALL=C SHELL=/bin/bash "$@"
}
clean /bin/bash "$work/installer" -y -d "$sdk" >/dev/null 2>&1 \
    || fail 'authenticated SDK install failed'

cat >"$work/probe.c" <<'C'
#include <stdio.h>

int main(void)
{
    return puts("obsr-yocto-sdk-ok") == EOF;
}
C

clean /bin/bash -s -- "$sdk" "$arch" "$work" >"$work/compiler.txt" 2>/dev/null <<'SDK' \
    || fail 'SDK environment, target compiler, sysroot or ELF check failed'
set -eo pipefail
exec 3>&1 1>&2
sdk=$1
arch=$2
work=$3
shopt -s nullglob
setups=("$sdk"/environment-setup-*)
[[ ${#setups[@]} == 1 ]]
source "${setups[0]}"
: "${CC:?}" "${SDKTARGETSYSROOT:?}"
read -r -a cc <<<"$CC"
compiler=$(command -v "${cc[0]}")
resolved=$(realpath -e -- "$compiler")
target=$("$compiler" -dumpmachine)
sysroot=$(realpath -e -- "$SDKTARGETSYSROOT")
target_pattern="^${arch}-[a-zA-Z0-9_.+]+-linux(-[a-zA-Z0-9_.+-]+)?$"
[[ $target =~ $target_pattern ]]
[[ $compiler == "$sdk"/sysroots/*/usr/bin/"$target"/"$target"-gcc ]]
[[ $resolved == "$sdk"/sysroots/* ]]
[[ $sysroot == "$sdk"/sysroots/* && -d $sysroot ]]
[[ $(realpath -e -- "$("$compiler" "${cc[@]:1}" -print-sysroot)") == "$sysroot" ]]
"$compiler" "${cc[@]:1}" -o "$work/probe" "$work/probe.c"
readelf -h -- "$work/probe" >"$work/elf"
elf_class=$(sed -n 's/^[[:space:]]*Class:[[:space:]]*//p' "$work/elf")
elf_machine=$(sed -n 's/^[[:space:]]*Machine:[[:space:]]*//p' "$work/elf")
case "$arch" in
    x86_64) [[ $elf_machine == 'Advanced Micro Devices X86-64' ]];;
    aarch64) [[ $elf_machine == AArch64 ]];;
esac
[[ $elf_class == ELF64 ]]
printf '%s\n' "${compiler#"$sdk/"}" "$target" "${sysroot#"$sdk/"}" \
    "$elf_class" "$elf_machine" >&3
SDK
mapfile -t compiler <"$work/compiler.txt"
[[ ${#compiler[@]} == 5 ]] || fail 'invalid SDK compiler observations'

program_sha=$(sha "$work/probe")
guest_program=/tmp/obsr-sdk-probe
bounded "$driver" copy "$work/vm" "$work/probe" "$guest_program" >/dev/null 2>&1 \
    || fail 'cannot copy SDK executable to upgraded guest'
guest "$guest_program" "$program_sha" "${upgrade[4]}" 2>/dev/null <<'GUEST' \
    | head -c 8193 >"$work/runtime.txt" || fail 'SDK executable failed in upgraded guest'
set -eu
program=$1
hash=$(sha256sum <"$program")
test "${hash%% *}" = "$2"
boot=$(cat /proc/sys/kernel/random/boot_id)
test "$boot" = "$3"
chmod 700 "$program"
output=$("$program")
test "$output" = obsr-yocto-sdk-ok
printf '%s\n' "$boot" "${hash%% *}" "$output"
GUEST
mapfile -t runtime <"$work/runtime.txt"
[[ ${#runtime[@]} == 3 && $(wc -c <"$work/runtime.txt") -lt 8193 ]] \
    || fail 'invalid guest SDK runtime observations'

stop_guest || fail 'cannot clean up the upgraded guest'
boot_started=false
jq -n \
    --arg format "$format" --arg arch "${upgrade[0]}" \
    --arg image "$image_sha256" --arg sdk "$sdk_sha256" --arg index "${upgrade[7]}" \
    --arg old_boot "${upgrade[1]}" --arg old_version "${upgrade[2]}" --arg old_marker "${upgrade[3]}" \
    --arg new_boot "${upgrade[4]}" --arg new_version "${upgrade[5]}" --arg new_marker "${upgrade[6]}" \
    --arg compiler "${compiler[0]}" --arg target "${compiler[1]}" --arg sysroot "${compiler[2]}" \
    --arg elf_class "${compiler[3]}" --arg machine "${compiler[4]}" --arg binary "$program_sha" \
    --arg sdk_boot "${runtime[0]}" --arg guest_binary "${runtime[1]}" --arg output "${runtime[2]}" '
    {
        format: $format, guest_arch: $arch, package: "obsr-precise-leaf",
        baseline_image_sha256: $image, new_sdk_sha256: $sdk, feed_index_sha256: $index,
        before: {boot_id: $old_boot, version: $old_version, marker: $old_marker},
        after: {boot_id: $new_boot, version: $new_version, marker: $new_marker},
        sdk: {
            boot_id: $sdk_boot, compiler: $compiler, target: $target, sysroot: $sysroot,
            elf_class: $elf_class, elf_machine: $machine, executable_sha256: $binary,
            guest_executable_sha256: $guest_binary, output: $output
        }
    }'
