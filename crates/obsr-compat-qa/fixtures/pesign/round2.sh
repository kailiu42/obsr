#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 ROUND1_DIR SIGNATURE_ARCHIVE OUTPUT" >&2; exit 2; }
fixture=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source-path=SCRIPTDIR
# shellcheck source=toolchain.sh
source "$fixture/toolchain.sh"

first=$(realpath -- "$1")
signatures=$(realpath -- "$2")
mkdir -p -- "$3"
output=$(realpath -- "$3")
[[ ! -e $output/rpms && ! -e $output/round2.log && ! -e $output/toolchain.tsv ]] || {
    echo "round2 output already exists: $output" >&2; exit 1;
}
[[ -r /dev/kvm && -w /dev/kvm ]] || { echo "round2 requires /dev/kvm" >&2; exit 1; }
kver=${OBSR_PESIGN_GUEST_KVER:-$(uname -r)}
kernel=/boot/vmlinuz-$kver
[[ -r $kernel && -d /usr/lib/modules/$kver ]] || {
    echo "round2 requires $kernel and /usr/lib/modules/$kver (set OBSR_PESIGN_GUEST_KVER)" >&2
    exit 1
}

# The host stages only the expected public build products. In particular,
# neither the certificate's source directory nor the signer directory is shared.
name=obsr-pesign-fixture
signing_paths=(
    usr/lib/obsr-pesign/fixture.efi.sig
    usr/lib/obsr-pesign/fixture.ko.sig
)
actual_paths=$(cpio -it --quiet <"$signatures" | sed 's|^\./||' | LC_ALL=C sort)
if [[ $actual_paths != "$(printf '%s\n' "${signing_paths[@]}")" ]]; then
    echo "signature archive does not contain exactly the two detached fixture signatures" >&2
    exit 1
fi
image=$(toolchain_image "$fixture" repack)
work=$(mktemp -d)
container=
cleanup() {
    if [[ $container ]]; then podman rm "$container" >/dev/null; fi
    find "$work/root" -type d -exec chmod u+rwx -- {} +
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir "$work/root" "$work/result"
container=$(podman create --pull=never --network=none "$image")
podman export "$container" | tar -xf - --no-same-owner -C "$work/root"
# Extracted files are owned by the host user. The fixture runs as guest root;
# local set-id bits would instead switch mount/umount to the host's numeric UID.
find "$work/root" -type f -perm /6000 -exec chmod a-s -- {} +
install -m 755 "$fixture/guest-init.sh" "$work/root/obsr-repack-init"
sources=$work/root/usr/src/packages/SOURCES
mkdir -p "$sources"
cp -- "$first/rpms/"{"$name-1-1.x86_64.rpm","$name-pass-1-1.noarch.rpm","$name-1-1.src.rpm"} \
      "$first/other/"{"$name.cpio.rsasign",pesign-repackage.spec,pesign-repackage.changes} "$sources/"
cp -- "$signatures" "$sources/$name.cpio.rsasign.sig"

# Two disposable local disks; no network, passthrough device, or host filesystem share.
size=$(du -sm "$work/root")
mke2fs -q -t ext4 -m 0 -L obsr-pesign-root -d "$work/root" "$work/root.ext4" "$((${size%%[[:space:]]*} + 384))M"
mke2fs -q -t ext4 -m 0 -L obsr-pesign-out "$work/out.ext4" 32M
dracut --force --no-hostonly --no-hostonly-cmdline --modules 'base rootfs-block' \
    --add-drivers 'virtio_blk ext4' --kver "$kver" "$work/initrd"
if ! timeout --kill-after=5 180 qemu-system-x86_64 -no-user-config -nodefaults \
    -machine q35,accel=kvm -cpu host -m 768 -smp 2 \
    -display none -serial stdio -nic none -no-reboot \
    -kernel "$kernel" -initrd "$work/initrd" \
    -append 'root=LABEL=obsr-pesign-root rootfstype=ext4 rw init=/obsr-repack-init console=ttyS0 selinux=0 rd.shell=0' \
    -drive "file=$work/root.ext4,format=raw,if=virtio" \
    -drive "file=$work/out.ext4,format=raw,if=virtio" \
    >"$output/round2.log" 2>&1; then
    tail -n 40 "$output/round2.log" >&2
    exit 1
fi

if [[ $(debugfs -R 'cat /exit-status' "$work/out.ext4") != 0 ]]; then
    tail -n 40 "$output/round2.log" >&2
    echo "pesign-repackage did not exit successfully in the guest" >&2
    exit 1
fi
mkdir "$work/result/rpms"
for rpm in "$name-1-1.x86_64.rpm" "$name-pass-1-1.noarch.rpm" "$name-1-1.src.rpm"; do
    debugfs -R "dump /rpms/$rpm \"$work/result/rpms/$rpm\"" "$work/out.ext4" >&2
    [[ -s $work/result/rpms/$rpm ]] || { echo "guest did not export $rpm" >&2; exit 1; }
done
debugfs -R "dump /toolchain.tsv \"$work/result/toolchain.tsv\"" "$work/out.ext4" >&2
mv -- "$work/result/rpms" "$output/"
{
    printf 'kind\tidentity\tsha256\n'
    printf 'repack\t%s\t%s\n' "$image" "$(podman image inspect --format '{{.Id}}' "$image")"
    sha256sum "$kernel" "$work/initrd" | awk \
        'NR == 1 { printf "guest-kernel\t%s\t%s\n", $2, $1 }
         NR == 2 { printf "guest-initrd\tinitrd\t%s\n", $1 }'
    cat -- "$work/result/toolchain.tsv"
} >"$output/toolchain.tsv"
