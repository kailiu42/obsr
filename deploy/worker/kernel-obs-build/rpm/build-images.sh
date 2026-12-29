#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
export LC_ALL=C
export PATH="/usr/sbin:/sbin:$PATH"
umask 022

fail() {
    echo "kernel-obs-build: $*" >&2
    exit 1
}

conf=$1
dest=$2
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Use the kernel-default payload, not a /boot alias or the running kernel.
[[ $(rpm -q --qf '%{NAME}.%{ARCH}\n' kernel-default) == kernel-default.x86_64 ]] ||
    fail 'expected exactly one installed x86_64 kernel-default package'
rpm -ql kernel-default > "$work/owned"
mapfile -t kernels < <(grep -Ex '/usr/lib/modules/[^/]+-default/vmlinuz' "$work/owned")
(( ${#kernels[@]} == 1 )) || fail 'expected exactly one kernel-default vmlinuz'
kernel=${kernels[0]}
modules=${kernel%/vmlinuz}
release=${modules##*/}

owned_file() {
    grep -Fxq -- "$1" "$work/owned" &&
        [[ -f $1 && ! -L $1 && -r $1 && -s $1 ]] ||
        fail "not a readable, nonempty kernel-default file: $1"
}

check_image() {
    local path=$1 limit=$2
    [[ -f $path && ! -L $path && -s $path ]] || fail "missing or empty image: $path"
    (( $(stat -c '%s' "$path") <= limit )) || fail "$path exceeds $limit bytes"
}

owned_file "$kernel"
check_image "$kernel" $((128 * 1024 * 1024))
case "$(file -b -- "$kernel")" in
    *'x86 boot executable'*bzImage*"version $release "*) ;;
    *) fail "kernel image does not report release $release" ;;
esac
owned_file "$modules/config"
for option in X86_64 BLK_DEV_INITRD RD_GZIP DEVTMPFS PROC_FS SYSFS TTY SERIAL_8250_CONSOLE; do
    grep -Fxq "CONFIG_${option}=y" "$modules/config" ||
        fail "$release needs CONFIG_${option}=y"
done

# Generate indexes in private staging, even when the kernel's RPM scriptlets
# did not run. Link the read-only module payload rather than copying it all.
input=$work/input
staged_modules=$input$modules
mkdir -p "$staged_modules"
ln -s "$modules/kernel" "$staged_modules/kernel"
for index in modules.builtin modules.builtin.modinfo modules.order; do
    owned_file "$modules/$index"
    cp -- "$modules/$index" "$staged_modules/"
done
depmod --all --config /dev/null --basedir "$input" "$release"

# Normalize kmod's dependency plan across the two roots. Comparing them after
# dracut catches missing dependencies even if depmod indexed a partial tree.
module_plan() {
    local root=$1 driver=$2 plan action path
    plan=$(modprobe --dirname "$root" --set-version "$release" --config /dev/null \
        --ignore-install --show-depends -- "$driver") ||
        fail "$driver is unavailable for $release in $root"
    [[ -n $plan ]] || fail "no kmod dependency plan for $driver in $root"
    while read -r action path; do
        case $action in
            builtin)
                printf 'builtin %s\n' "$path"
                ;;
            insmod)
                [[ $path == "$root$modules/"* && -f $path && -s $path ]] ||
                    fail "missing $release module: $path"
                if [[ $root == "$input" ]]; then
                    owned_file "${path#"$root"}"
                fi
                printf 'insmod %s\n' "${path#"$root"}"
                ;;
            *) fail "unexpected kmod action for $driver: $action" ;;
        esac
    done <<< "$plan" | sort -u
}

drivers=(virtio_pci virtio_blk vmw_vsock_virtio_transport ext4)
loadable=()
for driver in "${drivers[@]}"; do
    module_plan "$input" "$driver" > "$work/$driver.input"
    if ! grep -Fxq "builtin $driver" "$work/$driver.input"; then
        loadable+=("$driver")
    fi
done
driver_args=()
if (( ${#loadable[@]} )); then
    driver_args=(--add-drivers "${loadable[*]}")
fi

# The worker owns /obsr and creates it when it injects its runner.
mkdir -p "$work"/{conf.d,mountpoints/{dev,proc,sys},unpacked}
initrd=$work/.build.initrd.kvm
: > "$work/dracut.log"
DRACUT_NO_MKNOD=1 dracut --conf "$conf" --confdir "$work/conf.d" \
    --tmpdir "$work" --logfile "$work/dracut.log" \
    --no-hostonly --no-hostonly-cmdline --no-hostonly-default-device \
    --kver "$release" --kmoddir "$staged_modules" "${driver_args[@]}" \
    --no-early-microcode --gzip --nostrip --reproducible \
    --include "$work/mountpoints" / "$initrd"

check_image "$initrd" $((512 * 1024 * 1024))
root=$work/unpacked
(cd "$root" && gzip -dc "$initrd" | cpio -id --quiet --no-absolute-filenames --no-preserve-owner)
for dir in dev proc sys; do
    [[ -d $root/$dir && ! -L $root/$dir ]] || fail "initramfs lacks directory /$dir"
done
[[ ! -e $root/obsr && ! -L $root/obsr ]] || fail 'initramfs must leave /obsr to the worker'
for index in modules.builtin modules.builtin.bin modules.dep modules.dep.bin; do
    [[ -f $root$modules/$index ]] || fail "initramfs lacks $release/$index"
done
for driver in "${drivers[@]}"; do
    module_plan "$root" "$driver" > "$work/$driver.image"
    diff -u "$work/$driver.input" "$work/$driver.image" ||
        fail "initramfs module closure differs for $driver"
done

# The loader can fall back to libraries in the build root: reject any such
# resolution so the test proves that the image carries its own closure.
loader=$root/lib64/ld-linux-x86-64.so.2
image_file() {
    local resolved
    resolved=$(realpath -e -- "$1") && [[ $resolved == "$root/"* && -s $resolved ]] ||
        fail "initramfs lacks a self-contained file at ${1#"$root"}"
}
image_file "$loader"
for tool in /sbin/modprobe /sbin/mkfs.ext4; do
    image_file "$root$tool"
    if [[ ! -x $root$tool ]] || ! cmp -s "$tool" "$root$tool"; then
        fail "initramfs lacks the native executable $tool"
    fi
    libraries=$("$loader" --inhibit-cache --library-path "$root/usr/lib64" --list "$root$tool") ||
        fail "cannot resolve initramfs libraries for $tool"
    while read -r _ arrow library _; do
        if [[ $arrow == '=>' ]]; then
            image_file "$library"
        fi
    done <<< "$libraries"
done

install -Dm0644 "$kernel" "$dest/.build.kernel.kvm"
install -Dm0644 "$initrd" "$dest/.build.initrd.kvm"
