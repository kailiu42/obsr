# Inspected project initramfs: openSUSE Leap 16.0, x86_64

Sample: [kernel-obs-build-6.12.0-160000.43.1.x86_64.rpm](https://download.opensuse.org/distribution/leap/16.0/repo/oss/x86_64/kernel-obs-build-6.12.0-160000.43.1.x86_64.rpm)
from the Leap 16.0 OSS repository. `rpm -qp` reported
`kernel-obs-build-6.12.0-160000.43.1.x86_64` (no explicit epoch).

| Input | SHA-256 |
| --- | --- |
| RPM | `2f4c5ce53101b0f1e276580a1a02b67f447c322a69b2004495fbdc31d5aa2794` |
| `.build.kernel.kvm` | `40dc0c3425f9668a8d8e259c2cd21d63fe42179dd8b9cfd58973716b9ba99a6e` |
| `.build.initrd.kvm` | `0e99faa9cfc561c61a481ccc538222a8cd57a6ff8ce6555fe34acee5e5865bed` |

The kernel is an x86 bzImage, release `6.12.0-160000.43-default`.
`zstd -lv` reports one checksummed Zstandard frame (14,926,860 compressed
bytes, 8 MiB window, no dictionary), containing a dracut cpio archive.
The RPM also contains `.build.cmdline.kvm`, `.build.console.kvm`, and
`.build.hostarch.kvm`, but no separate modules. The console hint is
`virtio`; neither the hint nor the project cmdline controls the worker's QEMU
command line.

| Item | Archive evidence |
| --- | --- |
| `modprobe` | `/sbin` → `usr/sbin`; `/usr/sbin/modprobe` → `../bin/kmod`; `/usr/bin/kmod` is executable ELF64, with interpreter `/lib64/ld-linux-x86-64.so.2` (`/lib64` → `usr/lib64`). |
| Loader closure | The archive resolves `libzstd.so.1`, `liblzma.so.5`, `libz.so.1`, `libcrypto.so.3`, `libc.so.6`, and the transitive `libjitterentropy.so.3` in `/usr/lib64`. The cache and `/etc/ld.so.conf` are present; the latter adds `/usr/local/lib64` and `/usr/local/lib` and includes `/etc/ld.so.conf.d/*.conf`; no such directory was in this sample. |
| Module metadata and config | `modules.{builtin,builtin.bin,dep,dep.bin}` under `/usr/lib/modules/6.12.0-160000.43-default`; vendor snippets under `/usr/lib/modprobe.d`. |
| `mkfs.ext4` | Neither a `mkfs.ext4` entry nor its usual `mke2fs` target exists in the archive. Formatting a new disk requires the frozen project's tool closure. |
| Drivers | `virtio_pci` is listed in `modules.builtin`; `virtio_blk.ko.zst` and `ext4.ko.zst` are in the archive and in `modules.dep`. `ext4` depends on `crc16`, `mbcache`, and `jbd2`. Neither `modules.builtin` nor `modules.dep` lists the virtio-vsock transport. |

Reproduce in an empty directory as an unprivileged user: use `rpm -qpl`,
`rpm2cpio … | cpio -id --no-absolute-filenames`, `sha256sum`, `file`,
`zstd -lv`, and `lsinitrd`. For ELF evidence, copy the listed regular files
out of the cpio stream and use `readelf -l -d`; inspect symlink targets from
the archive listing. Do not run `ldd`, executables, or scripts from the image.

This is static evidence for one RPM, not a guest boot result. The absent
virtio-vsock registration evidence prevents treating this stock sample as an
enablement pass for the mandatory vsock transport. Confirm the transport from
matching project boot inputs at the live acceptance gate; no host component or
alternate transport is substituted.
