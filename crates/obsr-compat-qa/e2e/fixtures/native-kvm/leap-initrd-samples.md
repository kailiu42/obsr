# Static evidence: Leap 16.0 `kernel-obs-build`

Independently inspected the original Leap OSS RPMs, without running their
payloads. These are archive observations, **not** successful guest boots.

| RPM source | NEVRA |
| --- | --- |
| [Leap OSS x86_64](https://download.opensuse.org/distribution/leap/16.0/repo/oss/x86_64/kernel-obs-build-6.12.0-160000.43.1.x86_64.rpm) | `kernel-obs-build-0:6.12.0-160000.43.1.x86_64` |
| [Leap OSS aarch64](https://download.opensuse.org/distribution/leap/16.0/repo/oss/aarch64/kernel-obs-build-6.12.0-160000.43.1.aarch64.rpm) | `kernel-obs-build-0:6.12.0-160000.43.1.aarch64` |

| Input | x86_64 SHA-256 | aarch64 SHA-256 |
| --- | --- | --- |
| RPM | `2f4c5ce53101b0f1e276580a1a02b67f447c322a69b2004495fbdc31d5aa2794` | `2affe0c598ad51f1fa9a470b2c4b59344dce055fd5bfcfedf02334ef978335d7` |
| `.build.kernel.kvm` | `40dc0c3425f9668a8d8e259c2cd21d63fe42179dd8b9cfd58973716b9ba99a6e` | `56b65d58ff8449cd76f59076560ca1972adab1a770119a70b122797c2bc2083c` |
| `.build.initrd.kvm` | `0e99faa9cfc561c61a481ccc538222a8cd57a6ff8ce6555fe34acee5e5865bed` | `0eb58991c7fd9ea924286b2762b71cf0926c926935a2a4517e1a2827f3e26c84` |

| Item | x86_64 | aarch64 |
| --- | --- | --- |
| Kernel ISA (`file`) | Linux x86 bzImage | Linux ARM64 Image, LE, 4 KiB pages |
| `modprobe` | `/sbin` → `usr/sbin`; `usr/sbin/modprobe` → `../bin/kmod`; executable `usr/bin/kmod`, ELF64 x86-64 | Same link chain; executable `usr/bin/kmod`, ELF64 AArch64 |
| Interpreter | `/lib64/ld-linux-x86-64.so.2` → `usr/lib64/ld-linux-x86-64.so.2` via `/lib64` | `/lib/ld-linux-aarch64.so.1` → `usr/lib/ld-linux-aarch64.so.1` via `/lib` |
| `mkfs.ext4` | Neither `mkfs.ext4` nor `mke2fs` is in the archive | Same |

For both architectures, `readelf -l -d` and the archive modes and link
listings establish the static `modprobe` closure. The interpreter is
executable. The libraries in `usr/lib64` are:

| SONAME | Regular member | Additional library dependencies besides libc/loader |
| --- | --- | --- |
| `libzstd.so.1` | `libzstd.so.1.5.7` | — |
| `liblzma.so.5` | `liblzma.so.5.8.1` | — |
| `libz.so.1` | `libz.so.1.2.13` | — |
| `libcrypto.so.3` | `libcrypto.so.3.5.0` | `libjitterentropy.so.3`, `libz.so.1` |
| `libc.so.6` | `libc.so.6` | — |
| `libjitterentropy.so.3` | `libjitterentropy.so.3.6.3` | — |

Under `usr/lib/modules/6.12.0-160000.43-default`, both samples list
`virtio_pci.ko` in `modules.builtin` and `virtio_blk.ko.zst` and `ext4.ko.zst`
in `modules.dep`. Neither listing contains the virtio-vsock transport.
Static closure inspection is not a runtime test: these samples establish
which early tool is missing, but do not demonstrate that the transport can
start. A real RPM build on each architecture is still required before
using it for enablement. Do not substitute a host tool or kernel to pass.

Reproduce using `native-kvm.sh initrd-inventory` as an unprivileged user.
Inspect the full list for candidate paths, modes, link targets, and the
absence of `mkfs.ext4`/`mke2fs`. With the original initrd in a private
scratch directory, use `lsinitrd -f usr/bin/kmod "$initrd" > kmod.elf` and
`readelf -h -l -d kmod.elf`; repeat for the listed regular loader/library
members, inspecting `NEEDED` transitively. Use `lsinitrd -f` for module indices
as well. Do not run `ldd` or any file from the image.
