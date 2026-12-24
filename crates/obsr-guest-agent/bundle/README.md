# KVM runner and fallback releases

Build `obsr-guest-agent` as a static Linux executable for `x86_64` or
`aarch64`, for example with `cargo build --release -p obsr-guest-agent
--target x86_64-unknown-linux-musl` and the matching target toolchain.
The container executable `obsr-builder-runner` is not a KVM guest entry point.

Run `build.sh` separately for each release artifact. It requires Bash, GNU
coreutils, `readelf`, `jq`, Python 3, and OpenSSL with Ed25519 support:

```sh
./build.sh runner runner-v2 TOOL_ROOT STATIC_GUEST_AGENT PROFILE_JSON MODPROBE MKFS_EXT4 RUNNER_NOTICES ED25519_KEY
./build.sh fallback fallback-v2 x86_64 BZIMAGE MATCHING_INITRD FALLBACK_NOTICES ED25519_KEY
```

Use `aarch64` with an uncompressed `Image` for an Arm fallback. The initrd
must be a Linux initramfs compatible with its exact kernel. The boot drivers
must be built in or available with their dependency indexes under
`/lib/modules/<kernel-release>` in that base initrd. Do not put kernel
modules, `/init`, or `/obsr` in `TOOL_ROOT`.

`TOOL_ROOT` is a curated guest filesystem, not the packaging host root. It
contains `/usr/bin/rpm`, `/usr/bin/rpmdb`, and `/usr/bin/chroot`, plus the
loaders, libraries, and runtime configuration for those tools and the supplied
`modprobe` and `mkfs.ext4`. Include the RPM macros and popt configuration:
on Leap, RPM uses `rpmpopt-*` to dispatch `rpm --initdb` to `rpmdb`.
Symlinks must resolve inside the signed overlay. Tooling paths must not mask
the base initramfs's kernel module tree. Include license notices for each
artifact's contents.

`PROFILE_JSON` contains `id`, `bootstrap_id`, `bootstrap_sha256` (64 hex
digits), and `architecture`. The packaging script includes it as
`/obsr/profile`, with the same fields in the runner manifest.

The runner directory contains `runner.newc`, the fallback directory contains
`kernel` and `initrd`, and both contain `notices`, `manifest.json`, and the
detached binary `manifest.ed25519` signature over the exact manifest bytes.
Publish both directories read-only to workloads. Configure the worker with
the two directories and the corresponding public key (64 hex digits). For
local builds using one release directory, place the two artifacts in its
`runner/` and `fallback/` subdirectories.
