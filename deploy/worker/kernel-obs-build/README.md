# Build a project `kernel-obs-build` package

Each directory is an independent RFC-0010 source recipe. Build it in an
x86_64 container or chroot against the project's distribution repositories.
Debian calls the binary architecture `amd64`. Install build dependencies
from the same repositories into the isolated build root **before** building.
The recipes do not download a kernel, use the build host's kernel release,
or put the OBSR agent into the initrd.

## Bootstrap in OBSR

1. Create a separate bootstrap project with a repository (for example,
   `bootstrap`) for `x86_64`. Add the matching distribution binary repositories
   as repository paths. For RPM use the full distribution configuration from a
   VM-free base, not just the format selector in `rpm/bootstrap.prjconf`.
   Neither the base nor its inherited paths may select `kernel-obs-build` in
   `VMinstall`. In particular, don't use the existing Leap/SLFO staging seed
   configuration unmodified as this base.
2. Route the bootstrap project to a container build pool and set the project's
   isolation policy to `any` so it can use that pool. Do this only for the
   bootstrap project, not for consumers. Save the format's `bootstrap.prjconf`
   as `_config` (merge it with the distribution configuration if needed).
   Inspect `osc buildconfig PROJECT bootstrap` before triggering builds: the
   effective `VMinstall` must not select this package, directly or through
   dependency expansion. The same requirement applies to repositories
   building the kernel and initrd generation tools.
3. Create the source package `kernel-obs-build` in the bootstrap project, then
   check it out with `osc checkout PROJECT kernel-obs-build`. Copy the source
   files below into that working copy, then `osc add FILE...` and
   `osc commit -m 'Import RFC-0010 kernel-obs-build recipe'`. Do not upload
   `*.prjconf` as package sources or upload previously built binaries.

   | Format | Files to import |
   | --- | --- |
   | RPM | The spec and all files it names in `Source` declarations |
   | Debian | The `.dsc` from `dpkg-buildpackage -us -uc -S` in the `debian/` recipe directory, plus **every** attachment in the `.dsc`; do not upload only the `debian/` packaging tree |
   | Arch | `PKGBUILD` and all its local `source` files |
   | Alpine | `APKBUILD` and all its local `source` files |

4. After the bootstrap build publishes a complete and verified binary, add
   `<path project="PROJECT" repository="bootstrap"/>` to the consumer
   repository in `_meta` and add the corresponding `consumer.prjconf`
   directive to the consumer's `_config`. Inspect the effective build config
   and buildinfo: the **actual** `kernel-obs-build` binary must be the one from
   the bootstrap repository, in `VMinstall`. Move aside older candidates on the
   consumer's path before switching. Do not add `VMinstall` to the bootstrap
   project or mark actual kernel dependencies `notmeta`.

The bootstrap build does not enable any worker capabilities. Use only formats
supported by the deployed worker when configuring native KVM consumers.
Before upgrading RPM consumers to this boot contract, publish a verified
replacement that contains both early tools on the consumer's build path.

## Native build and inspection

Use a clean build root with only the selected target kernel installed. Run the
packaging commands as a regular build user, with a private work tree. Run any
dependency installation and package-manager triggers when provisioning that
build root. The target image and its matching module tree must be readable by
the build user.

- **RPM:** copy the files declared by `Source` to the RPM build tree's
  `SOURCES` directory, then run `rpmbuild -ba kernel-obs-build.spec`. Inspect
  with `rpmlint "$rpm"`, `rpm -qp "$rpm"`, `rpm -qplv "$rpm"` and `lsinitrd`
  on the extracted initrd.
- **Debian:** run `dpkg-buildpackage -us -uc -S` from the recipe directory.
  Unpack the resulting source with `dpkg-source -x "$dsc" clean-tree`, then
  run `dpkg-buildpackage -us -uc -b` in `clean-tree`. Inspect with
  `lintian "$changes"`, `dpkg-deb -I "$deb"`, `dpkg-deb -c "$deb"` and
  `lsinitramfs` on the extracted initrd.
- **Arch:** run `makepkg --cleanbuild`; inspect the resulting `.pkg.tar.zst`
  with `namcap PKGBUILD "$pkg"`, `bsdtar -tvf "$pkg"`, and
  `lsinitcpio -a` on the extracted initrd. Makepkg 7.1 rejects root
  dotfiles by default. The recipe allows only the two required boot files
  in that check; unrelated dotfiles and other makepkg checks still fail
  as usual. Namcap's no-ELF warning for the outer package is left visible
  (the kernel is a bzImage).
- **Alpine:** provision an `abuild` signing key in the isolated build root
  (`abuild-keygen -a`, then trust its public key in that root). Run
  `abuild validate` and `abuild -d`; `linux-firmware-none` satisfies the
  kernel's firmware dependency for the virtual devices used here.
  Verify the signature with `apk verify "$apk"` and check the payload with
  `tar --ignore-zeros -tvzf "$apk"` (GNU tar reads all APK v2 streams).
  APK v2 installation skips leading-dot entries, so `apk add` and
  `apk manifest` do not expose these boot files. The KVM boot path reads them
  directly from the frozen package archive rather than installing the package.
  List the extracted initrd with `gzip -dc "$initrd" | cpio -itv`.

For every sample, record the source revision, effective project config,
distribution repository baseline, resolved kernel package version, kernel
release and SHA-256 of the package, kernel and initrd. Check all of the following
before selecting the package for a consumer:

- The native package header (or `.PKGINFO`) names `kernel-obs-build` and
  identifies the target architecture, not `all`, `any` or `noarch`.
- Count members in the package listing **before** extracting: exactly one
  regular `./.build.kernel.kvm` and `./.build.initrd.kvm` at the package root
  (the leading `./` is optional). They are nonempty, not links, and no larger
  than 128 MiB and 512 MiB respectively. Debian/Arch lint exceptions are
  limited to diagnostics for these two root entries.
- The kernel is an x86 bzImage with the selected release. Check its
  configuration for devtmpfs, proc, sysfs, and serial console support.
  Check `virtio_pci`, `virtio_blk`, `vmw_vsock_virtio_transport` and `ext4`
  against that release's `modules.builtin` or the packaged module files,
  transitive dependencies and module indexes. There must be no other release
  in the initrd.
- Inspect the loader, symlink targets and libraries of `modprobe` and
  `mkfs.ext4`. They must already be available when `rdinit=/obsr/runner`
  bypasses `/init`. Leave the entire `/obsr` namespace to the agent overlay.
  Do not run tools from an untrusted downloaded archive on the host.

Keep RPM, Debian, Arch and Alpine staging publish and VM consumer results
separate from native package build results. Only the staging VM build checks
guest driver registration, the vsock handshake and the running kernel release.

## RPM source selection

The staging seed pins an RPM from `SUSE:SLFO:1.2/standard/x86_64`.
The availability of its header is not evidence of either a matching lock
digest or a complete initrd. The separate
[stock Leap sample](../kernel-obs-build-initrd.md) lacks `mkfs.ext4`
and does not provide evidence of the required vsock driver.

Use the RPM recipe here as the replacement source. A local example built
against openSUSE Leap 16.0 OSS (`kernel-default-6.12.0-160000.43.1.x86_64`)
produced `kernel-obs-build-1-0.x86_64` for kernel release
`6.12.0-160000.43-default`. Its RPM SHA-256 was
`5713da5a63ad9d30e71cf17311098ac00a9c9cd1a15d8a9c5ac058abeaeecb22`.
The archive contained the four required drivers (built in or loadable), and
both early tools ran from the unpacked initrd. `rpmlint` reported `no-binary`
and root-path/FHS diagnostics for the boot images; neither diagnostic was
suppressed. This was a local package check, not a staging publication or VM
boot. Publish a freshly verified package in your RPM bootstrap repository and
verify its object digest on the consuming path before upgrading the worker:
the worker no longer adds missing tools to the initrd.
