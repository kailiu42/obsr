// SPDX-License-Identifier: GPL-2.0-or-later
//! Replay an already-signed Leap 16.0 pesign follow-up through the worker daemon.
//!
//! Run as root on a disposable x86_64 Linux KVM worker with accessible `/dev/kvm`,
//! QEMU, ext4 tools, the deployed obs-build package (`/usr/bin/build` and
//! `/usr/lib/build`), and obs-build-compatible boot files (for example
//! `/boot/kernel.obs.guest` and `/boot/initrd.obs.guest` from `kernel-obs-build`).
//! Allow at least 3 GiB of RAM and 6 GiB of space for the worker's temporary
//! files and cache.
//! Also install RPM, cpio, OpenSSL, Perl, and `sbverify` (sbsigntools) on the host.
//! Building this test from source requires the workspace's Rust toolchain and
//! `protoc`. From a root shell in that environment:
//!
//! ```text
//! OBSR_PESIGN_KVM_FIXTURE=/absolute/path/to/public-fixture \
//!   cargo test --locked -p obsr-worker --test pesign_kvm -- --ignored --nocapture
//! ```
//!
//! Provision the fixture separately with an isolated **test-only** OBS signer.
//! Use [pesign-obs-integration c99462c] (the [pinned Leap RPM]). Build a tiny
//! `obsr-pesign-fixture` 1-1 RPM set on Leap: the x86_64 RPM carries an unsigned
//! kernel module `usr/lib/obsr-pesign-fixture/test.ko` and a genuine unsigned
//! PE/COFF EFI application `usr/lib/obsr-pesign-fixture/test.efi`. The noarch
//! `obsr-pesign-fixture-exempt` subpackage can carry just a text file. Keep the
//! original source RPM too. In the original spec's install phase, set
//! `BRP_PESIGN_FILES='*.ko *.efi'` and
//! `BRP_PESIGN_PACKAGES='obsr-pesign-fixture-1-1[.]x86_64[.]rpm$'`; leave
//! compression, GRUB reservation, custom macros and extra copied sources unset.
//! Do not request or provide `_projectcert.crt` in this first build: the unedited
//! BRP recipe must have an empty certificate block so the replay needs the RPC
//! certificate. Sign the BRP archive off-worker with the OBS sign client's
//! `-O -h sha256 --bulk-cpio` mode and a disposable RSA key, as upstream
//! `bs_signer` does. Export only the public PEM and detached signature archive,
//! never any signing credentials. The fixture layout is:
//!
//! ```text
//! project-cert.pem
//! modsign-verify                           # unmodified script from c99462c
//! buildinfo.xml                            # expanded Leap build configuration
//! rpms/<bdep binary attribute>             # local resolved root RPMs
//! sources/pesign-repackage.spec            # unmodified BRP output
//! sources/pesign-repackage.changes
//! sources/obsr-pesign-fixture.cpio.rsasign
//! sources/obsr-pesign-fixture.cpio.rsasign.sig
//! sources/obsr-pesign-fixture-1-1.x86_64.rpm
//! sources/obsr-pesign-fixture-1-1.src.rpm
//! sources/obsr-pesign-fixture-exempt-1-1.noarch.rpm
//! ```
//!
//! Use the Leap 16.0 spec build root resolution: `buildinfo.xml` must retain
//! the original package's `srcmd5` plus the full expanded `config` and ordered
//! `bdep`s (including preinstall/vminstall flags and a usable `kernel-obs-build`
//! where required by the config). The root needs the pinned pesign integration
//! RPM, pesign, OpenSSL, mozilla-nss-tools, rpm-build and their dependencies.
//! Each `bdep` must identify its local RPM by the `binary` attribute (including
//! the `.rpm` suffix) and provide `name`, `project`, `repository`, `package`,
//! `repoarch` and `hdrmd5`. Preserve the header checksums from the resolution,
//! and supply those exact RPMs. The test fills in the verified follow-up source
//! checksum, sets the original and follow-up recipe filenames, and acquires
//! the certificate only through the attempt's lease. It does not sign anything.
//!
//! [pesign-obs-integration c99462c]: https://github.com/openSUSE/pesign-obs-integration/tree/c99462c49af91c9cdcfda5f68bf2ec05ccfb98d0
//! [pinned Leap RPM]: https://download.opensuse.org/distribution/leap/16.0/repo/oss/x86_64/pesign-obs-integration-10.2+git20250219.c99462c-160000.3.1.x86_64.rpm

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[expect(
    dead_code,
    unused_imports,
    reason = "this target uses only the replay parts of the shared TLS harness"
)]
#[path = "support/pesign_kvm.rs"]
mod support;

#[tokio::test]
#[ignore = "requires disposable Leap 16.0 obs-build KVM runner and the offline pesign fixture"]
async fn real_obs_build_pesign_followup() -> anyhow::Result<()> {
    support::check_pesign_followup().await
}
