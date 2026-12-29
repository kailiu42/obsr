// SPDX-License-Identifier: GPL-2.0-or-later
//! Two real Leap PESIGN builds using independently frozen project boot inputs.
//! See deploy/worker/README.md for fixture preparation and the run command.

#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[expect(
    dead_code,
    unused_imports,
    reason = "this target uses only the PESIGN parts of the shared TLS harness"
)]
#[path = "support/native_pesign_kvm.rs"]
mod support;

#[tokio::test]
#[ignore = "requires frozen Leap project boot and build-root RPMs, KVM/vsock and an isolated OBS signer"]
async fn native_pesign_handoff_and_repackage() -> anyhow::Result<()> {
    support::check_native_pesign().await
}
