// SPDX-License-Identifier: GPL-2.0-or-later

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "fixtures/local_build.rs"]
mod fixture;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use fixture::{SPEC, configure_command, setup};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "fixtures/multiformat/local_kvm.rs"]
mod local_kvm;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "fixtures/multiformat/kvm_parity.rs"]
mod parity;

fn main() -> anyhow::Result<()> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    parity::run()?;
    Ok(())
}
