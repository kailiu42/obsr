// SPDX-License-Identifier: GPL-2.0-or-later
//! Project KVM acceptance; this executable also runs the restricted extractor.
//!
//! Prepare `OBSR_LEAP_PATCH_FIXTURE` as for `local_root.rs`. Set
//! `OBSR_LOCAL_KVM_TEST_AGENT` to the freshly built static builder runner,
//! `OBSR_LOCAL_KVM_PROJECT_RPMS` to a colon-separated list of the project's
//! `kernel-obs-build` RPM and any missing early-tool RPMs, and
//! `OBSR_LOCAL_KVM_REFLINK_DIR` to writable storage supporting raw file reflinks.
//! The project initrd needs the matching virtio-vsock driver.
//!
//! Run `cargo test -p obsr-builder --test local_root_kvm -- --ignored`.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[allow(dead_code)] // Only the KVM entry point is used in this harness.
#[path = "local_root.rs"]
mod local_root;

fn main() -> std::process::ExitCode {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use obsr_builder::kvm::extract::{CHILD_ARG, child_main};
        use std::process::ExitCode;

        let mut args = std::env::args_os().skip(1).peekable();
        if args.peek().is_some_and(|arg| arg == CHILD_ARG) {
            args.next();
            std::process::exit(child_main(args));
        }
        if args.any(|arg| arg == "--ignored" || arg == "--include-ignored") {
            return match local_root::local_kvm_build_and_reenter() {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("local_kvm_build_and_reenter: {error:#}");
                    ExitCode::FAILURE
                }
            };
        }
    }
    std::process::ExitCode::SUCCESS
}
