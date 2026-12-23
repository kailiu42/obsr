// SPDX-License-Identifier: GPL-2.0-or-later

//! Host and guest halves of the native KVM runner boundary.

mod bundle;
mod qemu;
mod vsock;

pub use bundle::Bundle;
pub use qemu::{VmBudget, execute, execute_in_cgroup};
pub(crate) use vsock::guest_disk;
pub use vsock::{GuestConnection, guest_connect};
