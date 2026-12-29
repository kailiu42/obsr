// SPDX-License-Identifier: GPL-2.0-or-later

//! Host and guest halves of the native KVM runner boundary.

mod boot;
mod bundle;
#[doc(hidden)]
pub mod extract;
mod initrd;
mod material;
mod overlay;
mod qemu;
mod vsock;

pub use boot::{BootIdentity, BootPlan, BootSource, trusted_profile, trusted_profile_for};
pub use extract::{
    PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES, PROJECT_BOOT_PAIR_MAX_BYTES, SelectionError,
};
/// Maximum size of the append-only boot overlay, not including alignment.
pub const PROJECT_BOOT_OVERLAY_MAX_BYTES: u64 = material::BOOT_MATERIAL_MAX_BYTES;
pub(crate) use qemu::launch_local;
pub use qemu::{
    BootError, BootStage, HostBootError, VmBudget, check_host, execute, execute_in_cgroup,
    execute_selected_in_cgroup,
};
pub(crate) use vsock::{Frame, GuestConnection, boot_local_mode, guest_connect, guest_disk};
