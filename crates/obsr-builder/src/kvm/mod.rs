// SPDX-License-Identifier: GPL-2.0-or-later

//! Host and guest halves of the native KVM runner boundary.

mod boot;
mod bundle;
#[doc(hidden)]
pub mod extract;
mod overlay;
mod qemu;
mod vsock;

pub use boot::{BootIdentity, BootPlan, BootSource};
pub use bundle::{DEFAULT_FALLBACK_INITRD_PATH, DEFAULT_FALLBACK_KERNEL_PATH, DEFAULT_RUNNER_PATH};
pub use extract::{
    PROJECT_BOOT_EXTRACTOR_MEMORY_BYTES, PROJECT_BOOT_PAIR_MAX_BYTES, ProjectPair, SelectionError,
    select as select_project_kernel, select_project_kernel_in_cgroup,
};
pub(crate) use qemu::launch_local;
pub use qemu::{
    BootError, BootStage, HostBootError, VmBudget, execute, execute_in_cgroup,
    execute_selected_in_cgroup,
};
pub(crate) use vsock::{Frame, GuestConnection, boot_local_mode, guest_connect, guest_disk};
