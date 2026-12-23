// SPDX-License-Identifier: GPL-2.0-or-later

//! Offline build planning, host-side result verification and isolated execution.

pub mod core;
pub mod driver;
#[cfg(target_os = "linux")]
pub mod kvm;
#[cfg(target_os = "linux")]
pub mod local;
#[cfg(target_os = "linux")]
pub mod runtime;
