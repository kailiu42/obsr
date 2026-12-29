// SPDX-License-Identifier: GPL-2.0-or-later

use std::{env::consts::ARCH, fs::File, os::unix::fs::FileExt as _};

use anyhow::{Result, bail, ensure};
use rustix::fs::{MemfdFlags, SealFlags, fcntl_add_seals, memfd_create};

pub(super) const CPU: &str = "host";
pub(super) const BLOCK_DEVICE: &str = "virtio-blk-pci";
pub(super) const VSOCK_DEVICE: &str = "vhost-vsock-pci";
pub(super) const TRANSPORT: &str = "af-vsock-3lane-v1";
pub(super) const STATIC_BOOT_ARGUMENTS: &str = "rdinit=/obsr/runner noresume quiet loglevel=3";

#[derive(Clone, Copy, Debug)]
pub(super) struct Machine {
    pub(super) binary: &'static str,
    pub(super) model: &'static str,
    pub(super) console: &'static str,
}

impl Machine {
    pub(super) fn for_architecture(arch: &str) -> Option<Self> {
        let (binary, model, console) = match arch {
            "x86_64" => ("/usr/bin/qemu-system-x86_64", "q35", "ttyS0"),
            "aarch64" => (
                "/usr/bin/qemu-system-aarch64",
                "virt,gic-version=host",
                "ttyAMA0",
            ),
            _ => return None,
        };
        Some(Self {
            binary,
            model,
            console,
        })
    }
}

pub(super) fn boot_memfd(name: &str) -> Result<File> {
    Ok(File::from(memfd_create(
        name,
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?))
}

pub(super) fn seal(file: &File) -> Result<()> {
    Ok(fcntl_add_seals(
        file,
        SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL,
    )?)
}

pub(super) fn validate_native_kernel(file: &File) -> Result<()> {
    match ARCH {
        "x86_64" => {
            // Linux boot protocol 2.12 introduced the two-byte xloadflags field.
            const XLOADFLAGS_PROTOCOL: u16 = 0x020c;
            const LOADED_HIGH: u8 = 0x01;
            const XLF_KERNEL_64: u8 = 0x01;

            let mut header = [0; 0x238];
            let len = file.metadata()?.len();
            ensure!(len >= header.len() as u64, "truncated bzImage header");
            file.read_exact_at(&mut header, 0)?;
            let setup = u64::from(if header[0x1f1] == 0 { 4 } else { header[0x1f1] });
            ensure!(
                header[0x1fe..0x200] == [0x55, 0xaa]
                    && &header[0x202..0x206] == b"HdrS"
                    && u16::from_le_bytes([header[0x206], header[0x207]]) >= XLOADFLAGS_PROTOCOL
                    && header[0x211] & LOADED_HIGH != 0
                    && header[0x236] & XLF_KERNEL_64 != 0
                    && len > (setup + 1) * 512,
                "kernel is not a native bzImage"
            );
        }
        "aarch64" => {
            let mut header = [0; 64];
            ensure!(
                file.metadata()?.len() > header.len() as u64,
                "truncated arm64 Image"
            );
            file.read_exact_at(&mut header, 0)?;
            ensure!(
                &header[0x38..0x3c] == b"ARM\x64" && header[0x18] & 1 == 0,
                "kernel is not an uncompressed little-endian arm64 Image"
            );
        }
        _ => bail!("unsupported native KVM architecture"),
    }
    Ok(())
}
