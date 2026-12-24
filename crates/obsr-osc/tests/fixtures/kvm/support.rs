// SPDX-License-Identifier: GPL-2.0-or-later

use std::{fs, io, path::Path};

/// Hex-encoded public key for the pre-signed test boot materials.
pub const PUBLIC_KEY_HEX: &str = include_str!("public-key.hex");

fn fixtures() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/kvm"))
}

fn copy(source: &Path, target: &Path, names: &[&str]) -> io::Result<()> {
    for name in names {
        fs::copy(source.join(name), target.join(name))?;
    }
    Ok(())
}

const SIGNED_MANIFEST: &[&str] = &["manifest.json", "manifest.ed25519"];

/// Materialize a signed v2 fixture under an existing private directory.
///
/// Use `runner` and `fallback` for the baseline. Select `runner-alt`,
/// `fallback-kernel`, or `fallback-initrd` to change one component.
/// The synthetic images satisfy BootPlan validation but are not bootable.
pub fn install(root: &Path, arch: &str, runner: &str, fallback: &str) -> io::Result<()> {
    let fixtures = fixtures();
    let native = fixtures.join(arch);
    let runner_dir = root.join("runner");
    let fallback_dir = root.join("fallback");
    fs::create_dir(&runner_dir)?;
    fs::create_dir(&fallback_dir)?;

    let runner = native.join(runner);
    copy(&runner, &runner_dir, SIGNED_MANIFEST)?;
    copy(&runner, &runner_dir, &["runner.newc"])?;
    copy(fixtures, &runner_dir, &["notices"])?;
    copy(&native.join(fallback), &fallback_dir, SIGNED_MANIFEST)?;
    let kernel = if fallback == "fallback-kernel" {
        "fallback-kernel"
    } else {
        "fallback"
    };
    copy(&native.join(kernel), &fallback_dir, &["kernel"])?;
    let initrd = if fallback == "fallback-initrd" {
        "initrd-alt"
    } else {
        "initrd"
    };
    fs::copy(fixtures.join(initrd), fallback_dir.join("initrd"))?;
    copy(fixtures, &fallback_dir, &["notices"])
}

/// Materialize the old signed, flat v1 fixture under an existing private directory.
pub fn install_legacy(root: &Path, arch: &str) -> io::Result<()> {
    let fixtures = fixtures();
    let native = fixtures.join(arch);
    copy(&native.join("legacy"), root, SIGNED_MANIFEST)?;
    copy(&native.join("fallback"), root, &["kernel"])?;
    copy(fixtures, root, &["notices"])?;
    fs::copy(fixtures.join("initrd"), root.join("initramfs"))?;
    fs::copy(fixtures.join("firmware-v1"), root.join("firmware"))?;
    Ok(())
}
