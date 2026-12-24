// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use std::{env::consts::ARCH, fs, path::Path};

use anyhow::Result;
use obsr_builder::kvm::BootSource;

use super::{Kvm, Runtime};

#[path = "../../../../tests/fixtures/kvm/support.rs"]
mod kvm_fixture;

const OTHER_ARCH: &str = if cfg!(target_arch = "x86_64") {
    "aarch64"
} else {
    "x86_64"
};

fn public_key(text: &str) -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(text.trim_end(), &mut bytes)?;
    Ok(bytes)
}

fn install_baseline(root: &Path, arch: &str) -> Result<()> {
    kvm_fixture::install(root, arch, "runner", "fallback")?;
    Ok(())
}

#[test]
fn fixed_kvm_profile_id_is_independent_of_installation_path() -> Result<()> {
    let key = public_key(kvm_fixture::PUBLIC_KEY_HEX)?;
    let root = tempfile::tempdir()?;
    let first = root.path().join("first");
    let second = root.path().join("second");
    for path in [&first, &second] {
        fs::create_dir(path)?;
        install_baseline(path, ARCH)?;
    }

    let first = Kvm::load_fixed(&first, key, ARCH)?;
    let second = Kvm::load_fixed(&second, key, ARCH)?;
    assert_eq!(first.id, second.id);
    assert_eq!(first.bundle.identity(), second.bundle.identity());
    assert_eq!(first.bundle.identity().source, BootSource::Fixed);
    assert_eq!(first.bundle.profile().id, "fixture");
    Ok(())
}

#[test]
fn each_signed_component_swap_changes_the_fixed_kvm_profile_id() -> Result<()> {
    let key = public_key(kvm_fixture::PUBLIC_KEY_HEX)?;
    let root = tempfile::tempdir()?;
    let base = root.path().join("base");
    fs::create_dir(&base)?;
    install_baseline(&base, ARCH)?;
    let base = Kvm::load_fixed(&base, key, ARCH)?;
    let baseline = base.bundle.identity();

    for (name, runner, fallback) in [
        ("runner", "runner-alt", "fallback"),
        ("kernel", "runner", "fallback-kernel"),
        ("initrd", "runner", "fallback-initrd"),
    ] {
        let path = root.path().join(name);
        fs::create_dir(&path)?;
        kvm_fixture::install(&path, ARCH, runner, fallback)?;
        let swapped = Kvm::load_fixed(&path, key, ARCH)?;
        let identity = swapped.bundle.identity();
        assert_ne!(swapped.id, base.id, "{name} swap reused the old ID");
        assert_eq!(identity.source, BootSource::Fixed, "{name} swap");
        assert_eq!(
            identity.kernel_sha256 != baseline.kernel_sha256,
            name == "kernel",
            "incorrect kernel selection for {name} swap"
        );
        assert_eq!(
            identity.initrd_sha256 != baseline.initrd_sha256,
            name == "initrd",
            "incorrect initrd selection for {name} swap"
        );
        assert_eq!(
            identity.overlay_sha256 != baseline.overlay_sha256,
            name == "runner",
            "incorrect overlay selection for {name} swap"
        );
        assert_eq!(
            swapped.bundle.profile().id,
            if name == "runner" {
                "fixture-alt"
            } else {
                "fixture"
            },
            "incorrect execution profile for {name} swap"
        );
    }
    Ok(())
}

#[test]
fn fixed_kvm_rejects_another_key_and_tampered_materials() -> Result<()> {
    let key = public_key(kvm_fixture::PUBLIC_KEY_HEX)?;
    let wrong_key = public_key(include_str!(
        "../../../../tests/fixtures/kvm/other-public-key.hex"
    ))?;
    let root = tempfile::tempdir()?;
    install_baseline(root.path(), ARCH)?;
    let error = Kvm::load_fixed(root.path(), wrong_key, ARCH)
        .expect_err("an unrelated public key must not authorize the fixture");
    assert!(
        format!("{error:#}").contains("verify Ed25519 boot manifest"),
        "{error:#}"
    );

    for (file, reason) in [
        ("runner/manifest.ed25519", "verify Ed25519 boot manifest"),
        ("fallback/manifest.ed25519", "verify Ed25519 boot manifest"),
        (
            "runner/runner.newc",
            "SHA-256 mismatch for boot file runner.newc",
        ),
        ("fallback/kernel", "SHA-256 mismatch for boot file kernel"),
        ("fallback/initrd", "SHA-256 mismatch for boot file initrd"),
    ] {
        let path = root.path().join(file);
        let mut original = fs::read(&path)?;
        original[0] ^= 1;
        fs::write(&path, &original)?;
        let error = Kvm::load_fixed(root.path(), key, ARCH)
            .expect_err("a same-length edit must invalidate the signed installation");
        original[0] ^= 1;
        fs::write(path, original)?;
        assert!(format!("{error:#}").contains(reason), "{file}: {error:#}");
    }
    Ok(())
}

#[test]
fn project_vminstall_changes_installation_but_not_the_local_boot_pair() -> Result<()> {
    use anyhow::Context as _;
    use obsr_builder::local::{
        Backend, Dependency, InputObject, InstallFlags, LocalRun, PublicInputs, PublicOrigin,
        Source,
    };
    use sha2::{Digest as _, Sha256};
    use std::io::{Seek as _, Write as _};

    let key = public_key(kvm_fixture::PUBLIC_KEY_HEX)?;
    let root = tempfile::tempdir()?;
    install_baseline(root.path(), ARCH)?;
    let fixed = Kvm::load_fixed(root.path(), key, ARCH)?;
    let fixed_kernel = fixed.bundle.identity().kernel_sha256;
    let mut runtime = Runtime::Kvm(fixed);
    let object = |data: &[u8]| -> Result<InputObject> {
        let mut file = tempfile::tempfile()?;
        file.write_all(data)?;
        file.rewind()?;
        Ok(InputObject {
            file,
            size_bytes: u64::try_from(data.len())?,
            sha256: Sha256::digest(data).into(),
        })
    };
    let mut previous = None;
    for candidate in [b"project kernel one", b"project kernel two"] {
        let inputs = PublicInputs {
            local_id: "local-fixture".into(),
            project: "Project".into(),
            repository: "standard".into(),
            package: "pkg".into(),
            flavor: None,
            architecture: ARCH.into(),
            recipe: "pkg.spec".into(),
            config: None,
            sources: vec![Source {
                name: "pkg.spec".into(),
                object: object(b"Name: pkg\n")?,
                md5: None,
            }],
            dependencies: vec![Dependency {
                name: "kernel-obs-build".into(),
                epoch: None,
                version: Some("1".into()),
                release: Some("1".into()),
                arch: Some(ARCH.into()),
                binary: Some(format!("kernel-obs-build-1-1.{ARCH}.rpm")),
                hdrmd5: None,
                origin: PublicOrigin {
                    project: Some("Project".into()),
                    repository: Some("standard".into()),
                    package: Some("kernel-obs-build".into()),
                    architecture: Some(ARCH.into()),
                },
                flags: InstallFlags {
                    vminstall: true,
                    ..InstallFlags::default()
                },
                object: object(candidate)?,
            }],
            runscripts: None,
        };
        let install = LocalRun::new(inputs, runtime.profile(), runtime.budget())
            .context("project kernel must remain a dependency, not be parsed as a boot input")?;
        let Backend::Kvm(boot) = runtime.backend() else {
            panic!("local KVM build selected another backend");
        };
        assert_eq!(boot.identity().source, BootSource::Fixed);
        assert_eq!(boot.identity().kernel_sha256, fixed_kernel);
        assert_ne!(
            previous.replace(install.install_key()),
            Some(install.install_key())
        );
    }
    Ok(())
}

#[test]
fn fixed_kvm_rejects_legacy_layout_and_foreign_architectures() -> Result<()> {
    let key = public_key(kvm_fixture::PUBLIC_KEY_HEX)?;
    let legacy = tempfile::tempdir()?;
    kvm_fixture::install_legacy(legacy.path(), ARCH)?;
    let error = Kvm::load_fixed(legacy.path(), key, ARCH)
        .expect_err("the v1 flat layout is no longer accepted");
    assert!(
        format!("{error:#}").contains("expected a v2 KVM installation"),
        "{error:#}"
    );

    let foreign = tempfile::tempdir()?;
    install_baseline(foreign.path(), OTHER_ARCH)?;
    let error = Kvm::load_fixed(foreign.path(), key, ARCH)
        .expect_err("a signed nonnative installation must not be accepted");
    assert!(
        format!("{error:#}").contains("must match the native architecture"),
        "{error:#}"
    );

    let native = tempfile::tempdir()?;
    install_baseline(native.path(), ARCH)?;
    let error = Kvm::load_fixed(native.path(), key, OTHER_ARCH)
        .expect_err("a native installation does not satisfy a nonnative request");
    assert!(format!("{error:#}").contains("architecture"), "{error:#}");
    Ok(())
}
