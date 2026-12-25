// SPDX-License-Identifier: GPL-2.0-or-later

#![cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]

use std::{
    env::consts::ARCH,
    fs,
    io::{Seek as _, Write as _},
    os::unix::fs::PermissionsExt as _,
    path::Path,
};

use anyhow::{Context as _, Result};
use obsr_builder::{
    kvm::BootSource,
    local::{
        Backend, Dependency, InputObject, InstallFlags, LocalRun, PublicInputs, PublicOrigin,
        Source,
    },
};
use rustix::process::geteuid;
use sha2::{Digest as _, Sha256};

use super::{Kvm, Runtime};

#[path = "../../../../tests/fixtures/kvm/support.rs"]
mod kvm_fixture;

const OTHER_ARCH: &str = if cfg!(target_arch = "x86_64") {
    "aarch64"
} else {
    "x86_64"
};

#[test]
fn fixed_kvm_rejects_untrusted_tempdir_for_non_root_users() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (runner, kernel, initrd) = kvm_fixture::install(root.path(), ARCH, "fixture", 1, None)?;
    if !geteuid().is_root() {
        assert!(Kvm::load_fixed(Some(&runner), Some((&kernel, &initrd)), ARCH).is_err());
    }
    Ok(())
}

#[test]
fn host_managed_fixed_kvm_when_running_as_root() -> Result<()> {
    if !geteuid().is_root() {
        // Real root-owned host path positive tests run in a rootful Linux container
        // without relaxing production trust checks.
        return Ok(());
    }
    let root = tempfile::tempdir_in("/")?;
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o755))?;

    // 1. Path independence of fixed KVM profile ID.
    let first = root.path().join("first");
    let second = root.path().join("second");
    for path in [&first, &second] {
        fs::create_dir(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    }
    let (r1, k1, i1) = kvm_fixture::install(&first, ARCH, "fixture", 1, None)?;
    let (r2, k2, i2) = kvm_fixture::install(&second, ARCH, "fixture", 1, None)?;
    let first_kvm = Kvm::load_fixed(Some(&r1), Some((&k1, &i1)), ARCH)?;
    let second_kvm = Kvm::load_fixed(Some(&r2), Some((&k2, &i2)), ARCH)?;
    assert_eq!(first_kvm.id, second_kvm.id);
    assert_eq!(first_kvm.bundle.identity(), second_kvm.bundle.identity());
    assert_eq!(first_kvm.bundle.identity().source, BootSource::Fixed);
    assert_eq!(first_kvm.bundle.profile().id, "fixture");

    // 2. Each component swap changes the fixed KVM profile ID.
    let baseline = first_kvm.bundle.identity();
    for (name, profile_id, kernel_tag, initrd_extra) in [
        ("runner", "fixture-alt", 1, None),
        ("kernel", "fixture", 2, None),
        ("initrd", "fixture", 1, Some("alt")),
    ] {
        let dir = root.path().join(name);
        fs::create_dir(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
        let (r, k, i) = kvm_fixture::install(&dir, ARCH, profile_id, kernel_tag, initrd_extra)?;
        let swapped = Kvm::load_fixed(Some(&r), Some((&k, &i)), ARCH)?;
        let identity = swapped.bundle.identity();
        assert_ne!(swapped.id, first_kvm.id, "{name} swap reused the old ID");
        assert_eq!(identity.source, BootSource::Fixed, "{name} swap");
        assert_eq!(
            identity.kernel_sha256 != baseline.kernel_sha256,
            name == "kernel"
        );
        assert_eq!(
            identity.initrd_sha256 != baseline.initrd_sha256,
            name == "initrd"
        );
        assert_eq!(
            identity.overlay_sha256 != baseline.overlay_sha256,
            name == "runner"
        );
    }

    // 3. Legacy directory and foreign architecture are rejected.
    let legacy_dir = root.path().join("legacy-dir");
    fs::create_dir(&legacy_dir)?;
    fs::set_permissions(&legacy_dir, fs::Permissions::from_mode(0o755))?;
    let err = Kvm::load_fixed(Some(&legacy_dir), Some((&k1, &i1)), ARCH)
        .expect_err("legacy runner directory must be rejected");
    assert!(
        format!("{err:#}").contains("legacy signed runner directories"),
        "{err:#}"
    );

    let foreign = root.path().join("foreign");
    fs::create_dir(&foreign)?;
    fs::set_permissions(&foreign, fs::Permissions::from_mode(0o755))?;
    let (rf, kf, if_) = kvm_fixture::install(&foreign, OTHER_ARCH, "fixture", 1, None)?;
    assert!(Kvm::load_fixed(Some(&rf), Some((&kf, &if_)), ARCH).is_err());
    assert!(Kvm::load_fixed(Some(&r1), Some((&k1, &i1)), OTHER_ARCH).is_err());

    // 4. Project vminstall changes installation key but never replaces the local fixed boot pair.
    let fixed_kernel = first_kvm.bundle.identity().kernel_sha256;
    let mut runtime = Runtime::Kvm(first_kvm);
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
    let _ = Path::new("/");
    Ok(())
}
