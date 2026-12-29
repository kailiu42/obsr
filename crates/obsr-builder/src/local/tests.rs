// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    cell::Cell,
    fs::{self, File},
    os::unix::fs::{FileExt as _, MetadataExt as _},
    path::Path,
    rc::Rc,
    time::Duration,
};

use anyhow::Result;
use prost::Message as _;
use sha2::{Digest, Sha256};

use super::*;

fn budget() -> LocalBudget {
    LocalBudget {
        cpu_millis: 1_000,
        jobs: 1,
        memory_bytes: 16 << 20,
        disk_bytes: 16 << 20,
        root_bytes: 16 << 20,
        wall_timeout: Duration::from_secs(10),
        handshake_timeout: Duration::from_secs(1),
        heartbeat_timeout: Duration::from_secs(1),
        log_idle_timeout: Duration::from_secs(2),
        max_log_bytes: 16_384,
        max_output_bytes: 16_384,
        max_output_files: 4,
    }
}

fn profile(mapping: u8) -> LocalProfile {
    LocalProfile::container(
        "test".into(),
        "rpm".into(),
        [1; 32],
        "x86_64".into(),
        [mapping; 32],
    )
}

fn object(path: &Path, expected: &[u8]) -> Result<InputObject> {
    Ok(InputObject {
        file: File::open(path)?,
        size_bytes: expected.len() as u64,
        sha256: Sha256::digest(expected).into(),
    })
}

fn public_inputs(path: &Path, expected: &[u8]) -> Result<PublicInputs> {
    Ok(PublicInputs {
        local_id: "local-test".into(),
        project: "Public".into(),
        package: "patch".into(),
        repository: "leap".into(),
        flavor: None,
        architecture: "x86_64".into(),
        recipe: "patch.spec".into(),
        config: None,
        sources: vec![Source {
            name: "patch.spec".into(),
            object: object(path, expected)?,
            md5: None,
        }],
        dependencies: Vec::new(),
        runscripts: None,
    })
}

struct MustNotLaunch;

impl ContainerLauncher for MustNotLaunch {
    fn launch(&mut self, request: ContainerLaunch<'_>) -> Result<ContainerConnection> {
        panic!("invalid local input reached the launcher: {request:?}");
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn local_kvm_requires_a_frozen_project_kernel() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let staging = tempfile::tempdir()?;
    let source = directory.path().join("patch.spec");
    let recipe = b"Name: patch\n";
    fs::write(&source, recipe)?;
    let mut inputs = public_inputs(&source, recipe)?;
    inputs.architecture = std::env::consts::ARCH.into();
    let error = LocalRun::new_kvm(
        inputs,
        budget(),
        staging.path(),
        &LocalCancellation::default(),
        &[],
    )
    .expect_err("missing project boot input must fail before launch");
    assert!(error.is::<kvm::SelectionError>(), "{error:#}");
    assert!(
        format!("{error:#}").contains("kernel-obs-build"),
        "{error:#}"
    );
    assert!(fs::read_dir(staging.path())?.next().is_none());
    Ok(())
}

#[test]
fn recipe_check_policy_applies_to_builds_without_affecting_installation() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"fixture")?;
    let profile = profile(1);
    let default = LocalRun::new(
        public_inputs(&source, b"fixture")?,
        profile.clone(),
        budget(),
    )?;
    let session = Session {
        backend: Backend::Container(&mut MustNotLaunch),
        cancellation: &LocalCancellation::default(),
        events: &mut |_| {},
        staging: staging.path(),
    };

    for (snapshot, override_checks, expected) in [
        (None, None, true),
        (Some(true), None, true),
        (Some(false), None, false),
        (None, Some(true), true),
        (Some(true), Some(true), true),
        (Some(false), Some(true), true),
        (None, Some(false), false),
        (Some(true), Some(false), false),
        (Some(false), Some(false), false),
    ] {
        let run = LocalRun::new_with_checks(
            public_inputs(&source, b"fixture")?,
            profile.clone(),
            budget(),
            snapshot,
            override_checks,
        )?;
        assert_eq!(run.install_key(), default.install_key());
        let install = run.inputs.prepare(LocalMode::Install, &session)?;
        let spec = crate::core::validate_install_start(
            &install.spec.start,
            &install.spec.run_id,
            &profile.trusted,
            install.disk.file.metadata()?.len(),
        )?;
        assert_eq!(spec.spec().checks, None);

        let build = run.inputs.prepare(LocalMode::Build, &session)?;
        let spec = crate::core::validate(
            &build.spec.start,
            &build.spec.run_id,
            &profile.trusted,
            build.disk.file.metadata()?.len(),
        )?;
        assert_eq!(
            spec.spec()
                .checks
                .as_ref()
                .and_then(|checks| checks.recipe_checks),
            Some(expected),
            "snapshot={snapshot:?}, override={override_checks:?}",
        );
    }
    Ok(())
}

#[test]
fn changing_recipe_checks_in_the_build_payload_invalidates_its_digest() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"fixture")?;
    let profile = profile(1);
    let run = LocalRun::new(
        public_inputs(&source, b"fixture")?,
        profile.clone(),
        budget(),
    )?;
    let session = Session {
        backend: Backend::Container(&mut MustNotLaunch),
        cancellation: &LocalCancellation::default(),
        events: &mut |_| {},
        staging: staging.path(),
    };
    let mut build = run.inputs.prepare(LocalMode::Build, &session)?;
    let object_len = build.disk.file.metadata()?.len();
    let validated = crate::core::validate(
        &build.spec.start,
        &build.spec.run_id,
        &profile.trusted,
        object_len,
    )?;
    let mut spec = validated.spec().clone();
    let checks = spec.checks.as_mut().expect("missing recipe check policy");
    assert_eq!(checks.recipe_checks, Some(true));
    checks.recipe_checks = Some(false);
    build.spec.start.spec = spec.encode_to_vec();
    assert!(matches!(
        crate::core::validate(
            &build.spec.start,
            &build.spec.run_id,
            &profile.trusted,
            object_len
        ),
        Err(crate::core::ValidationError::SpecDigest)
    ));
    Ok(())
}

#[test]
fn local_runscripts_preserve_default_empty_and_partial_selections() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"fixture")?;
    let profile = profile(1);
    let mut keys = Vec::new();
    for (selection, expected) in [
        (None, &[1, 2][..]),
        (Some(Vec::new()), &[][..]),
        (Some(vec!["filesystem".into()]), &[2][..]),
    ] {
        let mut inputs = public_inputs(&source, b"fixture")?;
        inputs.runscripts = selection;
        for name in ["bootstrap-tool", "filesystem"] {
            inputs.dependencies.push(Dependency {
                name: name.into(),
                epoch: None,
                version: None,
                release: None,
                arch: None,
                binary: None,
                hdrmd5: None,
                origin: PublicOrigin::default(),
                flags: InstallFlags {
                    preinstall: true,
                    ..Default::default()
                },
                object: object(&source, b"fixture")?,
            });
        }
        let run = LocalRun::new(inputs, profile.clone(), budget())?;
        let session = Session {
            backend: Backend::Container(&mut MustNotLaunch),
            cancellation: &LocalCancellation::default(),
            events: &mut |_| {},
            staging: staging.path(),
        };
        let prepared = run.inputs.prepare(LocalMode::Install, &session)?;
        let spec = crate::core::validate_install_start(
            &prepared.spec.start,
            &prepared.spec.run_id,
            &profile.trusted,
            prepared.disk.file.metadata()?.len(),
        )?;
        assert_eq!(spec.bootstrap().preinstall, [1, 2]);
        assert_eq!(spec.bootstrap().runscripts, expected);
        keys.push(run.install_key());
    }
    assert_ne!(keys[0], keys[1]);
    assert_ne!(keys[1], keys[2]);
    Ok(())
}

#[test]
fn prefixed_dsc_selects_debian_before_build_sources_are_omitted_for_install() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"fixture")?;
    let profile = profile(1);
    let rpm = LocalRun::new(
        public_inputs(&source, b"fixture")?,
        profile.clone(),
        budget(),
    )?;
    let mut inputs = public_inputs(&source, b"fixture")?;
    inputs.recipe = "_service:fetch:patch.dsc".into();
    inputs.sources[0].name = inputs.recipe.clone();
    let debian = LocalRun::new(inputs, profile.clone(), budget())?;
    assert_ne!(rpm.install_key(), debian.install_key());
    let session = Session {
        backend: Backend::Container(&mut MustNotLaunch),
        cancellation: &LocalCancellation::default(),
        events: &mut |_| {},
        staging: staging.path(),
    };
    let install = debian.inputs.prepare(LocalMode::Install, &session)?;
    let spec = crate::core::validate_install_start(
        &install.spec.start,
        &install.spec.run_id,
        &profile.trusted,
        install.disk.file.metadata()?.len(),
    )?;
    assert_eq!(
        spec.spec().format(),
        obsr_proto::builder::v1::RecipeFormat::Debian
    );
    Ok(())
}

#[test]
fn build_rejects_mutated_input_before_launch_without_modifying_the_work_root() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let baseline = staging.path().join("baseline");
    let work = staging.path().join("work");
    fs::create_dir(&baseline)?;
    fs::create_dir(&work)?;
    fs::write(work.join("marker"), b"unchanged")?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"expected")?;
    let profile = profile(1);
    let run = LocalRun::new(
        public_inputs(&source, b"expected")?,
        profile.clone(),
        budget(),
    )?;
    let identity =
        FreshRoot::directory(&baseline).prepare(&profile, budget(), run.install_key())?;
    fs::write(&source, b"tampered")?;
    let error = run
        .build(
            WorkRoot::directory(&work, identity),
            Session {
                backend: Backend::Container(&mut MustNotLaunch),
                cancellation: &LocalCancellation::default(),
                events: &mut |_| {},
                staging: staging.path(),
            },
        )
        .expect_err("modified recipe must not be admitted");
    assert!(error.to_string().contains("SHA-256 changed"));
    assert_eq!(fs::read(work.join("marker"))?, b"unchanged");
    assert_eq!(fs::read_dir(work)?.count(), 1);
    Ok(())
}

#[test]
fn fresh_raw_root_is_sparse_and_rejects_reinitialization() -> Result<()> {
    let mut profile = profile(1);
    profile.trusted.isolation = v1::IsolationClass::Kvm;
    let budget = LocalBudget {
        root_bytes: budget().root_bytes + 512,
        ..budget()
    };
    let root = tempfile::NamedTempFile::new()?;
    let file = root.as_file();
    let target = FreshRoot::raw(file);
    let identity = target.prepare(&profile, budget, [0; 32])?;
    let initial = file.metadata()?;
    assert_eq!(initial.len(), budget.root_bytes);
    assert_eq!(initial.blocks(), 0);
    for offset in [0, budget.root_bytes - 512] {
        let mut sector = [0xff; 512];
        file.read_exact_at(&mut sector, offset)?;
        assert_eq!(sector, [0; 512]);
    }

    let reopened = root.reopen()?;
    assert!(
        WorkRoot::raw(&reopened, identity)
            .check(&profile, budget)
            .expect_err("the prepared inode must retain its baseline identity")
            .to_string()
            .contains("clean baseline")
    );

    let data = [0xab; 4096];
    file.write_all_at(&data, 1 << 20)?;
    file.sync_all()?;
    assert!(file.metadata()?.blocks() > initial.blocks());
    assert!(
        target
            .prepare(&profile, budget, [0; 32])
            .expect_err("preparing a nonempty raw file must fail")
            .to_string()
            .contains("installation disk is not empty")
    );
    assert_eq!(file.metadata()?.len(), budget.root_bytes);
    let mut saved = [0; 4096];
    file.read_exact_at(&mut saved, 1 << 20)?;
    assert_eq!(saved, data);
    Ok(())
}

#[test]
fn fresh_raw_root_rejects_unaligned_capacity_before_resizing() -> Result<()> {
    let mut profile = profile(1);
    profile.trusted.isolation = v1::IsolationClass::Kvm;
    let budget = LocalBudget {
        root_bytes: budget().root_bytes + 1,
        ..budget()
    };
    let file = tempfile::tempfile()?;
    assert!(
        FreshRoot::raw(&file)
            .prepare(&profile, budget, [0; 32])
            .expect_err("preparing an unaligned raw disk must fail")
            .to_string()
            .contains("sector aligned")
    );
    assert_eq!(file.metadata()?.len(), 0);
    Ok(())
}

#[test]
fn root_identity_rejects_baseline_alias_and_wrong_mapping() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let base = staging.path().join("base");
    let work = staging.path().join("work");
    fs::create_dir(&base)?;
    fs::create_dir(&work)?;
    let identity = FreshRoot::directory(&base).prepare(&profile(1), budget(), [0; 32])?;
    let restored = RootIdentity::from_bytes(&identity.to_bytes())?;
    let disguised_baseline = staging.path().join("moved");
    fs::rename(base, &disguised_baseline)?;
    assert!(
        WorkRoot::directory(&disguised_baseline, restored)
            .check(&profile(1), budget())
            .expect_err("renaming baseline cannot give it a writable role")
            .to_string()
            .contains("clean baseline")
    );
    assert!(
        WorkRoot::directory(&work, restored)
            .check(&profile(2), budget())
            .expect_err("different user namespace mapping must not reuse a root")
            .to_string()
            .contains("profile or capacity mismatch")
    );
    Ok(())
}

#[test]
fn source_changes_reuse_install_key_but_configuration_changes_do_not() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let original = fixture.path().join("original");
    let edited = fixture.path().join("edited");
    fs::write(&original, b"initial")?;
    fs::write(&edited, b"new source")?;
    let profile = profile(1);
    let original = LocalRun::new(
        public_inputs(&original, b"initial")?,
        profile.clone(),
        budget(),
    )?;
    let mut inputs = public_inputs(&edited, b"new source")?;
    let new_source = LocalRun::new(
        public_inputs(&edited, b"new source")?,
        profile.clone(),
        budget(),
    )?;
    let config = fixture.path().join("config");
    fs::write(&config, b"new config")?;
    inputs.config = Some(object(&config, b"new config")?);
    let changed_installation = LocalRun::new(inputs, profile, budget())?;
    assert_eq!(original.install_key(), new_source.install_key());
    assert_ne!(original.install_key(), changed_installation.install_key());
    Ok(())
}

#[derive(Default)]
struct RecordCapabilities(Option<bool>);

impl ContainerLauncher for RecordCapabilities {
    fn launch(&mut self, request: ContainerLaunch<'_>) -> Result<ContainerConnection> {
        assert!(self.0.replace(request.setfcap).is_none());
        anyhow::bail!("stop at launch")
    }
}

struct UnusedTerminal;

impl PtyIo for UnusedTerminal {
    fn try_read(&mut self, _: &mut [u8]) -> std::io::Result<PtyInput> {
        panic!("launch must stop before terminal input");
    }

    fn try_write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        panic!("launch must stop before terminal output");
    }
}

#[test]
fn container_requests_setfcap_only_for_arch_install() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"fixture")?;
    let profile = profile(1);
    let budget = budget();
    let cancellation = LocalCancellation::default();
    let mut launcher = RecordCapabilities::default();

    for (recipe, expected) in [("PKGBUILD", true), ("patch.dsc", false)] {
        let baseline = tempfile::tempdir()?;
        let work = tempfile::tempdir()?;
        let mut inputs = public_inputs(&source, b"fixture")?;
        inputs.recipe = recipe.into();
        inputs.sources[0].name = recipe.into();
        let run = LocalRun::new(inputs, profile.clone(), budget)?;
        run.install(
            FreshRoot::directory(baseline.path()),
            Session {
                backend: Backend::Container(&mut launcher),
                cancellation: &cancellation,
                events: &mut |_| {},
                staging: staging.path(),
            },
        )
        .expect_err("recording launcher stops install");
        assert_eq!(launcher.0.take(), Some(expected), "{recipe} install");

        let identity =
            FreshRoot::directory(baseline.path()).prepare(&profile, budget, run.install_key())?;
        run.build(
            WorkRoot::directory(work.path(), identity),
            Session {
                backend: Backend::Container(&mut launcher),
                cancellation: &cancellation,
                events: &mut |_| {},
                staging: staging.path(),
            },
        )
        .expect_err("recording launcher stops build");
        assert_eq!(launcher.0.take(), Some(false), "{recipe} build");

        enter(
            WorkRoot::directory(work.path(), identity),
            profile.clone(),
            budget,
            Session {
                backend: Backend::Container(&mut launcher),
                cancellation: &cancellation,
                events: &mut |_| {},
                staging: staging.path(),
            },
            &mut UnusedTerminal,
        )
        .expect_err("recording launcher stops enter");
        assert_eq!(launcher.0.take(), Some(false), "{recipe} enter");
    }
    Ok(())
}

struct DisconnectedRunner(Rc<Cell<bool>>);

impl ContainerLauncher for DisconnectedRunner {
    fn launch(&mut self, _: ContainerLaunch<'_>) -> Result<ContainerConnection> {
        let (input, child_input) = std::io::pipe()?;
        let (child_output, output) = std::io::pipe()?;
        drop((input, output));
        let reaped = Rc::clone(&self.0);
        Ok(ContainerConnection::new(
            File::from(std::os::fd::OwnedFd::from(child_input)),
            File::from(std::os::fd::OwnedFd::from(child_output)),
            move |clean| {
                assert!(!clean, "a disconnected session is never a clean install");
                reaped.set(true);
                anyhow::bail!("runner could not be reaped")
            },
        ))
    }
}

#[test]
fn install_disconnect_reports_failed_reap_instead_of_clean_credential() -> Result<()> {
    let staging = tempfile::tempdir()?;
    let target = tempfile::tempdir()?;
    let source = staging.path().join("recipe");
    fs::write(&source, b"expected")?;
    let run = LocalRun::new(public_inputs(&source, b"expected")?, profile(1), budget())?;
    let reaped = Rc::new(Cell::new(false));
    let error = run
        .install(
            FreshRoot::directory(target.path()),
            Session {
                backend: Backend::Container(&mut DisconnectedRunner(Rc::clone(&reaped))),
                cancellation: &LocalCancellation::default(),
                events: &mut |_| {},
                staging: staging.path(),
            },
        )
        .expect_err("lost transport must prevent a clean install");
    assert!(reaped.get());
    assert!(error.is::<ReapError>());
    assert!(fs::read_dir(target.path())?.next().is_none());
    Ok(())
}
