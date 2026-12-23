use std::{collections::BTreeMap, fs, io::Write as _};

use anyhow::{Context as _, Result};
use md5::{Digest as _, Md5};
use obsr_builder::{
    core::{TrustedProfile, validate},
    driver::Cancellation,
};
use obsr_model::xml::{BuildInfo, buildinfo::BuildDependency};
use obsr_proto::builder::v1;
use sha2::Sha256;

use super::{BuildPlan, NativeInputs, ObjectDisk, PackingStopped, PreparedInputs, build, options};
use crate::inputs::PreparedSource;

#[test]
fn packs_pinned_bytes_and_keeps_logical_metadata_and_explicit_empty_lists() -> Result<()> {
    let root = tempfile::tempdir()?;
    let recipe = b"Name: sample\nVersion: 1\nRelease: <RELEASE>\n";
    let package = b"package bytes";
    let config = "Type: spec\nBuildFlags: maxjobs:2 setvcs\n\
                  Macros:\n%example 1\n:Macros\n";
    let recipe_path = root.path().join("recipe");
    let empty_path = root.path().join("empty");
    let package_path = root.path().join("package");
    fs::write(&recipe_path, recipe)?;
    fs::write(&empty_path, [])?;
    fs::write(&package_path, package)?;

    let recipe_name = "_service:stage:sample.spec";
    let recipe_md5 = hex::encode(Md5::digest(recipe));
    let empty_md5 = hex::encode(Md5::digest([]));
    let mut dep = BuildDependency::default();
    dep.name = Some("rpm".into());
    dep.preinstall = Some(true);
    dep.runscripts = Some(false);
    dep.installonly = Some(true);
    dep.version = Some("1".into());
    dep.project = Some("base:project".parse()?);
    dep.repository = Some("standard".parse()?);
    dep.repoarch = Some("x86_64".parse()?);
    dep.package = Some("producer:flavor".parse()?);
    dep.binary = Some("rpm-1.x86_64.rpm".parse()?);
    dep.hdrmd5 = Some("00112233445566778899aabbccddeeff".parse()?);
    let mut info = BuildInfo::default();
    info.project = Some("build:project".parse()?);
    info.repository = Some("standard".parse()?);
    info.package = Some("sample:variant".parse()?);
    info.arch = Some("x86_64".parse()?);
    info.file = Some(recipe_name.into());
    info.config = Some(config.into());
    info.release = Some(String::new());
    info.vcs = Some(String::new());
    let listing = format!("{recipe_md5}  {recipe_name}\n{empty_md5}  empty\n");
    let manifest_md5 = hex::encode(Md5::digest(listing));
    info.verifymd5 = Some(manifest_md5.parse()?);
    info.build_dependencies.push(dep.clone());
    let prepared = PreparedInputs {
        packages: BTreeMap::from([("rpm".into(), package_path)]),
        dependencies: vec![dep],
        package_pins: BTreeMap::from([(
            "rpm".into(),
            (package.len() as u64, hex::encode(Sha256::digest(package))),
        )]),
        sources: vec![
            PreparedSource {
                name: recipe_name.into(),
                path: recipe_path,
                md5: recipe_md5.clone(),
                size: recipe.len() as u64,
                sha256: hex::encode(Sha256::digest(recipe)),
            },
            PreparedSource {
                name: "empty".into(),
                path: empty_path,
                md5: empty_md5,
                size: 0,
                sha256: hex::encode(Sha256::digest([])),
            },
        ],
    };
    let profile = TrustedProfile {
        id: "test-v1".into(),
        bootstrap_id: "test-bootstrap".into(),
        bootstrap_sha256: [7; 32],
        isolation: v1::IsolationClass::Kvm,
        architecture: "x86_64".into(),
    };
    let limits = v1::BuildLimits {
        budget: Some(v1::build_limits::Budget::StaticBudget(v1::StaticBudget {
            memory_bytes: 4096,
            disk_bytes: 4096,
            jobs: 3,
            cpu_limit_millis: 3000,
        })),
        wall_timeout_ms: 5_000,
        log_idle_timeout_ms: 5_000,
        max_log_bytes: 8192,
        max_output_bytes: 8192,
        max_output_files: 2,
        handshake_timeout_ms: 5_000,
        heartbeat_timeout_ms: 5_000,
    };
    let NativeInputs { start, mut objects } = build(
        root.path(),
        &BuildPlan::new(&info)?,
        &prepared,
        (
            "job-42-shadow",
            v1::ServerIdentity {
                job_id: 42,
                attempt: 2,
                lease_generation: 9,
                lane: v1::BuildLane::Shadow.into(),
            },
            &Cancellation::default(),
        ),
        &profile,
        limits,
        512,
    )?;
    assert_eq!(start.spec_sha256, Sha256::digest(&start.spec).to_vec());
    let validated = validate(
        &start,
        "job-42-shadow",
        &profile,
        objects.as_file().metadata()?.len(),
    )?;
    assert_eq!(validated.recipe(), "sample.spec");
    assert_eq!(validated.budget().jobs, 2);
    assert!(validated.bootstrap().runscripts.is_empty());
    let spec = validated.spec();
    let Some(v1::build_spec::Identity::Server(identity)) = &spec.identity else {
        anyhow::bail!("expected server identity");
    };
    assert_eq!(
        (identity.job_id, identity.attempt, identity.lease_generation),
        (42, 2, 9)
    );
    assert_eq!(identity.lane, v1::BuildLane::Shadow as i32);
    assert_eq!(spec.recipe, recipe_name);
    let target = spec.target.as_ref().context("test target")?;
    assert_eq!(target.package, "sample");
    assert_eq!(target.flavor.as_deref(), Some("variant"));
    let options = spec.options.as_ref().context("test options")?;
    assert_eq!(options.release.as_deref(), Some(""));
    assert_eq!(options.vcs, None);
    assert_eq!(options.disturl, None);
    assert_eq!(
        options.macros,
        [v1::MacroDefinition {
            name: "example".into(),
            value: "1".into()
        }]
    );

    let inputs = spec.inputs.as_ref().context("test inputs")?;
    assert_eq!(inputs.verifymd5.as_deref(), Some(manifest_md5.as_str()));
    let source = &inputs.sources.as_ref().context("test sources")?.entries[0];
    assert_eq!(
        source.md5.as_deref(),
        Some(hex::decode(recipe_md5)?.as_slice())
    );
    let dependency = &inputs
        .dependencies
        .as_ref()
        .context("test dependencies")?
        .entries[0];
    let flags = dependency.flags.as_ref().context("test flags")?;
    assert_eq!(flags.runscripts, Some(false));
    assert_eq!(flags.installonly, Some(true));
    assert_eq!(flags.noinstall, None);
    let origin = dependency.origin.as_ref().context("test origin")?;
    assert_eq!(origin.project.as_deref(), Some("base:project"));
    assert_eq!(origin.package.as_deref(), Some("producer"));
    assert_eq!(origin.flavor.as_deref(), Some("flavor"));
    let install = inputs.install.as_ref().context("test install")?;
    assert_eq!(
        install
            .preinstall
            .as_ref()
            .context("test preinstall")?
            .object_ids,
        [dependency.object_id]
    );

    let disk = fs::read(objects.path())?;
    assert_eq!(disk.len(), 512);
    assert!(objects.write_all(b"cannot mutate").is_err());
    let payloads = [
        recipe.as_slice(),
        b"",
        config.as_bytes(),
        package.as_slice(),
    ];
    for (blob, expected) in inputs.objects.iter().zip(payloads) {
        let offset = usize::try_from(blob.disk_offset)?;
        let size = usize::try_from(blob.size_bytes)?;
        assert_eq!(&disk[offset..offset + size], expected);
        assert_eq!(blob.sha256, Sha256::digest(expected).to_vec());
    }
    let end = recipe.len() + config.len() + package.len();
    assert_eq!(&disk[end..], &[0; 512][..512 - end]);
    Ok(())
}

#[test]
fn rejects_changed_pins_and_applies_size_limit_to_sector_padding() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cancel = Cancellation::default();
    let payload = root.path().join("payload");
    fs::write(&payload, b"actual")?;
    let mut disk = ObjectDisk::new(root.path(), 1023, 2048, 2, &cancel)?;
    assert!(
        disk.file(&payload, 6, &hex::encode(Sha256::digest(b"pinned")))
            .is_err()
    );

    let mut disk = ObjectDisk::new(root.path(), 1023, 2048, 2, &cancel)?;
    disk.bytes(&[1; 512])?;
    assert!(
        disk.bytes(b"x").is_err(),
        "513 bytes need 1024 bytes of object disk"
    );

    let mut disk = ObjectDisk::new(root.path(), 1024, 512, 2, &cancel)?;
    disk.bytes(&[1; 512])?;
    assert!(
        disk.bytes(b"x").is_err(),
        "raw input does not fit the guest root"
    );
    Ok(())
}

#[test]
fn rejects_recipes_requesting_unavailable_obs_inputs() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cancel = Cancellation::default();
    let mut disk = ObjectDisk::new(root.path(), 512, 512, 1, &cancel)?;
    let recipe = b"Name: sample\n# needsbinariesforbuild\n";
    disk.bytes(recipe)?;
    assert!(disk.inspect_recipe(recipe.len() as u64).is_err());
    Ok(())
}

#[test]
fn a_stop_before_copying_objects_keeps_the_first_reason() -> Result<()> {
    let root = tempfile::tempdir()?;
    let cancel = Cancellation::default();
    let mut disk = ObjectDisk::new(root.path(), 512, 512, 1, &cancel)?;
    cancel.stop(v1::StopReason::LeaseExpired);
    cancel.stop(v1::StopReason::Canceled);
    let error = disk
        .bytes(b"project settings")
        .expect_err("canceled object copy must fail");
    assert!(matches!(
        error.downcast_ref::<PackingStopped>(),
        Some(PackingStopped(v1::StopReason::LeaseExpired))
    ));
    Ok(())
}

#[test]
fn rejects_unsupported_project_settings_before_building() {
    let info = BuildInfo::default();
    for config in [
        b"BuildFlags: vmfsoptions:nodirindex".as_slice(),
        b"Order: foo:bar",
        b"Macros:\n%_topdir /other\n:Macros\n",
    ] {
        let config = obsr_buildrecipe::prjconf::read_config(b"x86_64", config);
        assert!(options(&info, &config, "x86_64").is_err());
    }
}
