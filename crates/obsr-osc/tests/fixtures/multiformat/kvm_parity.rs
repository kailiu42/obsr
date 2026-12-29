use std::{env, fs::File, io::Write as _, os::unix::process::CommandExt as _};

use anyhow::{Context as _, Result, ensure};
use obsr_builder::{
    core::validate,
    driver::Cancellation,
    kvm::{
        BootPlan, BootSource,
        extract::{CHILD_ARG, child_main},
        trusted_profile_for,
    },
};
use obsr_osc_core::testing::ScriptedServer;
use obsr_proto::builder::v1::{
    Blob, BootstrapList, BootstrapProfile, BuildInputs, BuildLane, BuildLimits, BuildSpec,
    BuildTarget, Dependency, DependencyFlags, DependencyList, ExecutionProfile, InputOrigin,
    InputOriginKind, InstallOrderBasis, InstallPlan, Nevra, RecipeFormat, ServerIdentity, Source,
    SourceList, Start, StaticBudget, build_limits::Budget, build_spec::Identity,
};
use prost::Message as _;
use sha2::{Digest as _, Sha256};

use super::{
    SPEC,
    local_kvm::{
        Artifact, DEB, DEB_CONFIG, DSC, SELECTED, artifacts, build, selected, stdio_command, steps,
        workspace,
    },
};

const NAME: &str = "cli_and_worker_boot_composition_match_in_all_four_native_formats";
const RUN_PARITY: &str = "--run-kvm-parity";
const ARCH: &str = "x86_64";
const MIB: u64 = 1024 * 1024;
const BOOT_GRANT: u64 = 512 * MIB;
const AGENT: &[u8] = include_bytes!(env!("OBSR_EMBEDDED_AGENT"));
const KERNEL_SHA256: &str = "99bb402ac077c8ede76f0f48738e944f95d89b1b3b54d6cee78d123fab0ba467";
const AGENT_SHA256: &str = "322f5a69f15a1dee895476395eb670d5a9bf19576dad2c3cbc076c125e8a1b5b";

pub fn run() -> Result<()> {
    let mut args = env::args_os().skip(1);
    match args.next().as_deref() {
        Some(arg) if arg == CHILD_ARG => std::process::exit(child_main(args)),
        Some(arg) if arg == RUN_PARITY => match_formats(),
        Some(arg) if arg == "--list" => {
            println!("{NAME}: test");
            Ok(())
        }
        Some(arg) if arg == "--ignored" => Ok(()),
        _ => {
            let executable = env::current_exe()?;
            Err(stdio_command(executable.as_os_str())
                .into_std()
                .arg(RUN_PARITY)
                .exec())
            .context("start KVM parity harness with only stdio")
        }
    }
}

fn worker_plan(
    format: RecipeFormat,
    config: &str,
    recipe: &str,
    body: &[u8],
    packages: &[Artifact<'_>],
) -> Result<BootPlan> {
    const RUN_ID: &str = "parity-worker";
    let profile = trusted_profile_for(format).context("worker KVM profile")?;
    let disk = tempfile::NamedTempFile::new()?;
    let mut writer = disk.as_file();
    let mut objects = Vec::new();
    let mut offset = 0;
    let mut push = |bytes: &[u8]| -> Result<u64> {
        let id = objects.len() as u64 + 1;
        writer.write_all(bytes)?;
        objects.push(Blob {
            id,
            disk_offset: offset,
            size_bytes: bytes.len() as u64,
            sha256: Sha256::digest(bytes).to_vec(),
        });
        offset += bytes.len() as u64;
        Ok(id)
    };
    let recipe_id = push(body)?;
    let config_id = push(config.as_bytes())?;
    let mut dependencies = Vec::new();
    let mut vminstall = Vec::new();
    for package in packages {
        let object_id = push(&package.bytes)?;
        vminstall.push(object_id);
        dependencies.push(Dependency {
            object_id,
            nevra: Some(Nevra {
                name: package.name.into(),
                version: Some("1".into()),
                release: Some(package.release.into()),
                arch: Some(package.arch.into()),
                ..Default::default()
            }),
            binary: Some(package.filename.into()),
            hdrmd5: package.hdrmd5.map(hex::decode).transpose()?,
            origin: Some(InputOrigin {
                kind: InputOriginKind::PublicObs.into(),
                project: Some("Boot".into()),
                repository: Some("native".into()),
                repository_arch: Some(ARCH.into()),
                ..Default::default()
            }),
            flags: Some(DependencyFlags {
                vminstall: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        });
    }
    // The server spec describes a complete build, not osc's dependency-only
    // install record. The worker passes the validated spec and read-only disk.
    let disk_len = offset.next_multiple_of(512);
    writer.set_len(disk_len)?;
    let spec = BuildSpec {
        run_id: RUN_ID.into(),
        identity: Some(Identity::Server(ServerIdentity {
            job_id: 1,
            attempt: 1,
            lease_generation: 1,
            lane: BuildLane::Primary.into(),
        })),
        target: Some(BuildTarget {
            project: "P".into(),
            repository: "standard".into(),
            package: "pkg".into(),
            ..Default::default()
        }),
        build_arch: ARCH.into(),
        target_arch: ARCH.into(),
        recipe: recipe.into(),
        format: format.into(),
        profile: Some(ExecutionProfile {
            profile_id: profile.id.clone(),
            isolation: profile.isolation.into(),
        }),
        required_features: vec!["input-v1".into()],
        inputs: Some(BuildInputs {
            objects,
            expanded_config_object_id: Some(config_id),
            source_origin: Some(InputOrigin {
                kind: InputOriginKind::InternalObs.into(),
                project: Some("P".into()),
                package: Some("pkg".into()),
                ..Default::default()
            }),
            sources: Some(SourceList {
                entries: vec![Source {
                    object_id: recipe_id,
                    name: recipe.into(),
                    ..Default::default()
                }],
            }),
            dependencies: Some(DependencyList {
                entries: dependencies,
            }),
            install: Some(InstallPlan {
                order_basis: InstallOrderBasis::PackageMetadata.into(),
                bootstrap_profile: Some(BootstrapProfile {
                    profile_id: profile.bootstrap_id.clone(),
                    sha256: profile.bootstrap_sha256.to_vec(),
                }),
                vminstall: Some(BootstrapList {
                    object_ids: vminstall,
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        limits: Some(BuildLimits {
            budget: Some(Budget::StaticBudget(StaticBudget {
                cpu_limit_millis: 2000,
                memory_bytes: 1024 * MIB,
                disk_bytes: 1024 * MIB,
                jobs: 2,
            })),
            max_log_bytes: MIB,
            max_output_bytes: MIB,
            max_output_files: 16,
            wall_timeout_ms: 60_000,
            handshake_timeout_ms: 30_000,
            heartbeat_timeout_ms: 30_000,
            log_idle_timeout_ms: 30_000,
        }),
        ..Default::default()
    }
    .encode_to_vec();
    let start = Start {
        spec_sha256: Sha256::digest(&spec).to_vec(),
        spec,
    };
    let validated = validate(&start, RUN_ID, &profile, disk_len)?;
    Ok(BootPlan::select(
        &validated,
        &File::open(disk.path())?,
        BOOT_GRANT,
        &Cancellation::default(),
        None,
        AGENT,
        true,
    )?)
}

#[tokio::main(flavor = "current_thread")]
async fn match_formats() -> Result<()> {
    for (fixture, config, recipe, body, format) in [
        (
            include_str!("kvm-rpm.hex"),
            "Type: spec\n",
            "pkg.spec",
            SPEC,
            RecipeFormat::Rpm,
        ),
        (DEB, DEB_CONFIG, "pkg.dsc", DSC, RecipeFormat::Debian),
        (
            include_str!("kvm-arch.hex"),
            "Type: arch\n",
            "PKGBUILD",
            b"pkgname=pkg\npkgver=1\npkgrel=1\n",
            RecipeFormat::Arch,
        ),
        (
            include_str!("kvm-apk.hex"),
            "Type: apk\nRepotype: apk\n",
            "APKBUILD",
            b"pkgname=pkg\npkgver=1\npkgrel=1\n",
            RecipeFormat::Alpine,
        ),
    ] {
        let artifacts = artifacts(fixture)?;
        let [kernel, agent, ..] = artifacts.as_slice() else {
            anyhow::bail!("{format:?} fixture must include a kernel and agent");
        };
        let plan = worker_plan(format, config, recipe, body, &artifacts[..2])
            .with_context(|| format!("{format:?} worker boot selection"))?;
        let server =
            ScriptedServer::start(steps(config, body, &[(kernel, true), (agent, true)])).await;
        let dir = workspace(&server, recipe, body)?;
        let stderr = build(&dir, false).await?;
        server
            .verify()
            .unwrap_or_else(|error| panic!("{format:?}: {stderr}\n{error}"));
        let boot = selected(&stderr).with_context(|| format!("{format:?} CLI boot selection"))?;
        let identity = plan.identity();
        let BootSource::Project {
            repository,
            object_sha256,
            format: selected_format,
        } = &identity.source;
        assert_eq!(*selected_format, format);
        assert_eq!(repository, "Boot/native");
        assert_eq!(
            *object_sha256,
            <[u8; 32]>::from(Sha256::digest(&kernel.bytes))
        );
        assert_eq!(hex::encode(identity.kernel_sha256), KERNEL_SHA256);
        assert_eq!(hex::encode(identity.agent_sha256), AGENT_SHA256);

        let fields = boot
            .strip_prefix(SELECTED)
            .context("selected boot prefix")?;
        for (key, expected) in [
            ("source", "project".into()),
            ("repository", repository.clone()),
            ("object", hex::encode(object_sha256)),
            ("format", selected_format.as_str_name().into()),
            ("kernel", hex::encode(identity.kernel_sha256)),
            ("final_initrd", hex::encode(identity.final_initrd_sha256)),
            ("agent", hex::encode(identity.agent_sha256)),
            ("profile", hex::encode(identity.profile_sha256)),
            ("protocol_minor", identity.protocol_minor.to_string()),
            ("composition", hex::encode(plan.composition_sha256())),
        ] {
            let actual = fields
                .split_ascii_whitespace()
                .filter_map(|field| field.split_once('='))
                .find_map(|(name, value)| (name == key).then_some(value));
            ensure!(
                actual == Some(expected.as_str()),
                "{format:?}: expected {key}={expected} from worker, got {actual:?} in {boot}"
            );
        }
        // Unsigned RPMs cannot seed a trusted lock. Nothing here uses an
        // external API: the initial CLI selection reads local loopback fixtures.
        if format != RecipeFormat::Rpm {
            let offline = build(&dir, true).await?;
            assert_eq!(boot, selected(&offline)?, "{format:?}");
        }
        server
            .verify()
            .expect("only the specified online project dependency requests");
    }
    println!("{NAME} ... ok");
    Ok(())
}
