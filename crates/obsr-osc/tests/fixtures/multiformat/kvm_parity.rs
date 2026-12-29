use std::{env, fs::File, io::Write as _, os::unix::process::CommandExt as _};

use anyhow::{Context as _, Result, ensure};
use obsr_builder::{
    core::{recipe_format, validate},
    driver::Cancellation,
    kvm::{
        BootPlan, BootSource,
        extract::{CHILD_ARG, child_main},
        trusted_profile_for,
    },
};
use obsr_osc_core::testing::ScriptedServer;
use sha2::{Digest as _, Sha256};

use super::{
    SPEC,
    local_kvm::{
        DEB, DEB_CONFIG, DSC, SELECTED, artifacts, build, selected, stdio_command, steps, workspace,
    },
};

const NAME: &str = "cli_and_worker_boot_composition_match_in_all_four_native_formats";
const RUN_PARITY: &str = "--run-kvm-parity";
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

// Infer the wire Start type from the builder's validator, without importing the
// protocol crate into osc.
fn with_default<T: Default, R>(run: impl FnOnce(&T) -> R, init: impl FnOnce(&mut T)) -> R {
    let mut value = T::default();
    init(&mut value);
    run(&value)
}

// The worker-*.hex files contain complete server-identity BuildSpecs, not
// osc's dependency-only install records. To reproduce them, check out
// 7c0b295d and emit hex::encode(&spec) after worker_plan's encode_to_vec(),
// once per format, with `cargo test -p obsr-osc --test local_kvm_parity`.
// The corresponding object disk is recipe, config, kernel, agent, then zero
// padding to a 512-byte boundary.
fn worker_plan(spec: &str, recipe: &str, objects: [&[u8]; 4]) -> Result<BootPlan> {
    const RUN_ID: &str = "parity-worker";
    let format = recipe_format(recipe).context("worker recipe format")?;
    let profile = trusted_profile_for(format).context("worker KVM profile")?;
    let disk_len = objects
        .iter()
        .map(|bytes| bytes.len() as u64)
        .sum::<u64>()
        .next_multiple_of(512);
    let spec = hex::decode(spec.lines().collect::<String>())?;
    let validated = with_default(
        |start| validate(start, RUN_ID, &profile, disk_len),
        |start| {
            start.spec_sha256 = Sha256::digest(&spec).to_vec();
            start.spec = spec;
        },
    )?;
    let disk = tempfile::NamedTempFile::new()?;
    let mut writer = disk.as_file();
    let inputs = validated.spec().inputs.as_ref().context("worker inputs")?;
    ensure!(inputs.objects.len() == objects.len(), "worker object count");
    let mut offset = 0;
    for (blob, bytes) in inputs.objects.iter().zip(objects) {
        ensure!(
            (blob.disk_offset, blob.size_bytes, blob.sha256.as_slice())
                == (offset, bytes.len() as u64, &Sha256::digest(bytes)[..]),
            "worker object {} no longer matches its disk fixture",
            blob.id
        );
        writer.write_all(bytes)?;
        offset += blob.size_bytes;
    }
    writer.set_len(disk_len)?;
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
    for (fixture, config, recipe, body, spec) in [
        (
            include_str!("kvm-rpm.hex"),
            "Type: spec\n",
            "pkg.spec",
            SPEC,
            include_str!("worker-rpm.hex"),
        ),
        (
            DEB,
            DEB_CONFIG,
            "pkg.dsc",
            DSC,
            include_str!("worker-debian.hex"),
        ),
        (
            include_str!("kvm-arch.hex"),
            "Type: arch\n",
            "PKGBUILD",
            b"pkgname=pkg\npkgver=1\npkgrel=1\n",
            include_str!("worker-arch.hex"),
        ),
        (
            include_str!("kvm-apk.hex"),
            "Type: apk\nRepotype: apk\n",
            "APKBUILD",
            b"pkgname=pkg\npkgver=1\npkgrel=1\n",
            include_str!("worker-alpine.hex"),
        ),
    ] {
        let format = recipe_format(recipe).context("fixture recipe format")?;
        let artifacts = artifacts(fixture)?;
        let [kernel, agent, ..] = artifacts.as_slice() else {
            anyhow::bail!("{format:?} fixture must include a kernel and agent");
        };
        let plan = worker_plan(
            spec,
            recipe,
            [body, config.as_bytes(), &kernel.bytes, &agent.bytes],
        )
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
        if recipe != "pkg.spec" {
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
