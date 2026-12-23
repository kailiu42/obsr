// SPDX-License-Identifier: GPL-2.0-or-later

//! One-shot runner for a trusted OCI launcher.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use std::{env, fs::File, io, path::Path};

    use anyhow::Context;
    use obsr_builder::{core::TrustedProfile, runtime};
    use obsr_proto::builder::v1::IsolationClass;
    use rustix::fs::{Mode, OFlags, open};

    runtime::dispatch_container_tool()?;
    let args: Vec<_> = env::args().skip(1).collect();
    let (local, profile_id, bootstrap_id, digest) = match args.as_slice() {
        [flag, mode, profile, bootstrap, digest] if flag == "--local" => {
            (Some(mode), profile, bootstrap, digest)
        }
        [profile, bootstrap, digest] if profile != "--local" => (None, profile, bootstrap, digest),
        _ => anyhow::bail!(
            "usage: obsr-builder-runner [--local MODE] PROFILE_ID BOOTSTRAP_ID BOOTSTRAP_SHA256"
        ),
    };
    let mut bootstrap_sha256 = [0; 32];
    hex::decode_to_slice(digest, &mut bootstrap_sha256).context("invalid bootstrap digest")?;
    let profile = TrustedProfile {
        id: profile_id.clone(),
        bootstrap_id: bootstrap_id.clone(),
        bootstrap_sha256,
        architecture: match env::consts::ARCH {
            "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
            "powerpc64" => "ppc64",
            architecture => architecture,
        }
        .into(),
        isolation: IsolationClass::Container,
    };
    if let Some(mode) = local {
        return runtime::run_local_container(mode, &profile);
    }
    let objects = File::from(open(
        "/objects",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    runtime::run_once(
        io::stdin(),
        io::stdout().lock(),
        &objects,
        Path::new("/buildroot"),
        &profile,
    )
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("obsr-builder-runner requires Linux namespaces and cgroup v2");
    std::process::ExitCode::FAILURE
}
