// SPDX-License-Identifier: GPL-2.0-or-later

//! One-shot runner for a trusted OCI launcher.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use std::{env, fs::File, io, path::Path};

    use anyhow::{Context, ensure};
    use obsr_builder::{core::TrustedProfile, runtime};
    use obsr_proto::builder::v1::IsolationClass;
    use rustix::fs::{Mode, OFlags, open};

    let args: Vec<_> = env::args().skip(1).collect();
    ensure!(
        args.len() == 3,
        "usage: obsr-builder-runner PROFILE_ID BOOTSTRAP_ID BOOTSTRAP_SHA256"
    );
    let mut bootstrap_sha256 = [0; 32];
    hex::decode_to_slice(&args[2], &mut bootstrap_sha256).context("invalid bootstrap digest")?;
    let profile = TrustedProfile {
        id: args[0].clone(),
        bootstrap_id: args[1].clone(),
        bootstrap_sha256,
        architecture: match env::consts::ARCH {
            "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
            "powerpc64" => "ppc64",
            architecture => architecture,
        }
        .into(),
        isolation: IsolationClass::Container,
    };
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
