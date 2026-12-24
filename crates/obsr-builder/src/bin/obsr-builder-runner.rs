// SPDX-License-Identifier: GPL-2.0-or-later

//! One-shot runner for a trusted OCI launcher.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use std::{env, fs::File, io, path::Path};

    use anyhow::Context;
    use obsr_builder::{
        core::TrustedProfile,
        runtime::{self, POD_PREFLIGHT_EXIT_CODE, PodPreflightError, PodRuntime},
    };
    use obsr_proto::builder::v1::IsolationClass;
    use rustix::fs::{Mode, OFlags, open};

    runtime::dispatch_container_tool()?;
    let args: Vec<_> = env::args().skip(1).collect();
    let (local, pod, profile_id, bootstrap_id, digest) = match args.as_slice() {
        [flag, runtime, grant] if flag == "--pod-preflight" => {
            close_inherited_fds()?;
            return runtime::run_pod_preflight(runtime.parse()?, grant.parse()?);
        }
        [flag, runtime, grant, profile, bootstrap, digest] if flag == "--pod" => (
            None,
            Some((runtime.parse::<PodRuntime>()?, grant.parse()?)),
            profile,
            bootstrap,
            digest,
        ),
        [flag, mode, profile, bootstrap, digest] if flag == "--local" => {
            (Some(mode), None, profile, bootstrap, digest)
        }
        [profile, bootstrap, digest] if profile != "--local" && profile != "--pod" => {
            (None, None, profile, bootstrap, digest)
        }
        _ => anyhow::bail!(
            "usage: obsr-builder-runner [--local MODE | --pod userns|kata DISK_BYTES] \
             PROFILE_ID BOOTSTRAP_ID BOOTSTRAP_SHA256\n\
             or: obsr-builder-runner --pod-preflight userns|kata DISK_BYTES"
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
        isolation: pod.map_or(IsolationClass::Container, |(runtime, _)| {
            runtime.isolation()
        }),
    };
    if let Some((runtime, grant)) = pod {
        close_inherited_fds()?;
        let result = runtime::run_pod(runtime, grant, &profile);
        if let Err(error) = &result
            && error.is::<PodPreflightError>()
        {
            eprintln!("{error:#}");
            std::process::exit(POD_PREFLIGHT_EXIT_CODE);
        }
        return result;
    }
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

#[cfg(target_os = "linux")]
fn close_inherited_fds() -> anyhow::Result<()> {
    use std::{env, fs, io, os::unix::process::CommandExt as _, process::Command};

    use anyhow::{Context, ensure};

    const CLOSED: &str = "OBSR_RUNNER_FDS_CLOSED";
    let paths = fs::read_dir("/proc/self/fd")?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    for path in paths {
        let fd: u32 = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("invalid procfs descriptor name")?
            .parse()?;
        if fd > 2 && !fs::read_link(path).is_err_and(|err| err.kind() == io::ErrorKind::NotFound) {
            ensure!(
                env::var_os(CLOSED).is_none(),
                "could not close inherited Pod descriptors"
            );
            // Run bounded, fixed shell builtins without startup files or inherited
            // environment. The exec preserves only the three standard streams.
            let script = r#"
                for path in /proc/self/fd/*; do
                    fd=${path##*/}
                    case "$fd" in
                        [012]) ;;
                        *) exec {fd}>&- || exit 125 ;;
                    esac
                done
                exec -- "$@"
            "#;
            return Err(Command::new("/usr/bin/bash")
                .env_clear()
                .env(CLOSED, "1")
                .args(["--noprofile", "--norc", "-c", script, "obsr-pod-close-fds"])
                .arg(env::current_exe()?)
                .args(env::args_os().skip(1))
                .exec())
            .context("close inherited Pod descriptors");
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("obsr-builder-runner requires Linux namespaces and cgroup v2");
    std::process::ExitCode::FAILURE
}
