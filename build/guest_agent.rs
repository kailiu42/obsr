// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    env,
    error::Error,
    path::Path,
    process::{Command, ExitCode},
};

use serde_json::Value;

pub(crate) fn embed() -> ExitCode {
    match build() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error embedding the OBSR guest agent: {error}");
            ExitCode::FAILURE
        }
    }
}

fn build() -> Result<(), Box<dyn Error>> {
    println!("cargo::rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS")? != "linux" {
        return Ok(());
    }
    let arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    let (gnu, musl) = match arch.as_str() {
        "x86_64" => ("x86_64-unknown-linux-gnu", "x86_64-unknown-linux-musl"),
        "aarch64" => ("aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl"),
        _ => {
            let message = format!("native OBSR guests require x86_64 or aarch64 Linux, not {arch}");
            return Err(message.into());
        }
    };
    // A native GNU host uses its installed Rust target and static libc. Other hosts
    // can cross-link the matching musl target using only the Rust toolchain.
    let target = if env::var("HOST")? == gnu { gnu } else { musl };
    let cargo = env::var_os("CARGO").ok_or("Cargo did not set CARGO")?;
    let metadata = output(Command::new(&cargo).args([
        "metadata",
        "--locked",
        "--no-deps",
        "--format-version",
        "1",
    ]))?;
    let metadata: Value = serde_json::from_str(&metadata)?;
    let path = |key: &str| {
        metadata[key]
            .as_str()
            .map(Path::new)
            .ok_or_else(|| format!("missing {key} in Cargo metadata"))
    };
    let root = path("workspace_root")?;
    let script = root.join("crates/obsr-guest-agent/build-static.sh");
    // Cargo serializes both consumers on this separate target directory, then
    // reuses the completed release build. Using the outer build dir would deadlock.
    let cache = path("target_directory")?.join("obsr-embedded-guest");
    let artifact = output(
        Command::new("bash")
            .arg(&script)
            .args([target])
            .arg(&cache)
            .current_dir(root),
    )?;
    let artifact = Path::new(artifact.trim_end_matches('\n'));
    println!(
        "cargo::rustc-env=OBSR_EMBEDDED_AGENT={}",
        artifact.display()
    );

    for name in [".cargo", "Cargo.lock", "Cargo.toml", "rust-toolchain.toml"] {
        watch(&root.join(name));
    }
    watch(&script);
    watch(artifact);
    for name in ["CARGO_HOME", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
        println!("cargo::rerun-if-env-changed={name}");
    }

    // A nested build is not a dependency edge in Cargo's outer graph. Track the
    // transitive path packages ourselves, including build scripts and their inputs.
    let dependencies = output(Command::new(cargo).current_dir(root).args([
        "tree",
        "--locked",
        "--color",
        "never",
        "--prefix",
        "none",
        "--edges",
        "normal,build",
        "--package",
        "obsr-guest-agent",
        "--target",
        target,
    ]))?;
    for line in dependencies.lines() {
        let line = line.strip_suffix(" (*)").unwrap_or(line);
        if let Some((_, dir)) = line.split_once(" (")
            && let Some(dir) = dir.strip_suffix(')')
            && Path::new(dir).is_absolute()
        {
            watch(Path::new(dir));
        }
    }
    Ok(())
}

fn watch(path: &Path) {
    println!("cargo::rerun-if-changed={}", path.display());
}

fn output(command: &mut Command) -> Result<String, Box<dyn Error>> {
    let result = command
        .output()
        .map_err(|error| format!("could not run {command:?}: {error}"))?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr);
        return Err(format!("{command:?} failed:\n{stderr}").into());
    }
    Ok(String::from_utf8(result.stdout)?)
}
