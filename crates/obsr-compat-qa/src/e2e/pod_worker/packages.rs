//! Build one generation of each package fixture and install its authenticated downloads offline.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use tokio::process::Command;

use crate::e2e::Run;

const HELLO_PROJECT: &str = "obsr-e2e:hello";
const HELLO_PACKAGE: &str = "obsr-e2e-hello";
const HELLO_SPEC: &str = "obsr-e2e-hello.spec";

pub(in crate::e2e) const STEPS: &[(&str, &[&str])] = &[
    ("pod.rpm.seed", &["pod.preflight"]),
    ("pod.rpm.build", &["pod.rpm.seed"]),
    ("pod.rpm.install", &["pod.rpm.build"]),
    ("pod.debian.seed", &["pod.preflight"]),
    ("pod.debian.build", &["pod.debian.seed"]),
    ("pod.debian.install", &["pod.debian.build"]),
    ("pod.arch.seed", &["pod.preflight"]),
    ("pod.arch.build", &["pod.arch.seed"]),
    ("pod.arch.install", &["pod.arch.build"]),
    ("pod.alpine.seed", &["pod.preflight"]),
    ("pod.alpine.build", &["pod.alpine.seed"]),
    ("pod.alpine.install", &["pod.alpine.build"]),
];

pub(in crate::e2e) async fn step(run: &mut Run, id: &str) -> Result<()> {
    match id {
        "pod.rpm.seed" => {
            run.login_admin().await?;
            run.reset_projects(&[HELLO_PROJECT, "obsr-e2e:base"])
                .await?;
            run.base_project().await?;
            run.project_meta("prj", HELLO_PROJECT, "meta/hello.xml")
                .await?;
            run.require_pod_policy(&[HELLO_PROJECT]).await?;
            run.hello_package().await?;
            run.signkey().await?;
            run.base_upload().await?;
            run.base_ready().await
        }
        "pod.rpm.build" => {
            submit_rpm(run).await?;
            run.build_wait().await?;
            run.build_log().await?;
            run.build_binaries().await
        }
        "pod.rpm.install" => {
            offline_install(
                run,
                "rpm",
                "leap",
                &[
                    ("hello.rpm", "/packages/hello.rpm"),
                    ("pubkey.asc", "/trust/project.asc"),
                ],
            )
            .await
        }
        "pod.debian.seed" => {
            run.debian_projects().await?;
            run.debian_seed().await
        }
        "pod.debian.build" => {
            // Build Support once, with the existing canonical Type: dsc configuration.
            run.debian_bootstrap_support().await?;
            run.debian_build("v1").await
        }
        "pod.debian.install" => {
            offline_install(
                run,
                "debian",
                "debian",
                &[("debian-build-v1/artifacts", "/packages")],
            )
            .await
        }
        "pod.arch.seed" => {
            run.arch_projects().await?;
            run.arch_seed_local().await
        }
        "pod.arch.build" => run.arch_build("1.0").await,
        "pod.arch.install" => {
            offline_install(
                run,
                "arch",
                "arch",
                &[
                    ("arch-build-1.0", "/packages"),
                    ("pacman/project.asc", "/trust/project.asc"),
                    ("pacman/fingerprint", "/trust/fingerprint"),
                ],
            )
            .await
        }
        "pod.alpine.seed" => {
            run.alpine_projects().await?;
            run.alpine_key().await?;
            run.alpine_seed().await?;
            Ok(())
        }
        "pod.alpine.build" => run.alpine_build(false).await,
        "pod.alpine.install" => {
            offline_install(
                run,
                "alpine",
                "alpine",
                &[
                    ("alpine-build-v1", "/packages"),
                    ("apk/project-key.pem", "/trust/key.pem"),
                    ("apk/key-name", "/trust/key-name"),
                ],
            )
            .await
        }
        _ => bail!("unknown pod-worker package step {id}"),
    }
}

async fn submit_rpm(run: &Run) -> Result<()> {
    const FIRST_VERSION: &str = "Version:        1.0";

    run.osc_args(&["co", HELLO_PROJECT, HELLO_PACKAGE], None)
        .await?;
    let work = run.private.join(HELLO_PROJECT).join(HELLO_PACKAGE);
    let fixture = run.root.join("e2e/fixtures/hello");
    let spec = fs::read_to_string(fixture.join(HELLO_SPEC))?;
    ensure!(
        spec.lines().any(|line| line == FIRST_VERSION),
        "hello fixture has unexpected version"
    );
    // The shared RPM build collector expects 2.0; don't submit the initial 1.0
    // revision from the CLI lifecycle, since it could schedule a second job.
    fs::write(
        work.join(HELLO_SPEC),
        spec.replacen(FIRST_VERSION, "Version:        2.0", 1),
    )?;
    fs::copy(fixture.join("hello.sh"), work.join("hello.sh"))?;
    run.osc_args(&["add", HELLO_SPEC, "hello.sh"], Some(&work))
        .await?;
    run.osc_args(&["ci", "-m", "Submit hello fixture"], Some(&work))
        .await?;
    Ok(())
}

async fn offline_install(
    run: &Run,
    format: &str,
    image: &str,
    inputs: &[(&str, &str)],
) -> Result<()> {
    let image = run.pinned_image(image)?;
    let mut cmd = Command::new(&run.engine);
    cmd.args([
        "run",
        "--rm",
        "--platform",
        "linux/amd64",
        "--network",
        "none",
    ]);
    bind(
        &mut cmd,
        &run.root.join("e2e/fixtures/pod-worker/packages/install.sh"),
        "/install.sh",
    )?;
    for (name, target) in inputs {
        bind(&mut cmd, &run.private.join(name), target)?;
    }
    cmd.args([&image, "/bin/sh", "/install.sh", format]);
    run.exec(&mut cmd).await?;
    let mut files = Vec::new();
    archives(&run.private.join(inputs[0].0), &mut files)?;
    files.sort_unstable();
    ensure!(
        !files.is_empty(),
        "no installed fixture archives to identify"
    );
    let mut digests = Vec::with_capacity(files.len());
    for file in files {
        let hash =
            super::super::exec::capture(Command::new("sha256sum").arg(&file), &run.private).await?;
        ensure!(
            hash.status.success(),
            "cannot hash installed fixture archive"
        );
        let sha256 = std::str::from_utf8(&hash.stdout)?
            .split_ascii_whitespace()
            .next()
            .filter(|digest| digest.len() == 64)
            .context("missing installed fixture digest")?;
        digests.push(json!({"name": file.file_name(), "sha256": sha256}));
    }
    fs::write(
        run.artifacts.join(format!("{}.json", run.step)),
        serde_json::to_vec_pretty(&json!({"image": image, "platform": "linux/amd64",
                                         "network": "none", "archives": digests}))?,
    )?;
    Ok(())
}

fn archives(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let ty = fs::symlink_metadata(path)?.file_type();
    if ty.is_dir() {
        for entry in fs::read_dir(path)? {
            archives(&entry?.path(), out)?;
        }
    } else if ty.is_file()
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| {
                [".rpm", ".deb", ".pkg.tar.zst", ".apk"]
                    .iter()
                    .any(|ext| name.ends_with(ext))
            })
    {
        out.push(path.to_owned());
    }
    Ok(())
}

fn bind(cmd: &mut Command, source: &Path, target: &str) -> Result<()> {
    cmd.arg("--mount").arg(format!(
        "type=bind,source={},target={target},readonly",
        source.canonicalize()?.display()
    ));
    Ok(())
}
