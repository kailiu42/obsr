use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, Result};
use obsr_osc_core::testing::ScriptedServer;
use sha2::{Digest as _, Sha256};

use super::local_kvm_fixture::{
    DEB, DEB_CONFIG, DSC, SELECTED, artifacts, build, selected, steps, workspace,
};

#[tokio::test]
async fn rejects_ineligible_or_invalid_project_boot_inputs() -> Result<()> {
    let artifacts = artifacts(DEB)?;
    let [kernel, _, missing_initrd, wrong_arch, invalid_agent] = artifacts.as_slice() else {
        panic!("unexpected Debian fixture contents");
    };
    for (packages, expected) in [
        (vec![(kernel, false)], "VMinstall: kernel-obs-build"),
        (
            vec![(kernel, true), (missing_initrd, true)],
            "duplicate native dependency kernel-obs-build",
        ),
        (vec![(missing_initrd, true)], "matching initrd"),
        (
            vec![(wrong_arch, true)],
            "requires a frozen version and native architecture amd64",
        ),
        (
            vec![(kernel, true), (invalid_agent, true)],
            "guest agent protocol member missing",
        ),
    ] {
        let mut script = steps(DEB_CONFIG, DSC, &packages);
        if packages
            .iter()
            .filter(|(package, _)| package.name == kernel.name)
            .count()
            > 1
        {
            // Duplicate identities are rejected before downloading either candidate.
            script.pop();
        }
        let server = ScriptedServer::start(script).await;
        let dir = workspace(&server, "pkg.dsc", DSC)?;
        let stderr = build(&dir, false).await?;
        server
            .verify()
            .unwrap_or_else(|error| panic!("{stderr}\n{error}"));
        assert!(
            stderr.contains(expected) && !stderr.contains(SELECTED),
            "{stderr}"
        );
        let offline = build(&dir, true).await?;
        assert!(offline.contains("trusted native lock"), "{offline}");
        server
            .verify()
            .expect("offline must not make an API request");
    }
    Ok(())
}

fn cached_object(dir: &Path, digest: &str) -> Result<Option<PathBuf>> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            if let Some(path) = cached_object(&entry.path(), digest)? {
                return Ok(Some(path));
            }
        } else if entry.file_name() == digest {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

#[tokio::test]
async fn offline_rejects_a_changed_cached_boot_object() -> Result<()> {
    let artifacts = artifacts(DEB)?;
    let kernel = &artifacts[0];
    let server = ScriptedServer::start(steps(
        DEB_CONFIG,
        DSC,
        &[(kernel, true), (&artifacts[1], true)],
    ))
    .await;
    let dir = workspace(&server, "pkg.dsc", DSC)?;
    let online = build(&dir, false).await?;
    server
        .verify()
        .unwrap_or_else(|error| panic!("{online}\n{error}"));
    selected(&online)?;

    let digest = hex::encode(Sha256::digest(&kernel.bytes));
    let object = cached_object(&dir.path().join("cache"), &digest)?
        .context("kernel must be staged as a pinned native object")?;
    let mut corrupted = kernel.bytes.clone();
    corrupted[0] ^= 1;
    fs::write(object, corrupted)?;
    let stderr = build(&dir, true).await?;
    for expected in [kernel.filename, "SHA-256 mismatch", "--offline"] {
        assert!(stderr.contains(expected), "{stderr}");
    }
    assert!(!stderr.contains(SELECTED), "{stderr}");
    server
        .verify()
        .expect("offline builds may not contact the API");
    Ok(())
}
