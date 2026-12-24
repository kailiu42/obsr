use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use obsr_builder::core::debian::verify_legacy_outputs;
use rustix::fs::OFlags;

pub(super) async fn verify(
    files: &BTreeMap<String, PathBuf>,
    dsc_sources: &BTreeSet<String>,
) -> Result<()> {
    let files = files.clone();
    let dsc_sources = dsc_sources.clone();
    tokio::task::spawn_blocking(move || {
        verify_legacy_outputs(&files, &dsc_sources, |path| open_staged(path))
    })
    .await?
}

fn open_staged(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "unsafe staged artifact"
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use super::*;

    #[tokio::test]
    async fn rejects_aliased_artifacts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let dsc = dir.path().join("demo.dsc");
        let name = "demo_1.orig.tar.xz";
        fs::write(
            &dsc,
            format!("Files:\n 900150983cd24fb0d6963f7d28e17f72 3 {name}\n"),
        )?;
        let target = dir.path().join("unstaged");
        fs::write(&target, b"abc")?;
        let path = dir.path().join(name);
        let files = BTreeMap::from([
            ("demo.dsc".to_owned(), dsc),
            (name.to_owned(), path.clone()),
        ]);
        symlink(&target, &path)?;
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("verifying Debian artifact"));

        fs::remove_file(&path)?;
        fs::hard_link(&target, &path)?;
        let error = verify(&files, &BTreeSet::new()).await.unwrap_err();
        assert!(format!("{error:#}").contains("unsafe staged artifact"));
        Ok(())
    }
}
