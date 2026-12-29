use std::{fs, os::unix::fs::MetadataExt as _, path::Path};

use anyhow::{Context as _, Result, ensure};
use rustix::fs::{Mode, OFlags, open};
use tokio::{fs::File, io::AsyncWriteExt as _};

pub(super) fn open_append(root: &Path) -> Result<fs::File> {
    let flags = OFlags::WRONLY
        | OFlags::APPEND
        | OFlags::CREATE
        | OFlags::CLOEXEC
        | OFlags::NOFOLLOW
        | OFlags::NONBLOCK;
    let fd = open(root.join(".build.log"), flags, Mode::RUSR | Mode::WUSR)
        .context("opening build logfile")?;
    let file = fs::File::from(fd);
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.nlink() == 1,
        "unsafe build logfile"
    );
    Ok(file)
}

/// Append a worker diagnostic without following links in the logfile path.
pub(crate) async fn note(root: &Path, message: &str) -> Result<()> {
    let mut log = File::from_std(open_append(root)?);
    log.write_all(b"\nobsr-worker: ").await?;
    log.write_all(message.as_bytes()).await?;
    log.write_all(b"\n").await?;
    log.flush().await?;
    Ok(())
}
