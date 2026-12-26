//! Read bounded runner artifacts from read-only mounts and upload them once.

use std::{
    fs::File,
    io::{self, Read as _},
    path::Path,
};

use anyhow::{Context as _, Result, ensure};
use bytes::Bytes;
use reqwest::{StatusCode, header};
use rustix::fs::{self, Mode, OFlags, ResolveFlags};

use super::TransferClient;
use crate::output::{DiffLimits, OutputError, TARGET_LIMIT, pack_attribution};

pub(crate) const OUTPUT_TOO_LARGE: i32 = 42;
pub(crate) const INVALID_OUTPUT: i32 = 43;

#[derive(Debug, thiserror::Error)]
enum SendOutputError {
    #[error("planner output exceeds its byte limit")]
    TooLarge,
    #[error("expected a regular planner output file")]
    Invalid,
}

pub(crate) fn exit_code(error: &anyhow::Error) -> Option<i32> {
    match (
        error.downcast_ref::<SendOutputError>(),
        error.downcast_ref::<OutputError>(),
    ) {
        (Some(SendOutputError::TooLarge), _) | (_, Some(OutputError::TooLarge)) => {
            Some(OUTPUT_TOO_LARGE)
        }
        (Some(SendOutputError::Invalid), _) | (_, Some(_)) => Some(INVALID_OUTPUT),
        _ => None,
    }
}

pub(crate) async fn run() -> Result<()> {
    let plan_limit: usize = std::env::var("OBSR_PLANNER_PLAN_LIMIT")?.parse()?;
    let diff_limits = DiffLimits::from_env()?;
    let client = TransferClient::load().await?;
    let (plan, targets, (sigdata, diff)) = tokio::task::spawn_blocking(move || -> Result<_> {
        let out = fs::open(
            "/obsr/out",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok((
            read_output(&out, "plan.json", plan_limit)?,
            read_output(&out, "targets.json", TARGET_LIMIT)?,
            pack_attribution(Path::new("/obsr/work"), diff_limits)?,
        ))
    })
    .await??;

    for (name, body) in [("output", plan), ("targets", targets), ("sigdata", sigdata)]
        .into_iter()
        .chain(diff.map(|archive| ("diff", archive)))
    {
        let request = client
            .client
            .put(client.url(&["v1", name])?)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Bytes::from(body));
        let status = client.request(request).await?.status();
        if status == StatusCode::PAYLOAD_TOO_LARGE {
            return Err(SendOutputError::TooLarge.into());
        }
        // If the acknowledgement was lost, replay finds the exact upload
        // already registered under this one-use, per-artifact ticket slot.
        ensure!(
            matches!(status, StatusCode::NO_CONTENT | StatusCode::CONFLICT),
            "planner {name} upload returned {status}"
        );
    }
    Ok(())
}

fn read_output(dir: &impl std::os::fd::AsFd, name: &str, limit: usize) -> Result<Vec<u8>> {
    let fd = fs::openat2(
        dir,
        name,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
    )
    .map_err(|error| match error {
        rustix::io::Errno::NOENT
        | rustix::io::Errno::ACCESS
        | rustix::io::Errno::LOOP
        | rustix::io::Errno::XDEV
        | rustix::io::Errno::NXIO => SendOutputError::Invalid.into(),
        _ => anyhow::Error::from(io::Error::from(error)),
    })
    .with_context(|| format!("open planner {name}"))?;
    let file = File::from(fd);
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), SendOutputError::Invalid);
    ensure!(metadata.len() <= limit as u64, SendOutputError::TooLarge);
    let mut bytes = Vec::new();
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= limit, SendOutputError::TooLarge);
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_rejects_symlinks_and_oversized_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let real = temp.path().join("file");
        std::fs::write(&real, b"report")?;
        std::os::unix::fs::symlink(&real, temp.path().join("plan.json"))?;
        let dir = File::open(temp.path())?;
        assert!(matches!(
            read_output(&dir, "plan.json", 64)
                .unwrap_err()
                .downcast_ref(),
            Some(SendOutputError::Invalid)
        ));
        assert!(matches!(
            read_output(&dir, "file", 5).unwrap_err().downcast_ref(),
            Some(SendOutputError::TooLarge)
        ));
        assert_eq!(read_output(&dir, "file", 6)?, b"report");
        Ok(())
    }
}
