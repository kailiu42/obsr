use std::{fs::File, io::Write, os::fd::AsFd};

use bytes::Bytes;
use rustix::fs::{self, FileType, Mode, OFlags};

use crate::{
    StoreError, Volume, VolumePath,
    volume::{blocking, check_device, entry_stat, new_file},
};

/// Outcome of a conditional durable append.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppendOutcome {
    /// The bytes are durable, and this is the next offset.
    Appended(u64),
    /// No bytes were written, and this is the current offset.
    OffsetMismatch(u64),
}

impl Volume {
    /// Appends a batch only when `offset` equals the current file length.
    ///
    /// An absent file has offset zero; appending an empty batch at offset zero
    /// creates it. This operation is for private, mutable staging files, not
    /// immutable objects or snapshots.
    ///
    /// # Errors
    ///
    /// Fails on unexpected entries (including links), quota exhaustion, or I/O
    /// errors. A failed write can leave a durable prefix. Cancelling the
    /// future does not interrupt a filesystem operation that has started.
    pub async fn append_at(
        &self,
        path: &VolumePath,
        offset: u64,
        chunks: Vec<Bytes>,
    ) -> Result<AppendOutcome, StoreError> {
        let locks = self.lock_path(path).await;
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let _locks = locks;
            let (parent, name) = path.split_parent();
            let existing = match volume
                .open_directory(parent)
                .and_then(|dir| open_for_append(&volume, &dir, name))
            {
                Ok(existing) => Some(existing),
                Err(StoreError::NotFound) => None,
                Err(error) => return Err(error),
            };
            let current = existing.as_ref().map_or(0, |(_, length)| *length);
            if offset != current {
                return Ok(AppendOutcome::OffsetMismatch(current));
            }
            let end = chunks
                .iter()
                .try_fold(offset, |end, chunk| end.checked_add(chunk.len() as u64))
                .filter(|end| {
                    volume
                        .0
                        .options
                        .max_object_bytes
                        .is_none_or(|max| *end <= max)
                })
                .ok_or(StoreError::ObjectTooLarge)?;
            if end == offset && existing.is_some() {
                return Ok(AppendOutcome::Appended(end));
            }

            let _space = (volume.0.options.reserve_free_bytes > 0)
                .then(|| volume.0.space.lock().expect("volume space mutex poisoned"));
            volume.check_free_space(offset, end - offset)?;
            let (mut file, created_in) = match existing {
                Some((file, _)) => (file, None),
                None => {
                    let parent = volume.ensure_parent(&path)?;
                    (new_file(&parent, name)?, Some(parent))
                }
            };
            let write_result = chunks.iter().try_for_each(|chunk| file.write_all(chunk));
            // A failed write can still have extended the file; persist its
            // size before a client can observe the resume offset.
            file.sync_data()?;
            if let Some(parent) = created_in {
                fs::fsync(parent)?;
            }
            write_result?;
            Ok(AppendOutcome::Appended(end))
        })
        .await
    }
}

fn open_for_append(
    volume: &Volume,
    parent: impl AsFd,
    name: &str,
) -> Result<(File, u64), StoreError> {
    let parent = parent.as_fd();
    let entry = entry_stat(parent, name, volume.0.device)?;
    if FileType::from_raw_mode(entry.st_mode) != FileType::RegularFile {
        return Err(StoreError::UnexpectedEntry);
    }
    let flags =
        OFlags::WRONLY | OFlags::APPEND | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let fd = fs::openat(parent, name, flags, Mode::empty())?;
    let stat = fs::fstat(&fd)?;
    check_device(&stat, volume.0.device)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1 {
        return Err(StoreError::UnexpectedEntry);
    }
    let length = u64::try_from(stat.st_size).map_err(|_| StoreError::UnexpectedEntry)?;
    Ok((File::from(fd), length))
}
