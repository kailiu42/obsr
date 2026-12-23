use std::{
    error::Error,
    future::Future,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use rustix::fs::{self, AtFlags, Dev, Dir, FileType, Stat};

use crate::{
    StoreError, Volume, VolumePath,
    volume::{blocking, dot_entry, entry_stat, open_child},
};

/// The minimum time from publication or renewal until an orphan can be collected.
/// Both mtime and ctime must be at least this old.
pub const MIN_GC_GRACE: Duration = Duration::from_secs(24 * 60 * 60);
const NANOS_PER_SECOND: i128 = 1_000_000_000;

/// Results of a garbage-collection pass over an object directory.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SweepStats {
    /// Paths old enough during the scan, before rechecking under the path lock.
    pub candidates: u64,
    /// Objects retained because the reference check found a reference.
    pub referenced: u64,
    /// Directory entries removed after rechecking both age and references.
    pub removed: u64,
}

impl Volume {
    /// Deletes old, unreferenced regular files below `dir`, never following symlinks.
    ///
    /// The grace period starts at the later of mtime and ctime. Backdating
    /// mtime alone cannot make an object eligible because it updates ctime.
    ///
    /// The authoritative reference lookup runs after rechecking age under
    /// the same per-path lock as publication. It must not reenter volume
    /// mutation methods. References established after the grace period
    /// must first [`Self::renew`] or republish the object.
    ///
    /// # Errors
    ///
    /// Fails if the grace period is shorter than [`MIN_GC_GRACE`], the
    /// volume is inaccessible, or an authoritative reference lookup fails.
    pub async fn sweep<F, Fut, E>(
        &self,
        dir: &VolumePath,
        grace: Duration,
        now: SystemTime,
        mut is_referenced: F,
    ) -> Result<SweepStats, StoreError>
    where
        F: FnMut(VolumePath) -> Fut + Send,
        Fut: Future<Output = Result<bool, E>> + Send,
        E: Error + Send + Sync + 'static,
    {
        if grace < MIN_GC_GRACE {
            return Err(StoreError::GraceTooShort);
        }
        let cutoff = unix_nanos(now) - grace.as_nanos() as i128;
        let volume = self.clone();
        let dir = dir.clone();
        let mut scan = blocking(move || {
            let fd = volume.open_directory(Some(dir.as_str()))?;
            Ok(Scan {
                stack: vec![(dir, Dir::new(fd)?)],
                device: volume.0.device,
                cutoff,
            })
        })
        .await?;
        let mut stats = SweepStats::default();
        loop {
            let result = blocking(move || {
                let path = scan.next_candidate()?;
                Ok((scan, path))
            })
            .await?;
            let Some(path) = result.1 else {
                return Ok(stats);
            };
            scan = result.0;
            stats.candidates += 1;

            let locks = self.lock_path(&path).await;
            let volume = self.clone();
            let candidate = path.clone();
            let Some(parent) = blocking(move || {
                let (parent, name) = candidate.split_parent();
                let parent = match volume.open_directory(parent) {
                    Ok(parent) => parent,
                    Err(StoreError::NotFound) => return Ok(None),
                    Err(error) => return Err(error),
                };
                match entry_stat(&parent, name, volume.0.device) {
                    Ok(stat) => Ok(is_old_object(&stat, cutoff).then_some(parent)),
                    Err(StoreError::NotFound) => Ok(None),
                    Err(error) => Err(error),
                }
            })
            .await?
            else {
                continue;
            };

            if is_referenced(path.clone())
                .await
                .map_err(|error| StoreError::Reference(Box::new(error)))?
            {
                stats.referenced += 1;
                continue;
            }
            blocking(move || {
                let _locks = locks;
                fs::unlinkat(&parent, path.split_parent().1, AtFlags::empty())?;
                fs::fsync(parent)?;
                Ok(())
            })
            .await?;
            stats.removed += 1;
        }
    }
}

struct Scan {
    stack: Vec<(VolumePath, Dir)>,
    device: Dev,
    cutoff: i128,
}

impl Scan {
    fn next_candidate(&mut self) -> Result<Option<VolumePath>, StoreError> {
        while let Some((path, dir)) = self.stack.last_mut() {
            let Some(entry) = dir.next().transpose()? else {
                self.stack.pop();
                continue;
            };
            let name = entry.file_name();
            if dot_entry(name) {
                continue;
            }
            let Ok(name) = name.to_str() else {
                continue;
            };
            let fd = dir.fd()?;
            let stat = match entry_stat(fd, name, self.device) {
                Ok(stat) => stat,
                Err(StoreError::NotFound) => continue,
                Err(error) => return Err(error),
            };
            if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                let Ok(path) = path.join(name) else { continue };
                let subdir = open_child(fd, name, self.device)?;
                self.stack.push((path, Dir::new(subdir)?));
            } else if is_old_object(&stat, self.cutoff)
                && let Ok(path) = path.join(name)
            {
                return Ok(Some(path));
            }
        }
        Ok(None)
    }
}

fn is_old_object(stat: &Stat, cutoff: i128) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && gc_age_nanos(
            stat.st_mtime.into(),
            stat.st_mtime_nsec.into(),
            stat.st_ctime.into(),
            stat.st_ctime_nsec.into(),
        ) <= cutoff
}

fn gc_age_nanos(mtime_s: i128, mtime_ns: i128, ctime_s: i128, ctime_ns: i128) -> i128 {
    let modified = mtime_s * NANOS_PER_SECOND + mtime_ns;
    let changed = ctime_s * NANOS_PER_SECOND + ctime_ns;
    modified.max(changed)
}

fn unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(before_epoch) => -(before_epoch.duration().as_nanos() as i128),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grace_must_expire_for_both_timestamps() {
        let cutoff = 10 * NANOS_PER_SECOND + 5;
        assert!(gc_age_nanos(9, 0, 10, 4) < cutoff);
        assert!(gc_age_nanos(9, 0, 10, 6) > cutoff);
        assert!(gc_age_nanos(11, 0, 9, 0) > cutoff);
        assert_eq!(gc_age_nanos(10, 5, 10, 4), cutoff);
    }
}
