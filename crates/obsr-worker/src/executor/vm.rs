use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rustix::io::Errno;
use rustix::mount::{self, UnmountFlags};
use schemars::JsonSchema;
use serde::Deserialize;

/// Supported worker isolation backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum VmType {
    Kvm,
    Podman,
    Kube,
}

impl VmType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Kvm => "kvm",
            Self::Podman => "podman",
            Self::Kube => "kube",
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("detaching slot mounts")]
pub(crate) struct MountDetach;

/// Remove a quiescent slot only after confirming no mount remains below it.
pub(crate) async fn clear_root(root: &Path) -> Result<()> {
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || {
        detach_mounts_sync(&root).context(MountDetach)?;
        match fs::remove_dir_all(&root) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("clearing {}", root.display())),
        }
    })
    .await?
}

fn detach_mounts_sync(root: &Path) -> Result<()> {
    // Canonicalize the trusted parent, not the possibly mounted slot itself.
    let parent = root.parent().context("slot root has no parent")?;
    let parent = match fs::canonicalize(parent) {
        Ok(parent) => parent,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("resolving slot parent directory"),
    };
    let root = parent.join(root.file_name().context("slot root has no basename")?);
    let mounted_paths = || -> Result<Vec<PathBuf>> {
        let mountinfo = fs::read("/proc/self/mountinfo").context("reading mount table")?;
        Ok(mount_points(&mountinfo)
            .filter(|path| path.starts_with(&root))
            .map(Cow::into_owned)
            .collect())
    };

    let mut mounts = mounted_paths()?;
    if mounts.is_empty() {
        return Ok(());
    }
    // Nested mounts must be detached first; the table also contains bind mounts
    // on the same device, which a filesystem-device comparison would miss.
    mounts.sort_unstable_by_key(|path| std::cmp::Reverse(path.as_os_str().len()));
    for path in mounts {
        match mount::unmount(&path, UnmountFlags::DETACH | UnmountFlags::NOFOLLOW) {
            Ok(()) | Err(Errno::INVAL | Errno::NOENT) => {}
            Err(error) => {
                return Err(error).with_context(|| format!("unmounting {}", path.display()));
            }
        }
    }
    ensure!(
        mounted_paths()?.is_empty(),
        "mounts still present below {}",
        root.display()
    );
    Ok(())
}

fn mount_points(mountinfo: &[u8]) -> impl Iterator<Item = Cow<'_, Path>> {
    mountinfo
        .split(|&byte| byte == b'\n')
        .filter_map(|line| line.split(|&byte| byte == b' ').nth(4))
        .map(|field| {
            if !field.contains(&b'\\') {
                return Cow::Borrowed(Path::new(OsStr::from_bytes(field)));
            }
            let mut path = Vec::with_capacity(field.len());
            let mut remaining = field;
            while let Some((&byte, rest)) = remaining.split_first() {
                let decoded = match rest {
                    [b'0', b'4', b'0', ..] => Some(b' '),
                    [b'0', b'1', b'1', ..] => Some(b'\t'),
                    [b'0', b'1', b'2', ..] => Some(b'\n'),
                    [b'1', b'3', b'4', ..] => Some(b'\\'),
                    _ => None,
                };
                if let (b'\\', Some(decoded)) = (byte, decoded) {
                    path.push(decoded);
                    remaining = &rest[3..];
                } else {
                    path.push(byte);
                    remaining = rest;
                }
            }
            Cow::Owned(PathBuf::from(OsString::from_vec(path)))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_mount_escapes_before_matching_slot_ancestry() {
        let mountinfo = b"17 12 0:14 / /work/1/.mount/proc\\040name rw - proc proc rw\n\
                          18 12 0:15 / /work/10/.mount rw - tmpfs tmpfs rw\n";
        let paths: Vec<_> = mount_points(mountinfo)
            .filter(|path| path.starts_with("/work/1"))
            .map(Cow::into_owned)
            .collect();
        assert_eq!(paths, [PathBuf::from("/work/1/.mount/proc name")]);
    }
}
