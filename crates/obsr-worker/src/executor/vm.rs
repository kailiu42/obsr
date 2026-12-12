use std::borrow::Cow;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};
use obsr_proto::dataplane::validate_result_name;
use rustix::io::Errno;
use rustix::mount::{self, UnmountFlags};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio::io::AsyncReadExt;

/// Supported obs-build isolation backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum VmType {
    Chroot,
    Kvm,
    Podman,
    Qemu,
    Lxc,
}

impl VmType {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Chroot => "chroot",
            Self::Kvm => "kvm",
            Self::Podman => "podman",
            Self::Qemu => "qemu",
            Self::Lxc => "lxc",
        }
    }

    pub(super) fn supports_sysrq(self) -> bool {
        matches!(self, Self::Kvm | Self::Qemu)
    }
}

pub(super) fn build_root(root: &Path, vm: VmType) -> PathBuf {
    // --clean is allowed to wipe the build root, not the inputs and control files.
    if vm == VmType::Lxc {
        // LXC derives its container name from the basename, not the full path.
        let mut name = OsString::from(".mount-lxc-");
        name.push(root.file_name().unwrap_or_default());
        root.join(name)
    } else {
        root.join(".mount")
    }
}

pub(super) async fn directory_exists(path: &Path) -> Result<bool> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) => {
            ensure!(meta.is_dir(), "{} is not a build directory", path.display());
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspecting {}", path.display())),
    }
}

/// The recipe alias supplies Podman's globally scoped container name.
pub(super) struct PodmanRecipe(String);

impl PodmanRecipe {
    const STATE: &str = ".podman-recipe";

    // obs-build's build-vm-podman names the container after RECIPEFILE, then
    // the second-stage build strips OBS source-service prefixes from the recipe.
    fn prefix(root: &Path) -> String {
        let hash: [u8; 16] = Md5::digest(root.as_os_str().as_bytes()).into();
        format!("_service:obsr-{:032x}:", u128::from_be_bytes(hash))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    pub(super) fn new(root: &Path, recipe: &str) -> Result<Self> {
        let basename = recipe
            .strip_prefix("_service:")
            .and_then(|service_output| service_output.rsplit_once(':'))
            .map_or(recipe, |(_, basename)| basename);
        let alias = format!("{}{basename}", Self::prefix(root));
        validate_result_name(&alias).context("invalid Podman recipe alias")?;
        Ok(Self(alias))
    }

    pub(super) async fn materialize(&self, root: &Path, path: &Path, alias: &Path) -> Result<()> {
        tokio::fs::rename(path, alias)
            .await
            .context("assigning Podman recipe alias")?;
        tokio::fs::write(root.join(Self::STATE), self.as_str())
            .await
            .context("recording Podman recipe alias")?;
        Ok(())
    }

    pub(super) async fn load(root: &Path) -> Result<Option<Self>> {
        use rustix::fs::{Mode, OFlags, open};

        let path = root.join(Self::STATE);
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let fd = match open(&path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error).context("opening Podman recipe state"),
        };
        let file = tokio::fs::File::from_std(fs::File::from(fd));
        ensure!(
            file.metadata().await?.is_file(),
            "invalid Podman recipe state"
        );
        let mut alias = String::new();
        file.take(256).read_to_string(&mut alias).await?;
        ensure!(
            alias.starts_with(&Self::prefix(root)) && validate_result_name(&alias).is_ok(),
            "invalid Podman recipe state"
        );
        Ok(Some(Self(alias)))
    }
}

pub(super) async fn detach_mounts(root: &Path) -> Result<()> {
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || detach_mounts_sync(&root)).await?
}

/// Remove a slot only after obs-build has stopped and no mount remains below it.
pub(crate) async fn clear_root(root: &Path) -> Result<()> {
    let root = root.to_owned();
    tokio::task::spawn_blocking(move || {
        detach_mounts_sync(&root)?;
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
