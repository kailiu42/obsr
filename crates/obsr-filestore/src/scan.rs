use std::ops::ControlFlow;

use rustix::fs::{Dir, FileType};

use crate::{
    ObjectReader, StoreError, Volume, VolumePath,
    volume::{blocking, dot_entry, entry_type, open_child, open_regular},
};

/// Entry returned by a confined volume scan.
pub enum DirectoryEntry {
    /// A real directory on the volume's filesystem.
    Directory,
    /// A pinned read-only descriptor and its snapshot.
    File(ObjectReader),
}

impl Volume {
    /// Visits directories and regular files without buffering entries or following symlinks.
    ///
    /// `depth` is the number of directory levels to descend below the supplied directory.
    /// A missing starting directory is treated as empty. Callbacks run on the blocking
    /// pool without volume locks; returning `Break` stops traversal.
    ///
    /// # Errors
    ///
    /// Returns filesystem or callback errors.
    pub async fn scan_directory<T: Send + 'static>(
        &self,
        path: VolumePath,
        depth: usize,
        mut state: T,
        mut visit: impl FnMut(&mut T, VolumePath, DirectoryEntry) -> Result<ControlFlow<()>, StoreError>
        + Send
        + 'static,
    ) -> Result<T, StoreError> {
        let volume = self.clone();
        blocking(move || {
            let root = match volume.open_directory(Some(path.as_str())) {
                Ok(root) => root,
                Err(StoreError::NotFound) => return Ok(state),
                Err(error) => return Err(error),
            };
            let mut stack = vec![(path, Dir::new(root)?)];
            loop {
                let level = stack.len();
                let Some((dir_path, dir)) = stack.last_mut() else {
                    break;
                };
                let Some(entry) = dir.next().transpose()? else {
                    stack.pop();
                    continue;
                };
                let name = entry.file_name();
                if dot_entry(name) {
                    continue;
                }
                let Ok(name) = name.to_str() else { continue };
                let Ok(path) = dir_path.join(name) else {
                    continue;
                };
                let fd = dir.fd()?;
                match entry_type(fd, name, volume.0.device) {
                    Ok(FileType::Directory) => {
                        if visit(&mut state, path.clone(), DirectoryEntry::Directory)?.is_break() {
                            break;
                        }
                        if level <= depth {
                            match open_child(fd, name, volume.0.device) {
                                Ok(child) => stack.push((path, Dir::new(child)?)),
                                Err(StoreError::NotFound) => {}
                                Err(error) => return Err(error),
                            }
                        }
                    }
                    Ok(FileType::RegularFile) => match open_regular(fd, name, volume.0.device) {
                        Ok(file) => {
                            let entry = DirectoryEntry::File(ObjectReader::new(file)?);
                            if visit(&mut state, path, entry)?.is_break() {
                                break;
                            }
                        }
                        Err(StoreError::NotFound) => {}
                        Err(error) => return Err(error),
                    },
                    Ok(_) | Err(StoreError::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(state)
        })
        .await
    }
}
