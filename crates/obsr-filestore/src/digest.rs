use std::io::Read;

use md5::{Digest, Md5};
use sha2::Sha256;

use crate::{
    ObjectInfo, StoreError, Volume, VolumePath,
    volume::{blocking, open_regular},
};

impl Volume {
    /// Streams one regular file to calculate both digests and the actual byte count.
    ///
    /// # Errors
    ///
    /// Fails if the file is missing, is not a regular in-volume object, or cannot
    /// be read. Callers must exclude in-place writes to obtain a stable digest.
    pub async fn digest_object(&self, path: &VolumePath) -> Result<ObjectInfo, StoreError> {
        let volume = self.clone();
        let path = path.clone();
        blocking(move || {
            let (parent, name) = path.split_parent();
            let parent = volume.open_directory(parent)?;
            let mut file = open_regular(parent, name, volume.0.device)?;
            let mut buffer = vec![0; 64 * 1024];
            let mut md5 = Md5::new();
            let mut sha256 = Sha256::new();
            let mut size = 0u64;
            loop {
                match file.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(count) => {
                        size += count as u64;
                        md5.update(&buffer[..count]);
                        sha256.update(&buffer[..count]);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Ok(ObjectInfo {
                md5: md5.finalize().into(),
                sha256: sha256.finalize().into(),
                size,
            })
        })
        .await
    }
}
