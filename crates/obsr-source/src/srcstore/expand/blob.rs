use axum::body::Bytes;
use axum::http::StatusCode;
use futures_util::stream::{self, BoxStream};
use futures_util::{StreamExt as _, TryStreamExt as _};
use md5::{Digest as _, Md5 as Md5Hasher};
use obsr_db::source::revisions::TreeEntry;
use obsr_filestore::{ObjectInfo, StoreError};
use obsr_model::types::{FileName, Md5, PackageName, ProjectName, Sha256};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::{BlobInfo, StorageClient};
use sha2::Sha256 as Sha256Hasher;

use super::super::routes::{blob_path, lower_hex, package_dir, store_error};
use super::{SrcstoreState, corrupt_tree};

#[derive(Clone, Copy)]
pub(in crate::srcstore) struct Location<'a> {
    project: Option<&'a ProjectName>,
    package: &'a PackageName,
    shard: i64,
}

impl<'a> Location<'a> {
    pub(in crate::srcstore) fn local(state: &SrcstoreState, package: &'a PackageName) -> Self {
        Self {
            project: None,
            package,
            shard: state.shard().id.0,
        }
    }

    pub(in crate::srcstore) fn project(
        project: &'a ProjectName,
        package: &'a PackageName,
        shard: i64,
    ) -> Self {
        Self {
            project: Some(project),
            package,
            shard,
        }
    }
}

#[derive(Clone, Copy)]
pub(in crate::srcstore) struct Blob<'a> {
    pub(super) name: &'a FileName,
    pub(super) md5: &'a Md5,
    pub(super) sha256: &'a Sha256,
    pub(super) size: u64,
}

impl<'a> Blob<'a> {
    pub(in crate::srcstore) fn from_entry(entry: &'a TreeEntry) -> Option<Self> {
        match entry {
            TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } => Some(Self {
                name,
                md5,
                sha256,
                size: *size,
            }),
            _ => None,
        }
    }

    pub(super) fn info(self) -> ObjectInfo {
        ObjectInfo {
            md5: hex_bytes(self.md5.as_str()),
            sha256: hex_bytes(self.sha256.as_str()),
            size: self.size,
        }
    }
}

pub(super) fn hex_bytes<const N: usize>(checksum: &str) -> [u8; N] {
    std::array::from_fn(|i| {
        u8::from_str_radix(&checksum[2 * i..2 * i + 2], 16).expect("digest type validates hex")
    })
}

fn transfer_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "source peer transfer failed");
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "source_transfer_failed",
        "could not transfer a source blob between shards",
    )
}

fn peer(state: &SrcstoreState) -> Result<&StorageClient, ApiError> {
    state
        .peer_storage()
        .ok_or_else(|| transfer_error("peer storage credential is not configured"))
}

type Chunks = BoxStream<'static, Result<Bytes, std::io::Error>>;

async fn chunks(
    state: &SrcstoreState,
    source: Location<'_>,
    blob: Blob<'_>,
) -> Result<Chunks, ApiError> {
    if source.shard == state.shard().id.0 {
        let path = blob_path(source.package, blob.md5, blob.name)?;
        let reader = state
            .volume()
            .open_object(&path)
            .await
            .map_err(corrupt_tree)?;
        if reader.len() != blob.size {
            return Err(corrupt_tree("stored source blob has a different length"));
        }
        let chunks = reader.range(0, blob.size).await.map_err(store_error)?;
        Ok(chunks.boxed())
    } else {
        let project = source
            .project
            .expect("remote source locations identify their project");
        let response = peer(state)?
            .get_source_blob(project, source.package, blob.md5, blob.name, None)
            .await
            .map_err(transfer_error)?;
        if response.content_length() != Some(blob.size) {
            return Err(corrupt_tree("peer source blob has a different length"));
        }
        Ok(response
            .bytes_stream()
            .map_err(|error| std::io::Error::other(error.without_url()))
            .boxed())
    }
}

struct Verification {
    expected: ObjectInfo,
    size: u64,
    md5: Md5Hasher,
    sha256: Sha256Hasher,
}

impl Verification {
    fn new(expected: ObjectInfo) -> Self {
        Self {
            expected,
            size: 0,
            md5: Md5Hasher::new(),
            sha256: Sha256Hasher::new(),
        }
    }

    fn update(&mut self, chunk: &Bytes) -> std::io::Result<()> {
        self.size = self
            .size
            .checked_add(chunk.len() as u64)
            .filter(|size| *size <= self.expected.size)
            .ok_or_else(|| std::io::Error::other("source blob exceeds its registered size"))?;
        self.md5.update(chunk);
        self.sha256.update(chunk);
        Ok(())
    }

    fn finish(self) -> std::io::Result<()> {
        let actual = ObjectInfo {
            size: self.size,
            md5: self.md5.finalize().into(),
            sha256: self.sha256.finalize().into(),
        };
        if actual == self.expected {
            Ok(())
        } else {
            Err(std::io::Error::other(
                "source blob disagrees with its registered digests or size",
            ))
        }
    }
}

pub(in crate::srcstore) async fn read(
    state: &SrcstoreState,
    source: Location<'_>,
    blob: Blob<'_>,
    limit: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    if blob.size > limit {
        return Ok(None);
    }
    let size = usize::try_from(blob.size).map_err(corrupt_tree)?;
    let mut stream = chunks(state, source, blob).await?;
    let mut bytes = Vec::with_capacity(size);
    let mut verification = Verification::new(blob.info());
    while let Some(chunk) = stream.try_next().await.map_err(transfer_error)? {
        verification.update(&chunk).map_err(corrupt_tree)?;
        bytes.extend_from_slice(&chunk);
    }
    verification.finish().map_err(corrupt_tree)?;
    Ok(Some(bytes))
}

/// Publishes a verified blob atomically. A local destination only needs a package name;
/// it can predate the project and package rows that will reference the bytes.
pub(in crate::srcstore) async fn stage(
    state: &SrcstoreState,
    source: Location<'_>,
    destination: Location<'_>,
    blob: Blob<'_>,
) -> Result<(), ApiError> {
    let expected = blob.info();
    if destination.shard == state.shard().id.0 {
        let path = blob_path(destination.package, blob.md5, blob.name)?;
        let dir = package_dir(destination.package)?;
        match state.volume().open_object(&path).await {
            Ok(existing) => {
                if existing.len() != expected.size {
                    return Err(store_error(StoreError::Collision));
                }
                let mut existing = existing
                    .range(0, expected.size)
                    .await
                    .map_err(store_error)?;
                let mut verification = Verification::new(expected);
                while let Some(chunk) = existing.try_next().await.map_err(corrupt_tree)? {
                    verification.update(&chunk).map_err(corrupt_tree)?;
                }
                verification
                    .finish()
                    .map_err(|_| store_error(StoreError::Collision))?;
                // Renew the GC grace period before a new tree can reference these bytes.
                // Revalidate the inode under the store's path lock during publication.
                match state
                    .volume()
                    .link_content_addressed(&dir, &dir, blob.name.as_str(), expected)
                    .await
                {
                    Ok(_) => return Ok(()),
                    Err(StoreError::NotFound) => {}
                    Err(error) => return Err(store_error(error)),
                }
            }
            Err(StoreError::NotFound) => {}
            Err(error) => return Err(store_error(error)),
        }
        let mut input = chunks(state, source, blob).await?;
        let mut writer = state.volume().writer().await.map_err(store_error)?;
        let mut remaining = expected.size;
        while let Some(chunk) = input.try_next().await.map_err(transfer_error)? {
            remaining = remaining
                .checked_sub(chunk.len() as u64)
                .ok_or_else(|| corrupt_tree("source blob exceeds its registered size"))?;
            writer.write_bytes(chunk).await.map_err(store_error)?;
        }
        if writer.info() != expected {
            return Err(corrupt_tree(
                "source blob disagrees with its registered digests or size",
            ));
        }
        writer
            .commit_content_addressed(&dir, blob.name.as_str())
            .await
            .map_err(store_error)?;
    } else {
        // Delay the end of the PUT stream until we have verified the original bytes.
        // The receiving shard must not publish even a prefix of a failed transfer.
        let input = chunks(state, source, blob).await?;
        let input = stream::try_unfold(
            (input, Verification::new(expected)),
            |(mut input, mut verification)| async move {
                if let Some(chunk) = input.try_next().await? {
                    verification.update(&chunk)?;
                    Ok(Some((chunk, (input, verification))))
                } else {
                    verification.finish()?;
                    Ok::<_, std::io::Error>(None)
                }
            },
        );
        let project = destination
            .project
            .expect("remote destinations have a live project");
        let stored = peer(state)?
            .put_source_blob(
                project,
                destination.package,
                blob.name,
                input,
                Some(blob.sha256),
            )
            .await
            .map_err(transfer_error)?;
        if &stored.md5 != blob.md5 || &stored.sha256 != blob.sha256 || stored.size != blob.size {
            return Err(transfer_error(
                "destination accepted different source metadata",
            ));
        }
    }
    Ok(())
}

pub(super) async fn write_remote(
    state: &SrcstoreState,
    destination: Location<'_>,
    name: &FileName,
    data: Bytes,
) -> Result<BlobInfo, ApiError> {
    let (data, expected) = tokio::task::spawn_blocking(move || {
        let md5 = lower_hex(&Md5Hasher::digest(&data))
            .parse()
            .expect("16 digest bytes form MD5");
        let sha256 = lower_hex(&Sha256Hasher::digest(&data))
            .parse()
            .expect("32 digest bytes form SHA-256");
        let size = data.len() as u64;
        (data, BlobInfo { md5, sha256, size })
    })
    .await
    .map_err(transfer_error)?;
    let project = destination
        .project
        .expect("remote destinations have a live project");
    let input = stream::iter([Ok::<_, std::io::Error>(data)]);
    let stored = peer(state)?
        .put_source_blob(
            project,
            destination.package,
            name,
            input,
            Some(&expected.sha256),
        )
        .await
        .map_err(transfer_error)?;
    if stored != expected {
        return Err(transfer_error(
            "destination accepted different source metadata",
        ));
    }
    Ok(stored)
}
