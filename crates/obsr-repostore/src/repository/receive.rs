use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::StatusCode;
use futures_util::StreamExt as _;
use obsr_db::build::binaries::{BinaryFile, BinaryKind, BinaryOrigin};
use obsr_filestore::{ObjectWriter, StoreError, Volume, VolumePath};
use obsr_model::types::{FileName, Sha256};
use obsr_storage_client::server::response::ApiError;
use time::OffsetDateTime;

use crate::headers::{self, FailureDetail, lower_hex};
use crate::state::RepostoreState;

use super::cpio;

pub(super) fn binary_stem(name: &str) -> Option<&str> {
    headers::binary_suffix(name).map(|(stem, _)| stem)
}

pub(super) fn upload_name(raw: &str) -> Result<FileName, ApiError> {
    let name: FileName = raw.try_into().map_err(|_| invalid_name())?;
    if name.as_str().len() > MAX_BASENAME_BYTES {
        return Err(invalid_name());
    }
    if binary_stem(raw).is_none() && !raw.ends_with(".cpio") {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_filename",
            "file name must end in .deb, .rpm, or .cpio",
        ));
    }
    Ok(name)
}

/// The longest basename accepted as a volume path component.
pub(super) const MAX_BASENAME_BYTES: usize = 255;

// Limit decompression work across the request, independently of the on-disk upload limit.
const APK_EXPANDED_DATA_BUDGET: u64 = 32 * (1 << 30);

fn invalid_name() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_filename",
        "invalid filename",
    )
}

pub(super) async fn receive(
    state: &RepostoreState,
    stage: &VolumePath,
    name: FileName,
    body: Body,
) -> Result<Vec<BinaryFile>, ApiError> {
    let mut input = Input::new(body, state.max_object_bytes);
    let volume = &state.volume;
    let mut files = if name.as_str().ends_with(".cpio") {
        cpio::stage(input, volume, stage).await?
    } else {
        let path = stage.join(name.as_str()).map_err(storage_error)?;
        let mut writer = volume.writer().await.map_err(storage_error)?;
        while let Some(bytes) = input.chunk(usize::MAX).await? {
            writer.write_bytes(bytes).await.map_err(storage_error)?;
        }
        let object = finish(volume, writer, &path).await?;
        vec![object.catalog(name)]
    };
    if files.is_empty() {
        return Ok(files);
    }
    let dir = state.root.join(stage.as_str());
    tokio::task::spawn_blocking(move || {
        headers::extract(&dir, &mut files, FailureDetail::Filename).map_err(|error| {
            let Some(filename) = error.invalid_filename() else {
                return internal_error(error);
            };
            tracing::debug!(?error, "repository upload header rejected");
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_package_header",
                format!("cannot parse package header: {}", filename.as_str()),
            )
        })?;
        let mut data_budget = APK_EXPANDED_DATA_BUDGET;
        for file in &files {
            let name = file.filename.as_str();
            if name.ends_with(".apk") {
                obsr_solv::validate_apk_v2_data(&dir.join(name), &mut data_budget).map_err(
                    |error| {
                        tracing::debug!(?error, "repository upload data rejected");
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid_package_data",
                            format!("cannot validate package data: {name}"),
                        )
                    },
                )?;
            }
        }
        Ok(files)
    })
    .await
    .map_err(internal_error)?
}

pub(super) struct Input {
    stream: BodyDataStream,
    pending: Bytes,
    limit: u64,
    received: u64,
}

impl Input {
    pub(super) fn new(body: Body, limit: u64) -> Self {
        Self {
            stream: body.into_data_stream(),
            pending: Bytes::new(),
            limit,
            received: 0,
        }
    }

    pub(super) fn limit(&self) -> u64 {
        self.limit
    }

    /// Split each frame at member boundaries without copying its payload.
    pub(super) async fn chunk(&mut self, max: usize) -> Result<Option<Bytes>, ApiError> {
        while self.pending.is_empty() {
            let Some(chunk) = self.stream.next().await else {
                return Ok(None);
            };
            let chunk = chunk.map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_body",
                    "upload body ended before it was complete",
                )
            })?;
            self.received = self
                .received
                .checked_add(chunk.len() as u64)
                .filter(|size| *size <= self.limit)
                .ok_or_else(too_large)?;
            self.pending = chunk;
        }
        let bytes = if self.pending.len() <= max {
            std::mem::take(&mut self.pending)
        } else {
            self.pending.split_to(max)
        };
        Ok(Some(bytes))
    }
}

pub(super) struct Staged {
    sha256: Sha256,
    size: u64,
    mtime: OffsetDateTime,
}

impl Staged {
    pub(super) fn catalog(self, filename: FileName) -> BinaryFile {
        BinaryFile {
            filename,
            kind: BinaryKind::Other,
            sha256: self.sha256,
            size: self.size,
            mtime: self.mtime,
            origin: BinaryOrigin::Upload,
        }
    }
}

pub(super) async fn finish(
    volume: &Volume,
    writer: ObjectWriter,
    path: &VolumePath,
) -> Result<Staged, ApiError> {
    let info = writer.info();
    writer.commit_replace(path).await.map_err(storage_error)?;
    let mtime = volume
        .open_object(path)
        .await
        .map_err(storage_error)?
        .mtime();
    Ok(Staged {
        sha256: lower_hex(&info.sha256).try_into().map_err(internal_error)?,
        size: info.size,
        mtime: mtime.into(),
    })
}

pub(super) fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "quota_exceeded",
        "repository upload exceeds the byte limit",
    )
}

pub(super) fn storage_error(error: StoreError) -> ApiError {
    match error {
        StoreError::ObjectTooLarge => too_large(),
        StoreError::InsufficientSpace => ApiError::new(
            StatusCode::INSUFFICIENT_STORAGE,
            "insufficient_storage",
            "repository volume has insufficient space",
        ),
        error => internal_error(error),
    }
}

fn internal_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "could not stage repository upload");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "storage_error",
        "could not stage repository upload",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_supported_upload_suffixes_and_confined_names() {
        for file in [
            "foo.rpm",
            "foo.src.rpm",
            "foo.deb",
            "foo.pkg.tar.gz",
            "foo.pkg.tar.xz",
            "foo.pkg.tar.zst",
            "foo.apk",
            "foo.cpio",
        ] {
            assert_eq!(
                upload_name(file).expect("supported filename").as_str(),
                file
            );
        }
        for file in [
            "foo.meta",
            "foo.iso",
            "foo.pkg.tar",
            "foo.RPM",
            "fak rpm",
            "sub/foo.rpm",
            ".hidden.deb",
            "foo\0.rpm",
            "..",
            "",
        ] {
            assert!(upload_name(file).is_err(), "accepted {file:?}");
        }
        assert!(upload_name(&format!("{}.rpm", "a".repeat(MAX_BASENAME_BYTES))).is_err());
        assert_eq!(binary_stem("a.b.pkg.tar.zst"), Some("a.b"));
        assert_eq!(binary_stem("a.rpm.meta"), None);
    }
}
