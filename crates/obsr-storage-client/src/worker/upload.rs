use std::fmt;
use std::io::{ErrorKind, SeekFrom};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use md5::Md5;
use obsr_proto::dataplane::{UPLOAD_CONTENT_TYPE, UPLOAD_OFFSET};
use obsr_proto::worker::v1::{BeginUploadResponse, ResultFile};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, HeaderMap};
use sha2::{Digest as _, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};
use url::Url;

use super::{CapabilitySource, DataPlaneError, Retry, WorkerDataPlane, decimal};
use crate::routes::{UploadRouteError, worker_result_url};
use crate::v1::MAX_UPLOAD_CHUNK_BYTES;

const UPLOAD_CLOCK_SKEW: u64 = 30;
const PREFIX_READ_BYTES: u64 = 64 * 1024;

/// Dispatcher-issued staging location with a validated URL and chunk limit.
#[derive(Clone)]
pub struct UploadTarget {
    url: Url,
    chunk_bytes: u64,
    expires_at: u64,
}

impl fmt::Debug for UploadTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadTarget")
            .field("chunk_bytes", &self.chunk_bytes)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// A staged result file and the digests needed to commit it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UploadedFile {
    /// Result path relative to the staging location.
    pub name: String,
    /// Total staged file size, including any previously uploaded bytes.
    pub size: u64,
    /// SHA-256 digest of the source file in lowercase hex.
    pub sha256: String,
    /// MD5 digest of the source file in lowercase hex.
    pub md5: String,
    /// PATCH body bytes attempted, including retries, excluding already-staged prefixes.
    pub bytes_sent: u64,
    /// HTTP requests attempted, including offset probes and authorization retries.
    pub requests: u64,
}

impl From<&UploadedFile> for ResultFile {
    fn from(file: &UploadedFile) -> Self {
        Self {
            name: file.name.clone(),
            size: file.size,
            sha256: file.sha256.clone(),
            md5: file.md5.clone(),
        }
    }
}

impl WorkerDataPlane {
    /// Validates the staging location and chunk limit returned by `BeginUpload`.
    ///
    /// # Errors
    ///
    /// Returns [`DataPlaneError::UntrustedUrl`] for an invalid or untrusted
    /// URL, and [`DataPlaneError::Protocol`] for a zero chunk limit.
    pub fn upload_target(
        &self,
        begin: &BeginUploadResponse,
    ) -> Result<UploadTarget, DataPlaneError> {
        let url = self.trusted.parse(&begin.upload_url)?;
        if url.query().is_some() {
            return Err(DataPlaneError::UntrustedUrl);
        }
        if begin.max_chunk_bytes == 0 {
            return Err(DataPlaneError::Protocol);
        }
        Ok(UploadTarget {
            url,
            chunk_bytes: u64::from(begin.max_chunk_bytes).min(MAX_UPLOAD_CHUNK_BYTES as u64),
            expires_at: begin.expires_at,
        })
    }

    /// Stages a result file, resuming from any bytes the storage service already holds.
    ///
    /// Keep `src` unchanged until the upload completes and do not upload the same
    /// result name concurrently to the same target. This stages the file but
    /// does not publish it. If this future is dropped, a subsequent call can
    /// resume via `HEAD`.
    ///
    /// # Errors
    ///
    /// Returns an error if the name, target, or expiry is invalid, local I/O
    /// fails, or storage rejects the transfer or violates the upload protocol.
    pub async fn upload_file(
        &self,
        target: &UploadTarget,
        name: &str,
        cap: &impl CapabilitySource,
        src: &Path,
    ) -> Result<UploadedFile, DataPlaneError> {
        let url = worker_result_url(&target.url, name).map_err(|error| match error {
            UploadRouteError::Name(_) => DataPlaneError::InvalidName,
            UploadRouteError::Route(_) => DataPlaneError::UntrustedUrl,
        })?;
        self.trusted.check(&url)?;
        let expiry = Duration::from_secs(target.expires_at.saturating_add(UPLOAD_CLOCK_SKEW));
        if SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            > expiry
        {
            return Err(DataPlaneError::UploadExpired);
        }
        let mut source = UploadSource::open(src).await?;
        let mut transfer = UploadTransfer {
            url: &url,
            requests: 0,
            bytes_sent: 0,
        };
        self.upload_chunks(&mut source, target.chunk_bytes, cap, &mut transfer)
            .await?;
        if source.file.metadata().await?.len() != source.size {
            return Err(DataPlaneError::Protocol);
        }
        Ok(UploadedFile {
            name: name.to_owned(),
            size: source.size,
            sha256: lower_hex(&source.sha256.finalize()),
            md5: lower_hex(&source.md5.finalize()),
            bytes_sent: transfer.bytes_sent,
            requests: transfer.requests,
        })
    }

    async fn upload_chunks(
        &self,
        source: &mut UploadSource,
        chunk_limit: u64,
        cap: &impl CapabilitySource,
        transfer: &mut UploadTransfer<'_>,
    ) -> Result<(), DataPlaneError> {
        let mut retry = Retry::new(&self.retry);
        let mut staged = self.probe_upload(cap, transfer, &mut retry).await?;
        let mut high_water = staged.unwrap_or(0);
        let mut buffer = BytesMut::new();
        loop {
            let offset = staged.unwrap_or(0);
            let remaining = source
                .size
                .checked_sub(offset)
                .ok_or(DataPlaneError::Protocol)?;
            source.hash_until(offset, &mut buffer).await?;
            if staged == Some(source.size) {
                return Ok(());
            }

            let end = source
                .read_at(offset, remaining.min(chunk_limit), &mut buffer)
                .await?;
            let body = std::mem::take(&mut buffer).freeze();
            let result = self.patch_upload(offset, body.clone(), cap, transfer).await;
            // Reuse the allocation when the HTTP transport has released it.
            buffer = body.try_into_mut().unwrap_or_default();
            staged = match result {
                Ok(PatchOffset::Accepted(next)) if next == end => Some(next),
                Ok(PatchOffset::Accepted(_)) => return Err(DataPlaneError::Protocol),
                Ok(PatchOffset::Conflict(current)) => {
                    if current > source.size {
                        return Err(DataPlaneError::Protocol);
                    }
                    if current <= high_water {
                        retry.failed(DataPlaneError::Unstable).await?;
                    }
                    // A zero-offset conflict is not confirmation that an empty
                    // file was created. Only a successful HEAD or PATCH is.
                    (source.size != 0).then_some(current)
                }
                Err(error) => {
                    retry.failed(error).await?;
                    // A failed request may still have appended some or all of
                    // its body. Always probe before sending another PATCH.
                    self.probe_upload(cap, transfer, &mut retry).await?
                }
            };
            if let Some(next) = staged.filter(|&next| next > high_water) {
                high_water = next;
                retry.progress();
            }
        }
    }

    async fn probe_upload(
        &self,
        cap: &impl CapabilitySource,
        transfer: &mut UploadTransfer<'_>,
        retry: &mut Retry<'_>,
    ) -> Result<Option<u64>, DataPlaneError> {
        loop {
            let request = self.client.head(transfer.url.clone());
            let error = match self.send(request, cap, &mut transfer.requests).await {
                Ok(response) => match response.status() {
                    StatusCode::NOT_FOUND => return Ok(None),
                    StatusCode::OK => {
                        let offset =
                            upload_offset(response.headers())?.ok_or(DataPlaneError::Protocol)?;
                        return Ok(Some(offset));
                    }
                    _ => DataPlaneError::response(response).await,
                },
                Err(error) => error,
            };
            retry.failed(error).await?;
        }
    }

    async fn patch_upload(
        &self,
        offset: u64,
        body: Bytes,
        cap: &impl CapabilitySource,
        transfer: &mut UploadTransfer<'_>,
    ) -> Result<PatchOffset, DataPlaneError> {
        let body_len = body.len() as u64;
        let request = self
            .client
            .patch(transfer.url.clone())
            .header(CONTENT_TYPE, UPLOAD_CONTENT_TYPE)
            .header(UPLOAD_OFFSET, offset)
            .body(body)
            .timeout(self.request_timeout);
        let before = transfer.requests;
        let response = self.send(request, cap, &mut transfer.requests).await;
        transfer.bytes_sent = (transfer.requests - before)
            .checked_mul(body_len)
            .and_then(|sent| transfer.bytes_sent.checked_add(sent))
            .ok_or(DataPlaneError::Protocol)?;
        let response = response?;
        match response.status() {
            StatusCode::NO_CONTENT => upload_offset(response.headers())?
                .map(PatchOffset::Accepted)
                .ok_or(DataPlaneError::Protocol),
            StatusCode::CONFLICT => {
                if let Some(offset) = upload_offset(response.headers())? {
                    return Ok(PatchOffset::Conflict(offset));
                }
                Err(DataPlaneError::response(response).await)
            }
            _ => Err(DataPlaneError::response(response).await),
        }
    }
}

struct UploadTransfer<'url> {
    url: &'url Url,
    requests: u64,
    bytes_sent: u64,
}

enum PatchOffset {
    Accepted(u64),
    Conflict(u64),
}

struct UploadSource {
    file: File,
    size: u64,
    position: u64,
    hashed_upto: u64,
    sha256: Sha256,
    md5: Md5,
}

impl UploadSource {
    async fn open(path: &Path) -> Result<Self, DataPlaneError> {
        let file = File::open(path).await?;
        let size = file.metadata().await?.len();
        Ok(Self {
            file,
            size,
            position: 0,
            hashed_upto: 0,
            sha256: Sha256::new(),
            md5: Md5::new(),
        })
    }

    async fn hash_until(
        &mut self,
        offset: u64,
        buffer: &mut BytesMut,
    ) -> Result<(), DataPlaneError> {
        while self.hashed_upto < offset {
            let length = (offset - self.hashed_upto).min(PREFIX_READ_BYTES);
            self.read_at(self.hashed_upto, length, buffer).await?;
        }
        Ok(())
    }

    async fn read_at(
        &mut self,
        offset: u64,
        length: u64,
        buffer: &mut BytesMut,
    ) -> Result<u64, DataPlaneError> {
        let end = offset.checked_add(length).ok_or(DataPlaneError::Protocol)?;
        let length = usize::try_from(length).map_err(|_| DataPlaneError::Protocol)?;
        buffer.resize(length, 0);
        if length == 0 {
            return Ok(end);
        }
        if offset != self.position {
            self.file.seek(SeekFrom::Start(offset)).await?;
        }
        self.file.read_exact(buffer).await.map_err(|error| {
            if error.kind() == ErrorKind::UnexpectedEof {
                DataPlaneError::Protocol
            } else {
                error.into()
            }
        })?;
        self.position = end;
        // Retransmission can rewind the file cursor, never the digest cursor.
        if end > self.hashed_upto {
            let already_hashed =
                usize::try_from(self.hashed_upto - offset).map_err(|_| DataPlaneError::Protocol)?;
            let fresh = &buffer[already_hashed..];
            self.sha256.update(fresh);
            self.md5.update(fresh);
            self.hashed_upto = end;
        }
        Ok(end)
    }
}

fn upload_offset(headers: &HeaderMap) -> Result<Option<u64>, DataPlaneError> {
    let mut values = headers.get_all(UPLOAD_OFFSET).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DataPlaneError::Protocol);
    }
    decimal(value).map(Some).ok_or(DataPlaneError::Protocol)
}

fn lower_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut hex = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        hex.push(char::from(DIGITS[usize::from(byte >> 4)]));
        hex.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    hex
}

#[cfg(test)]
mod tests {
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn upload_offset_accepts_one_decimal_value() {
        let mut headers = HeaderMap::new();
        assert!(matches!(upload_offset(&headers), Ok(None)));
        for (value, expected) in [("0", 0), ("0042", 42), ("18446744073709551615", u64::MAX)] {
            headers.insert(UPLOAD_OFFSET, HeaderValue::from_static(value));
            assert!(
                matches!(upload_offset(&headers), Ok(Some(n)) if n == expected),
                "{value}"
            );
        }
        headers.append(UPLOAD_OFFSET, HeaderValue::from_static("0"));
        assert!(matches!(
            upload_offset(&headers),
            Err(DataPlaneError::Protocol)
        ));
    }

    #[test]
    fn upload_offset_rejects_invalid_decimal_values() {
        for value in [
            "",
            "-1",
            "+1",
            " 1",
            "1 ",
            "1, 2",
            "18446744073709551616",
            "99999999999999999999999999999999999999999999",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(UPLOAD_OFFSET, HeaderValue::from_static(value));
            assert!(
                matches!(upload_offset(&headers), Err(DataPlaneError::Protocol)),
                "{value:?}"
            );
        }
    }
}
