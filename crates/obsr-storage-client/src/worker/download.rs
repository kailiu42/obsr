use std::{fmt, io::SeekFrom, path::Path};

use obsr_model::types::Sha256 as Checksum;
use obsr_proto::{
    dataplane::REPR_DIGEST,
    worker::v1::{BinaryInput, SourceInput},
};
use reqwest::{
    Response, StatusCode,
    header::{
        ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, ETAG, HeaderMap,
        HeaderName, HeaderValue, IF_RANGE, RANGE,
    },
};
use sha2::{Digest as _, Sha256};
use tokio::{
    fs::File,
    io::{AsyncSeekExt as _, AsyncWriteExt as _},
};

use super::{CapabilitySource, DataPlaneError, Retry, WorkerDataPlane, decimal};
use crate::v1::{ContentRange, decode_repr_digest};

const MAX_RESTARTS: u64 = 3;

/// One file from `ResolveInputs` and its authoritative size and SHA-256.
///
/// Conversion rejects an invalid manifest digest. The client checks the opaque URL
/// against its trusted origins before touching the destination or obtaining a capability.
#[derive(Clone, PartialEq, Eq)]
pub struct InputFile {
    url: String,
    sha256: Checksum,
    size: u64,
}

impl InputFile {
    fn from_manifest(url: &str, sha256: &str, size: u64) -> Result<Self, DataPlaneError> {
        let sha256 = Checksum::try_from(sha256).map_err(|_| DataPlaneError::Protocol)?;
        Ok(Self {
            url: url.to_owned(),
            sha256,
            size,
        })
    }

    fn matches_digest(&self, digest: &[u8; 32]) -> bool {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let (pairs, _) = self.sha256.as_str().as_bytes().as_chunks::<2>();
        digest.iter().zip(pairs).all(|(&byte, pair)| {
            *pair == [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]]
        })
    }
}

impl fmt::Debug for InputFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InputFile")
            .field("sha256", &self.sha256)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl TryFrom<&SourceInput> for InputFile {
    type Error = DataPlaneError;

    fn try_from(input: &SourceInput) -> Result<Self, Self::Error> {
        Self::from_manifest(&input.url, &input.sha256, input.size)
    }
}

impl TryFrom<&BinaryInput> for InputFile {
    type Error = DataPlaneError;

    fn try_from(input: &BinaryInput) -> Result<Self, Self::Error> {
        Self::from_manifest(&input.url, &input.sha256, input.size)
    }
}

/// A verified download and its transfer statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DownloadOutcome {
    /// Verified file size in bytes.
    pub size: u64,
    /// Verified lowercase hexadecimal SHA-256.
    pub sha256: String,
    /// Number of HTTP requests, including retries and capability rotations.
    pub requests: u64,
    /// Number of accepted partial responses.
    pub resumed: u64,
    /// Number of times the transfer restarted from zero.
    pub restarted: u64,
}

impl WorkerDataPlane {
    /// Downloads an input, resuming interrupted transfers only with a matching strong ETag.
    ///
    /// The destination is created or truncated before transfer. Use a temporary path
    /// and publish it only after success. On failure or cancellation, discard the
    /// destination; a subsequent invocation starts from zero.
    ///
    /// # Errors
    ///
    /// Returns an error if the URL is untrusted, the transfer fails, the response
    /// violates the storage protocol, the bytes do not match the manifest, or the
    /// destination cannot be written and synced.
    pub async fn download(
        &self,
        input: &InputFile,
        cap: &impl CapabilitySource,
        dest: &Path,
    ) -> Result<DownloadOutcome, DataPlaneError> {
        let url = self.trusted.parse(&input.url)?;
        let mut download = Download::new(File::create(dest).await?);
        let mut requests = 0;
        let mut retry = Retry::new(&self.retry);

        loop {
            let mut request = self
                .client
                .get(url.clone())
                .header(ACCEPT_ENCODING, "identity");
            let resume = download.resume_tag();
            if let Some(etag) = resume {
                request = request
                    .header(RANGE, format!("bytes={}-", download.written))
                    .header(IF_RANGE, etag.clone());
            }
            let mut response = match self.send(request, cap, &mut requests).await {
                Ok(response) => response,
                Err(error) => {
                    retry.failed(error).await?;
                    continue;
                }
            };

            let partial = match response.status() {
                StatusCode::OK => false,
                StatusCode::PARTIAL_CONTENT => true,
                StatusCode::RANGE_NOT_SATISFIABLE => {
                    download.restart().await?;
                    continue;
                }
                status if status.is_success() => return Err(DataPlaneError::Protocol),
                _ => {
                    retry
                        .failed(DataPlaneError::response(response).await)
                        .await?;
                    continue;
                }
            };

            let headers = response.headers();
            require_identity(headers)?;
            if partial {
                let etag = resume.ok_or(DataPlaneError::Protocol)?;
                require_range(headers, download.written, input.size)?;
                if strong_etag(headers) != Some(etag) {
                    // The suffix cannot be used on its own; request the full file.
                    download.restart().await?;
                    continue;
                }
                download.resumed = download
                    .resumed
                    .checked_add(1)
                    .ok_or(DataPlaneError::Protocol)?;
            } else {
                if download.written != 0 {
                    download.restart().await?;
                }
                if single_header(headers, CONTENT_LENGTH).and_then(decimal) != Some(input.size) {
                    return Err(DataPlaneError::Protocol);
                }
                let advertised_digest = headers
                    .get(REPR_DIGEST)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| decode_repr_digest(value).ok());
                if advertised_digest.is_some_and(|digest| !input.matches_digest(&digest)) {
                    return Err(DataPlaneError::DigestMismatch);
                }
                download.etag = strong_etag(headers).cloned();
            }

            match download
                .write_body(&mut response, input.size, &mut retry)
                .await
            {
                Ok(()) => return download.finish(input, requests).await,
                Err(error) => retry.failed(error).await?,
            }
        }
    }
}

struct Download {
    file: File,
    hasher: Sha256,
    etag: Option<HeaderValue>,
    written: u64,
    resumed: u64,
    restarted: u64,
}

impl Download {
    fn new(file: File) -> Self {
        Self {
            file,
            hasher: Sha256::new(),
            etag: None,
            written: 0,
            resumed: 0,
            restarted: 0,
        }
    }

    fn resume_tag(&self) -> Option<&HeaderValue> {
        self.etag.as_ref().filter(|_| self.written != 0)
    }

    async fn restart(&mut self) -> Result<(), DataPlaneError> {
        if self.restarted == MAX_RESTARTS {
            return Err(DataPlaneError::Unstable);
        }
        if self.written != 0 {
            self.file.flush().await?;
            self.file.set_len(0).await?;
            self.file.seek(SeekFrom::Start(0)).await?;
        }
        self.hasher.reset();
        self.etag = None;
        self.written = 0;
        self.restarted += 1;
        Ok(())
    }

    async fn write_body(
        &mut self,
        response: &mut Response,
        size: u64,
        retry: &mut Retry<'_>,
    ) -> Result<(), DataPlaneError> {
        while let Some(chunk) = response.chunk().await? {
            let next = self
                .written
                .checked_add(chunk.len() as u64)
                .filter(|&next| next <= size)
                .ok_or(DataPlaneError::Protocol)?;
            if next != self.written {
                self.file.write_all(&chunk).await?;
                self.hasher.update(&chunk);
                self.written = next;
                retry.progress();
            }
        }
        if self.written != size {
            return Err(DataPlaneError::Protocol);
        }
        Ok(())
    }

    async fn finish(
        mut self,
        input: &InputFile,
        requests: u64,
    ) -> Result<DownloadOutcome, DataPlaneError> {
        if !input.matches_digest(&self.hasher.finalize().into()) {
            return Err(DataPlaneError::DigestMismatch);
        }
        self.file.flush().await?;
        self.file.sync_data().await?;
        Ok(DownloadOutcome {
            size: self.written,
            sha256: input.sha256.as_str().to_owned(),
            requests,
            resumed: self.resumed,
            restarted: self.restarted,
        })
    }
}

pub(super) fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

pub(super) fn require_identity(headers: &HeaderMap) -> Result<(), DataPlaneError> {
    let identity = headers.get_all(CONTENT_ENCODING).iter().all(|value| {
        value
            .as_bytes()
            .split(|&byte| byte == b',')
            .all(|coding| coding.trim_ascii().eq_ignore_ascii_case(b"identity"))
    });
    identity.then_some(()).ok_or(DataPlaneError::Protocol)
}

fn require_range(headers: &HeaderMap, start: u64, size: u64) -> Result<(), DataPlaneError> {
    let end = size.checked_sub(1).ok_or(DataPlaneError::Protocol)?;
    let range = single_header(headers, CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    if range
        != Some(ContentRange::Satisfied {
            start,
            end,
            complete_length: size,
        })
    {
        return Err(DataPlaneError::Protocol);
    }
    // A partial response may be streamed without Content-Length. If present, the
    // header must not contradict the validated range or hide extra body bytes.
    if headers.contains_key(CONTENT_LENGTH)
        && single_header(headers, CONTENT_LENGTH).and_then(decimal) != size.checked_sub(start)
    {
        return Err(DataPlaneError::Protocol);
    }
    Ok(())
}

fn strong_etag(headers: &HeaderMap) -> Option<&HeaderValue> {
    let etag = single_header(headers, ETAG)?;
    let [b'"', opaque @ .., b'"'] = etag.as_bytes() else {
        return None;
    };
    opaque
        .iter()
        .all(|byte| matches!(byte, b'\x21' | b'\x23'..=b'\x7e' | b'\x80'..=b'\xff'))
        .then_some(etag)
}
