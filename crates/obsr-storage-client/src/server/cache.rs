//! Cachestore route semantics without persistence.
//!
//! Mount worker `GET` and `PUT` at [`crate::routes::CACHE_OBJECT_PATH`]. Mount planner
//! plan artifact writes, inherited sstate `GET`/`HEAD`, and download `HEAD` only at
//! [`crate::routes::CACHE_PLAN_PATH`]. Only the fetch service may write downloads,
//! using `PUT` at [`crate::routes::CACHE_FETCH_PATH`]. Authenticate using the
//! corresponding caller extractor. Verify a create into private staging,
//! then publish with one atomic insert-if-absent operation; never implement
//! the precondition using a separate existence check followed by an overwrite.

use std::future::Future;

use axum::{
    body::{Body, Bytes},
    extract::{FromRequestParts, Path},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CONTENT_LENGTH, CONTENT_TYPE, IF_NONE_MATCH},
        request::Parts,
    },
    response::{IntoResponse, Response},
};
use futures_util::TryStreamExt as _;
use obsr_proto::{capability::StorageAccess, dataplane::REPR_DIGEST};
use tokio::io::{AsyncWrite, AsyncWriteExt as _};

use super::{
    auth::{AuthError, FetchServiceCaller, PlannerServiceCaller, WorkerCaller},
    response::ApiError,
};
use crate::{
    cache::{
        CONTENT_DIGEST, CacheBody, CacheBodyError, CacheClass, CacheCreation, CacheKey,
        CacheMetadata, identity_encoding, single_header,
    },
    v1::{decode_repr_digest, lower_hex, repr_digest_header},
};

impl<S: Send + Sync> FromRequestParts<S> for CacheKey {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Path((domain, class, path)) =
            Path::<(String, String, String)>::from_request_parts(parts, state)
                .await
                .map_err(|_| invalid_key())?;
        // The positive decimal spelling is canonical; no signs or zero padding.
        if domain.starts_with('0') || !domain.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_key());
        }
        Self::new(
            domain.parse().map_err(|_| invalid_key())?,
            class.parse().map_err(|_| invalid_key())?,
            &path,
        )
        .map_err(|_| invalid_key())
    }
}

fn invalid_key() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_cache_key",
        "invalid trust domain, cache class or object path",
    )
}

/// Authorizes a worker read of the exact domain, including download mirror reads.
///
/// # Errors
///
/// Returns HTTP 403 when the verified capability lacks this explicit read grant.
pub fn authorize_read(caller: &WorkerCaller, key: &CacheKey) -> Result<(), AuthError> {
    caller
        .0
        .authorize(&StorageAccess::ReadCache {
            domain: key.domain(),
        })
        .map_err(|_| AuthError::Forbidden)
}

/// Builds a full unencoded cache object response with authoritative metadata.
#[must_use]
pub fn read_response(metadata: &CacheMetadata, body: Body) -> Response {
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(CONTENT_LENGTH, HeaderValue::from(metadata.size));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        REPR_DIGEST,
        HeaderValue::try_from(repr_digest_header(&metadata.sha256))
            .expect("SHA-256 representation digest is ASCII"),
    );
    response
}

/// An authorized create request with validated precondition and body metadata.
#[derive(Debug)]
pub struct CacheCreate {
    key: CacheKey,
    size: u64,
    digest: [u8; 32],
}

impl CacheCreate {
    /// Authorizes a conditional worker sstate write to the exact domain. All
    /// other classes are forbidden even with a valid domain write grant.
    ///
    /// # Errors
    ///
    /// Rejects forbidden access, invalid headers, a missing precondition or an
    /// object exceeding `max_size` without consuming the body.
    pub fn worker(
        caller: &WorkerCaller,
        key: CacheKey,
        headers: &HeaderMap,
        max_size: u64,
    ) -> Result<Self, ApiError> {
        if key.class() != CacheClass::Sstate
            || caller
                .0
                .authorize(&StorageAccess::WriteCache {
                    domain: key.domain(),
                })
                .is_err()
        {
            return Err(forbidden());
        }
        Self::parse(key, headers, max_size)
    }

    /// Authorizes a conditional plan or attribution write by the dedicated planner.
    ///
    /// # Errors
    ///
    /// Rejects other classes, an invalid precondition or metadata, and a plan key
    /// that does not name the body digest. The body itself must still be verified.
    pub fn planner(
        _caller: &PlannerServiceCaller,
        key: CacheKey,
        headers: &HeaderMap,
        max_size: u64,
    ) -> Result<Self, ApiError> {
        if !matches!(key.class(), CacheClass::Plan | CacheClass::Attribution) {
            return Err(forbidden());
        }
        let create = Self::parse(key, headers, max_size)?;
        if create.key.class() == CacheClass::Plan
            && create.key.path().as_str().strip_suffix(".json.zst")
                != Some(lower_hex(&create.digest).as_str())
        {
            return Err(invalid_body(
                "plan key must name the SHA-256 of the request body",
            ));
        }
        Ok(create)
    }

    /// Authorizes download writes by the dedicated fetch supervisor. That
    /// service must derive the requested domain from its own live fetch lease
    /// and never delegate its credential or domain choice to the fetch sandbox.
    ///
    /// # Errors
    ///
    /// Rejects non-download keys, invalid headers, a missing precondition or an
    /// object exceeding `max_size` without consuming the body.
    pub fn download(
        _caller: &FetchServiceCaller,
        key: CacheKey,
        headers: &HeaderMap,
        max_size: u64,
    ) -> Result<Self, ApiError> {
        if key.class() != CacheClass::Download {
            return Err(forbidden());
        }
        Self::parse(key, headers, max_size)
    }

    fn parse(key: CacheKey, headers: &HeaderMap, max_size: u64) -> Result<Self, ApiError> {
        if !single_header(headers, IF_NONE_MATCH).is_some_and(|value| value == "*") {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_REQUIRED,
                "create_precondition_required",
                "cache writes require If-None-Match: *",
            ));
        }
        if !identity_encoding(headers) {
            return Err(ApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_encoding",
                "cache objects must use identity encoding",
            ));
        }
        let size = single_header(headers, CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .filter(|value| value.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| invalid_body("invalid or missing Content-Length"))?;
        if size > max_size {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "cache_object_too_large",
                "cache object exceeds the configured size limit",
            ));
        }
        let digest = single_header(headers, CONTENT_DIGEST)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| decode_repr_digest(value).ok())
            .ok_or_else(|| invalid_body("invalid or missing SHA-256 Content-Digest"))?;
        Ok(Self { key, size, digest })
    }

    /// Streams the body into private staging and checks the exact size and SHA-256.
    /// The caller must discard staging on failure and only publish verified bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if the stream or staging fails or the length or digest
    /// does not match the request.
    pub async fn verify(
        self,
        body: Body,
        staging: &mut (impl AsyncWrite + Unpin + Send),
    ) -> Result<VerifiedCacheCreate, ApiError> {
        self.verify_into(body, &mut AsyncWriteStaging(staging))
            .await
    }

    /// Verifies the body while passing each owned chunk to private staging.
    /// The caller must discard staging on failure and only publish verified bytes.
    ///
    /// # Errors
    ///
    /// Returns a body validation error or the sink's staging error unchanged.
    pub async fn verify_into(
        self,
        body: Body,
        staging: &mut impl CacheStaging,
    ) -> Result<VerifiedCacheCreate, ApiError> {
        let mut body = body.into_data_stream();
        let mut verifier = CacheBody::new(self.size, self.digest);
        while let Some(chunk) = body
            .try_next()
            .await
            .map_err(|_| invalid_body("could not read cache request body"))?
        {
            verifier.update(&chunk).map_err(body_error)?;
            staging.write_chunk(chunk).await?;
        }
        let actual = verifier.finish().map_err(body_error)?;
        staging.flush().await?;
        let sha256 = lower_hex(&actual).try_into().map_err(|_| staging_error())?;
        Ok(VerifiedCacheCreate {
            key: self.key,
            metadata: CacheMetadata {
                sha256,
                size: self.size,
            },
        })
    }
}

/// A private cache staging destination that can take ownership of body chunks.
///
/// Neither method may publish the staged object. Publication is only allowed
/// after [`CacheCreate::verify_into`] succeeds.
pub trait CacheStaging: Send {
    /// Stages the given bytes in stream order.
    fn write_chunk(&mut self, chunk: Bytes) -> impl Future<Output = Result<(), ApiError>> + Send;

    /// Finishes any buffered writes after the body has been verified.
    fn flush(&mut self) -> impl Future<Output = Result<(), ApiError>> + Send {
        async { Ok(()) }
    }
}

struct AsyncWriteStaging<'a, W>(&'a mut W);

impl<W: AsyncWrite + Unpin + Send> CacheStaging for AsyncWriteStaging<'_, W> {
    async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), ApiError> {
        self.0.write_all(&chunk).await.map_err(|_| staging_error())
    }

    async fn flush(&mut self) -> Result<(), ApiError> {
        self.0.flush().await.map_err(|_| staging_error())
    }
}

/// Identity and metadata bound to the bytes verified in private staging.
#[derive(Debug)]
pub struct VerifiedCacheCreate {
    key: CacheKey,
    metadata: CacheMetadata,
}

impl VerifiedCacheCreate {
    /// Identifies where the backend should atomically insert the staged object.
    #[must_use]
    pub const fn key(&self) -> &CacheKey {
        &self.key
    }

    /// The verified metadata to store alongside the immutable object.
    #[must_use]
    pub const fn metadata(&self) -> &CacheMetadata {
        &self.metadata
    }

    /// Classifies the winner of an atomic create race without giving the writer
    /// read access to the existing representation.
    ///
    /// # Errors
    ///
    /// Returns HTTP 409 if the existing content differs from the verified body.
    pub fn resolve_existing(&self, existing: &CacheMetadata) -> Result<CacheCreation, ApiError> {
        if existing == &self.metadata {
            Ok(CacheCreation::AlreadyPresent)
        } else {
            Err(ApiError::new(
                StatusCode::CONFLICT,
                "cache_content_conflict",
                "key already contains different immutable content",
            ))
        }
    }
}

impl IntoResponse for CacheCreation {
    fn into_response(self) -> Response {
        match self {
            Self::Created => StatusCode::CREATED,
            Self::AlreadyPresent => StatusCode::NO_CONTENT,
        }
        .into_response()
    }
}

fn invalid_body(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_cache_body", message)
}

fn forbidden() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "forbidden",
        AuthError::Forbidden.to_string(),
    )
}

fn body_error(error: CacheBodyError) -> ApiError {
    match error {
        CacheBodyError::Length => invalid_body("cache object length does not match Content-Length"),
        CacheBodyError::Digest => ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "cache_digest_mismatch",
            "cache object bytes do not match Content-Digest",
        ),
    }
}

fn staging_error() -> ApiError {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "cache_staging_failure",
        "could not stage cache object",
    )
}

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};

    use super::*;

    #[tokio::test]
    async fn staging_receives_owned_chunks_and_can_report_insufficient_storage() {
        struct Staging {
            bytes: Option<Bytes>,
            reserve_exhausted: bool,
        }

        impl CacheStaging for Staging {
            async fn write_chunk(&mut self, chunk: Bytes) -> Result<(), ApiError> {
                if self.reserve_exhausted {
                    return Err(ApiError::new(
                        StatusCode::INSUFFICIENT_STORAGE,
                        "insufficient_storage",
                        "cache volume reserve exhausted",
                    ));
                }
                self.bytes = Some(chunk);
                Ok(())
            }
        }

        let bytes = Bytes::from(b"sstate archive".to_vec());
        let create = || CacheCreate {
            key: CacheKey::new(1, CacheClass::Sstate, "archive").expect("key"),
            size: bytes.len() as u64,
            digest: Sha256::digest(&bytes).into(),
        };
        let mut staging = Staging {
            bytes: None,
            reserve_exhausted: false,
        };
        create()
            .verify_into(Body::from(bytes.clone()), &mut staging)
            .await
            .expect("staged verified object");
        assert_eq!(
            staging.bytes.take().expect("staged chunk").as_ptr(),
            bytes.as_ptr()
        );

        staging.reserve_exhausted = true;
        let error = create()
            .verify_into(Body::from(bytes.clone()), &mut staging)
            .await
            .expect_err("volume rejected the body");
        assert_eq!(
            error.into_response().status(),
            StatusCode::INSUFFICIENT_STORAGE
        );
    }
}
