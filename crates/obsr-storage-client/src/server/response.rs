//! Shared v1 JSON errors and blob response headers for storage services.

use axum::Json;
use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header::{self, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Response};
use obsr_model::types::{Md5, Sha256};
use obsr_proto::dataplane::REPR_DIGEST;

use crate::v1::{ByteRange, ContentRange, ErrorBody, RepositoryVersion, repr_digest_header};

/// An HTTP error with the v1 JSON envelope and optional protocol-specific headers.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    body: ErrorBody,
    content_range: Option<ContentRange>,
    etag: Option<RepositoryVersion>,
}

impl ApiError {
    /// Constructs an error with a wire-safe code and message.
    pub fn new(status: StatusCode, error: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            body: ErrorBody {
                error: error.into(),
                message: message.into(),
            },
            content_range: None,
            etag: None,
        }
    }

    /// Returns the status and protocol error body for in-process adapters.
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, ErrorBody) {
        (self.status, self.body)
    }

    /// Attaches the current repository upload version to the error response.
    #[must_use]
    pub fn with_etag(mut self, version: RepositoryVersion) -> Self {
        self.etag = Some(version);
        self
    }

    fn with_content_range(mut self, range: ContentRange) -> Self {
        self.content_range = Some(range);
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.body)).into_response();
        if let Some(range) = self.content_range {
            response
                .headers_mut()
                .insert(header::CONTENT_RANGE, protocol_value(range.to_string()));
        }
        if let Some(etag) = self.etag {
            response
                .headers_mut()
                .insert(header::ETAG, protocol_value(etag.to_string()));
        }
        response
    }
}

/// The request method determining whether the blob response carries a body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadMethod {
    /// Stream the selected blob bytes.
    Get,
    /// Send the selected representation metadata without object bytes.
    Head,
}

/// The amount of data the handler needs to read for the response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadSelection {
    /// No stream is needed for `HEAD`.
    Head,
    /// Stream exactly this byte interval.
    Body {
        /// Start index in the blob.
        offset: u64,
        /// Number of bytes to stream.
        length: u64,
    },
}

/// Resolves conditional ranges and builds a response without depending on any storage backend.
#[derive(Debug)]
pub struct BlobRead {
    method: ReadMethod,
    status: StatusCode,
    headers: HeaderMap,
    offset: u64,
    length: u64,
}

impl BlobRead {
    /// Selects a single range if present and allowed by the strong `If-Range` validator.
    ///
    /// Unsupported units, malformed ranges, and multiple ranges are ignored. `digest` is sent
    /// only for the full representation; a `206` always carries the same ETag as a `200`.
    ///
    /// # Errors
    ///
    /// Returns an HTTP `416` with `Content-Range` when a valid range selects no bytes.
    pub fn new(
        method: ReadMethod,
        request_headers: &HeaderMap,
        length: u64,
        md5: &Md5,
        digest: Option<&Sha256>,
    ) -> Result<Self, ApiError> {
        Self::with_etag(
            method,
            request_headers,
            length,
            protocol_value(format!("\"{md5}\"")),
            digest,
        )
    }

    /// Selects a range using the supplied quoted strong ETag instead of an OBS MD5.
    ///
    /// # Errors
    ///
    /// Returns an HTTP `416` with `Content-Range` when a valid range selects no bytes.
    pub fn with_etag(
        method: ReadMethod,
        request_headers: &HeaderMap,
        length: u64,
        etag: HeaderValue,
        digest: Option<&Sha256>,
    ) -> Result<Self, ApiError> {
        let parsed_range = single_header(request_headers, header::RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<ByteRange>().ok())
            .filter(|_| {
                !request_headers.contains_key(header::IF_RANGE)
                    || single_header(request_headers, header::IF_RANGE)
                        .is_some_and(|value| value == etag)
            });

        let mut headers = HeaderMap::new();
        headers.insert(header::ETAG, etag);
        headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );

        let (status, offset, length) = if let Some(range) = parsed_range {
            let resolved = range.resolve(length).map_err(|_| {
                let content_range = ContentRange::Unsatisfied {
                    complete_length: length,
                };
                ApiError::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "range_not_satisfiable",
                    "requested byte range is not satisfiable",
                )
                .with_content_range(content_range)
            })?;
            let (start, end) = resolved.into_inner();
            let content_range = ContentRange::Satisfied {
                start,
                end,
                complete_length: length,
            };
            headers.insert(
                header::CONTENT_RANGE,
                protocol_value(content_range.to_string()),
            );
            (StatusCode::PARTIAL_CONTENT, start, end - start + 1)
        } else {
            if let Some(digest) = digest {
                headers.insert(REPR_DIGEST, protocol_value(repr_digest_header(digest)));
            }
            (StatusCode::OK, 0, length)
        };
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        Ok(Self {
            method,
            status,
            headers,
            offset,
            length,
        })
    }

    /// Returns the selected blob interval or indicates that no body is required.
    #[must_use]
    pub fn selection(&self) -> ReadSelection {
        match self.method {
            ReadMethod::Get => ReadSelection::Body {
                offset: self.offset,
                length: self.length,
            },
            ReadMethod::Head => ReadSelection::Head,
        }
    }

    /// Applies the v1 response headers to a stream of the selected bytes.
    ///
    /// The supplied body is discarded for `HEAD`.
    #[must_use]
    pub fn into_response(self, body: Body) -> Response {
        let body = match self.method {
            ReadMethod::Get => body,
            ReadMethod::Head => Body::empty(),
        };
        let mut response = Response::new(body);
        *response.status_mut() = self.status;
        *response.headers_mut() = self.headers;
        response
    }
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> Option<&HeaderValue> {
    let values = headers.get_all(name);
    let mut iter = values.iter();
    let first = iter.next()?;
    if iter.next().is_some() {
        None
    } else {
        Some(first)
    }
}

fn protocol_value(value: String) -> HeaderValue {
    HeaderValue::try_from(value).expect("formatted protocol headers are valid ASCII")
}
