use axum::http::{StatusCode, header};
use obsr_backend::source::{SourceErrorKind, SourceServiceError};

use crate::error::ApiError;

impl From<SourceServiceError> for ApiError {
    fn from(error: SourceServiceError) -> Self {
        if let Some(range) = error.content_range() {
            return Self::new(StatusCode::RANGE_NOT_SATISFIABLE, error.code, error.summary).header(
                header::CONTENT_RANGE,
                range.to_string().parse().expect("numeric byte range"),
            );
        }
        let status = match error.kind {
            SourceErrorKind::NotFound => StatusCode::NOT_FOUND,
            SourceErrorKind::Forbidden => StatusCode::FORBIDDEN,
            SourceErrorKind::BadRequest
                if matches!(
                    error.code.as_str(),
                    "object_too_large" | "request_too_large"
                ) =>
            {
                StatusCode::PAYLOAD_TOO_LARGE
            }
            SourceErrorKind::BadRequest
            | SourceErrorKind::Conflict
            | SourceErrorKind::Unsupported => StatusCode::BAD_REQUEST,
            SourceErrorKind::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self::new(status, error.code, error.summary)
    }
}
