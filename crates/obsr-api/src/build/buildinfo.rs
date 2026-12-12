use std::borrow::Cow;

use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use obsr_backend::{
    BackendError, BackendErrorKind, BuildInfoRequest, BuildInfoService, BuildInfoSubject,
};
use obsr_model::{types::Prpa, xml::BuildInfo};
use thiserror::Error;

use super::BuildReadError;
use crate::{app::AppState, error::ApiError};

pub(crate) fn buildinfo(state: &AppState) -> Result<&dyn BuildInfoReads, ApiError> {
    state.buildinfo.as_deref().ok_or_else(unavailable)
}

fn unavailable() -> ApiError {
    BuildReadError::Kind(BackendErrorKind::Unavailable).into()
}

/// On-demand calculation of build inputs for an authorized target.
pub trait BuildInfoReads: Send + Sync {
    /// Calculate build inputs without enqueueing a build.
    ///
    /// # Errors
    ///
    /// Returns an error when the calculation cannot produce a buildinfo document.
    fn buildinfo<'a>(
        &'a self,
        prpa: &'a Prpa,
        subject: BuildInfoSubject,
        request: BuildInfoRequest,
    ) -> BoxFuture<'a, Result<BuildInfo, BuildInfoError>>;
}

impl BuildInfoReads for BuildInfoService {
    fn buildinfo<'a>(
        &'a self,
        prpa: &'a Prpa,
        subject: BuildInfoSubject,
        request: BuildInfoRequest,
    ) -> BoxFuture<'a, Result<BuildInfo, BuildInfoError>> {
        Box::pin(
            async move { Ok(BuildInfoService::buildinfo(self, prpa, subject, request).await?) },
        )
    }
}

/// A buildinfo request failed before a buildinfo document could be returned.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildInfoError {
    /// Original facade error.
    #[error(transparent)]
    Backend(#[from] BackendError),
    /// Equivalent failure from another buildinfo implementation.
    #[error("buildinfo request failed: {kind:?}")]
    Kind {
        /// Public classification.
        kind: BackendErrorKind,
        /// Optional description safe to expose for invalid input or a missing target.
        detail: Option<String>,
    },
}

impl BuildInfoError {
    /// Classification independent of the buildinfo implementation.
    #[must_use]
    pub fn kind(&self) -> BackendErrorKind {
        match self {
            Self::Backend(error) => error.kind(),
            Self::Kind { kind, .. } => *kind,
        }
    }
}

impl From<BuildInfoError> for ApiError {
    fn from(error: BuildInfoError) -> Self {
        let (status, fallback) = match error.kind() {
            BackendErrorKind::InvalidInput => {
                (StatusCode::BAD_REQUEST, "Invalid buildinfo request")
            }
            BackendErrorKind::NotFound => (StatusCode::NOT_FOUND, "Not found"),
            BackendErrorKind::PayloadTooLarge => return Self::body_too_large(),
            BackendErrorKind::Unavailable => return unavailable(),
            _ => return Self::internal(error),
        };
        let detail = match error {
            BuildInfoError::Backend(error) => error.detail().map(str::to_owned),
            BuildInfoError::Kind { detail, .. } => detail,
        };
        Self::backend(status, detail.map_or(Cow::Borrowed(fallback), Cow::Owned))
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::to_bytes, http::header, response::IntoResponse};

    use super::*;
    use crate::error::ERROR_CODE;

    #[tokio::test]
    async fn client_errors_use_the_backend_xml_shape() {
        for (kind, detail, status, summary) in [
            (
                BackendErrorKind::InvalidInput,
                Some("no such package"),
                StatusCode::BAD_REQUEST,
                "no such package",
            ),
            (
                BackendErrorKind::NotFound,
                None,
                StatusCode::NOT_FOUND,
                "Not found",
            ),
        ] {
            let response = ApiError::from(BuildInfoError::Kind {
                kind,
                detail: detail.map(str::to_owned),
            })
            .into_response();
            assert_eq!(response.status(), status);
            assert_eq!(response.headers()[header::CONTENT_TYPE], "text/xml");
            assert!(!response.headers().contains_key(ERROR_CODE));
            let body = to_bytes(response.into_body(), 1024)
                .await
                .expect("status XML");
            let code = status.as_u16();
            assert_eq!(
                body,
                format!(
                    "<status code=\"{code}\">\n  <summary>{summary}</summary>\n  <details>{code} {summary}</details>\n</status>\n"
                )
                .as_str()
            );
        }
    }

    #[tokio::test]
    async fn other_errors_use_named_statuses_without_scheduler_details() {
        for (kind, status, code) in [
            (
                BackendErrorKind::PayloadTooLarge,
                StatusCode::PAYLOAD_TOO_LARGE,
                "request_too_large",
            ),
            (
                BackendErrorKind::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "build_service_unavailable",
            ),
            (
                BackendErrorKind::Internal,
                StatusCode::INTERNAL_SERVER_ERROR,
                "uncaught_exception",
            ),
        ] {
            const DETAIL: &str = "private scheduler diagnostic";
            let response = ApiError::from(BuildInfoError::Kind {
                kind,
                detail: Some(DETAIL.to_owned()),
            })
            .into_response();
            assert_eq!(response.status(), status, "{kind:?}");
            assert_eq!(response.headers()[ERROR_CODE], code);
            let body = to_bytes(response.into_body(), 1024)
                .await
                .expect("status XML");
            assert!(
                !std::str::from_utf8(&body)
                    .expect("UTF-8 status XML")
                    .contains(DETAIL)
            );
        }
    }
}
