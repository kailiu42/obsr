use std::{borrow::Cow, fmt::Display};

use axum::{
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use obsr_model::xml::{self, ApiStatus, status::StatusItem};

pub(crate) const ERROR_CODE: HeaderName = HeaderName::from_static("x-opensuse-errorcode");
pub(crate) const XML_CONTENT_TYPE: &str = "application/xml; charset=utf-8";

#[derive(Clone, Copy, Debug)]
enum Origin {
    Rails,
    Backend,
    BackendSummary,
    // Rails rescue_handler.rb:25-31 adds origin to Backend::Error before rendering XML.
    RescuedBackend,
}

#[derive(Clone)]
pub(crate) struct ErrorCode(pub(crate) Cow<'static, str>);

/// Current validator available internally, without changing the public error response.
#[derive(Clone, Debug)]
pub(crate) struct CurrentValidator(pub(crate) HeaderValue);

#[derive(Clone, Debug)]
pub(crate) struct ApiError {
    origin: Origin,
    status: StatusCode,
    code: Cow<'static, str>,
    summary: Cow<'static, str>,
    headers: HeaderMap,
    private_validator: bool,
}

impl ApiError {
    pub(crate) fn new(
        status: StatusCode,
        code: impl Into<Cow<'static, str>>,
        summary: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            origin: Origin::Rails,
            status,
            code: code.into(),
            summary: summary.into(),
            headers: HeaderMap::new(),
            private_validator: false,
        }
    }

    pub(crate) fn backend(status: StatusCode, summary: impl Into<Cow<'static, str>>) -> Self {
        Self {
            origin: Origin::Backend,
            ..Self::new(status, status.as_u16().to_string(), summary)
        }
    }

    pub(crate) fn backend_summary(
        status: StatusCode,
        summary: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            origin: Origin::BackendSummary,
            ..Self::backend(status, summary)
        }
    }

    pub(crate) fn rescued_backend(
        status: StatusCode,
        summary: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self::backend(status, summary).with_backend_origin()
    }

    pub(crate) fn with_backend_origin(mut self) -> Self {
        self.origin = Origin::RescuedBackend;
        self
    }

    pub(crate) fn authentication_required() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication_required",
            "Authentication Required",
        )
    }

    pub(crate) fn internal(error: impl Display) -> Self {
        tracing::error!(%error, "API request failed");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "uncaught_exception",
            "Internal server error",
        )
    }

    pub(crate) fn header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }

    pub(crate) fn with_current_validator(mut self, value: HeaderValue) -> Self {
        self.headers.insert(header::ETAG, value);
        self.private_validator = true;
        self
    }

    pub(crate) fn expose_current_validator(mut self) -> Self {
        self.private_validator = false;
        self
    }

    fn take_current_validator(&mut self) -> Option<CurrentValidator> {
        if self.private_validator {
            self.headers.remove(header::ETAG).map(CurrentValidator)
        } else {
            None
        }
    }

    pub(crate) fn code(&self) -> &str {
        &self.code
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    pub(crate) fn into_problem(mut self) -> Response {
        let current_validator = self.take_current_validator();
        let mut response = crate::ui::problem::response(self.status, self.code, &self.summary);
        response.headers_mut().extend(self.headers);
        if let Some(validator) = current_validator {
            response.extensions_mut().insert(validator);
        }
        response
    }

    pub(crate) fn missing() -> Self {
        Self::new(StatusCode::NOT_FOUND, "not_found", "Not found")
    }

    pub(crate) fn body_too_large() -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
            "Request body is too large",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(mut self) -> Response {
        let current_validator = self.take_current_validator();
        let (content_type, origin, items) = match self.origin {
            Origin::Rails => {
                let Ok(code) = HeaderValue::from_str(&self.code) else {
                    return ApiError::internal("Invalid OBS error code").into_response();
                };
                self.headers.insert(ERROR_CODE, code);
                (
                    XML_CONTENT_TYPE,
                    None,
                    vec![StatusItem::Summary(self.summary.into())],
                )
            }
            Origin::RescuedBackend => (
                XML_CONTENT_TYPE,
                Some("backend".into()),
                vec![StatusItem::Summary(self.summary.into())],
            ),
            Origin::BackendSummary => (
                crate::xml::BACKEND_XML_CONTENT_TYPE,
                None,
                vec![StatusItem::Summary(self.summary.into())],
            ),
            Origin::Backend => {
                let details = format!("{} {}", self.code, self.summary);
                (
                    crate::xml::BACKEND_XML_CONTENT_TYPE,
                    None,
                    vec![
                        StatusItem::Summary(self.summary.into()),
                        StatusItem::Details(details),
                    ],
                )
            }
        };
        let code = if matches!(self.origin, Origin::RescuedBackend) {
            self.status.as_u16().to_string()
        } else {
            self.code.into_owned()
        };
        let wire = ApiStatus {
            code,
            origin,
            items,
        };
        let body =
            xml::to_string(&wire).expect("scalar status and summary always serialize as XML");
        self.headers
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        let mut response = (
            self.status,
            self.headers,
            axum::Extension(ErrorCode(wire.code.into())),
            body,
        )
            .into_response();
        if let Some(validator) = current_validator {
            response.extensions_mut().insert(validator);
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn backend_errors_keep_the_audit_code_but_not_the_rails_header() {
        let response =
            ApiError::backend(StatusCode::NOT_FOUND, "missing.txt: no such file").into_response();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "text/xml");
        assert!(!response.headers().contains_key(ERROR_CODE));
        assert_eq!(
            response
                .extensions()
                .get::<ErrorCode>()
                .expect("audit code")
                .0,
            "404"
        );
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("status XML");
        assert_eq!(
            body,
            "<status code=\"404\">\n  <summary>missing.txt: no such file</summary>\n  <details>404 missing.txt: no such file</details>\n</status>\n"
        );
    }

    #[tokio::test]
    async fn rescued_backend_errors_identify_the_origin_and_keep_the_audit_code() {
        let response =
            ApiError::rescued_backend(StatusCode::BAD_REQUEST, "key required").into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/xml; charset=utf-8"
        );
        assert!(!response.headers().contains_key(ERROR_CODE));
        assert_eq!(
            response
                .extensions()
                .get::<ErrorCode>()
                .expect("audit code")
                .0,
            "400"
        );
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("status XML");
        assert_eq!(
            body,
            "<status code=\"400\" origin=\"backend\">\n  <summary>key required</summary>\n</status>\n"
        );
    }

    #[tokio::test]
    async fn rails_errors_have_a_named_code_and_no_details() {
        let response = ApiError::missing().into_response();
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/xml; charset=utf-8"
        );
        assert_eq!(response.headers()[ERROR_CODE], "not_found");
        let body = to_bytes(response.into_body(), 1024)
            .await
            .expect("status XML");
        assert_eq!(
            body,
            "<status code=\"not_found\">\n  <summary>Not found</summary>\n</status>\n"
        );
    }
}
