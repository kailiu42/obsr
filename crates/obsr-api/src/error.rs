use std::{borrow::Cow, fmt::Display};

use axum::{
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use obsr_model::xml::{self, ApiStatus, status::StatusItem};

pub(crate) const ERROR_CODE: HeaderName = HeaderName::from_static("x-opensuse-errorcode");
pub(crate) const XML_CONTENT_TYPE: &str = "application/xml; charset=utf-8";

#[derive(Clone)]
pub(crate) struct ErrorCode(pub(crate) Cow<'static, str>);

#[derive(Clone, Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    code: Cow<'static, str>,
    summary: Cow<'static, str>,
    headers: HeaderMap,
}

impl ApiError {
    pub(crate) fn new(
        status: StatusCode,
        code: impl Into<Cow<'static, str>>,
        summary: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            status,
            code: code.into(),
            summary: summary.into(),
            headers: HeaderMap::new(),
        }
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

    pub(crate) fn code(&self) -> &str {
        &self.code
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    pub(crate) fn into_problem(self) -> Response {
        let mut response = crate::ui::problem::response(self.status, self.code, &self.summary);
        response.headers_mut().extend(self.headers);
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
        let wire = ApiStatus {
            code: self.code.into_owned(),
            origin: None,
            items: vec![StatusItem::Summary(self.summary.into())],
        };
        let body =
            xml::to_string(&wire).expect("scalar status and summary always serialize as XML");
        let Ok(code) = HeaderValue::from_str(&wire.code) else {
            return ApiError::internal("Invalid OBS error code").into_response();
        };
        self.headers.insert(ERROR_CODE, code);
        self.headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(XML_CONTENT_TYPE),
        );
        (
            self.status,
            self.headers,
            axum::Extension(ErrorCode(wire.code.into())),
            body,
        )
            .into_response()
    }
}
