use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::error::{ApiError, XML_CONTENT_TYPE};

pub(crate) fn response<T: Serialize>(value: &T) -> Result<Response, ApiError> {
    let content = obsr_model::xml::to_string(value).map_err(ApiError::internal)?;
    Ok(([(CONTENT_TYPE, XML_CONTENT_TYPE)], content).into_response())
}
