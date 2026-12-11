use axum::{
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::error::{ApiError, ERROR_CODE};

pub(crate) async fn normalize(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE
        && !response.headers().contains_key(&ERROR_CODE)
    {
        return ApiError::body_too_large().into_response();
    }
    response
}
