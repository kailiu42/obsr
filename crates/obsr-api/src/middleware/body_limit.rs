use axum::{
    extract::Request,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::error::{ApiError, ErrorCode};

pub(crate) async fn normalize(request: Request, next: Next) -> Response {
    let ui = crate::ui::is_ui_path(request.uri().path());
    let response = next.run(request).await;
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE
        && response.extensions().get::<ErrorCode>().is_none()
    {
        let error = ApiError::body_too_large();
        return if ui {
            crate::ui::no_store(error.into_problem())
        } else {
            error.into_response()
        };
    }
    response
}
