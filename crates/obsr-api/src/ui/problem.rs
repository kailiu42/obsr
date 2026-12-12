use std::borrow::Cow;

use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;

use crate::error::ErrorCode;

#[derive(Serialize, utoipa::ToSchema)]
pub(crate) struct Problem<'title> {
    #[serde(rename = "type")]
    kind: &'static str,
    title: &'title str,
    status: u16,
    code: &'title str,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'title str>,
}

pub(crate) fn response(
    status: StatusCode,
    code: impl Into<Cow<'static, str>>,
    title: &str,
) -> Response {
    let code = code.into();
    let mut response = (
        status,
        [(header::CONTENT_TYPE, "application/problem+json")],
        Json(Problem {
            kind: "about:blank",
            title: if status == StatusCode::BAD_REQUEST {
                "Bad Request"
            } else {
                title
            },
            detail: (status == StatusCode::BAD_REQUEST).then_some(title),
            status: status.as_u16(),
            code: &code,
        }),
    )
        .into_response();
    response.extensions_mut().insert(ErrorCode(code));
    response
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use serde_json::{Value, json};

    use super::*;

    #[tokio::test]
    async fn a_problem_has_the_http_status_and_client_visible_error_code() {
        let reply = response(StatusCode::FORBIDDEN, "csrf_failed", "Forbidden");
        assert_eq!(reply.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let body = to_bytes(reply.into_body(), 1024)
            .await
            .expect("problem body");
        let problem: Value = serde_json::from_slice(&body).expect("problem JSON");
        assert_eq!(
            problem,
            json!({"type": "about:blank", "title": "Forbidden", "status": 403, "code": "csrf_failed"})
        );
    }
}
