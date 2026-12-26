//! Strong validators for MCP mutations whose public routes do not require them.

use std::convert::Infallible;

use axum::{
    body::Body,
    extract::FromRequestParts,
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
    response::Response,
};
use serde::Serialize;
use uuid::Uuid;

use crate::{error::ApiError, source::meta};

use super::{ConditionalWrite, Dispatch, Identity, WriteCall, invalid, proxy};

pub(super) fn handles(action: &str) -> bool {
    matches!(
        action,
        "put_namespace"
            | "delete_namespace"
            | "put_definition"
            | "delete_definition"
            | "replace_project_attributes"
            | "replace_project_attributes_by_name"
            | "replace_package_attributes"
            | "replace_package_attributes_by_name"
            | "replace_binary_attributes"
            | "replace_binary_attributes_by_name"
            | "delete_project_attributes_by_name"
            | "delete_package_attributes_by_name"
            | "delete_binary_attributes_by_name"
            | "put_resource_capability"
            | "delete_resource_capability"
            | "put_config"
            | "put_yocto_config"
            | "put_yocto_role"
            | "put_yocto_project_domain"
            | "set_role"
            | "create_yocto_domain"
            | "update_yocto_domain"
            | "delete_yocto_domain"
    )
}

pub(super) async fn execute(
    state: &Dispatch,
    identity: &Identity,
    call: WriteCall<'_>,
    trace: Uuid,
) -> Result<Response, ApiError> {
    let method = match (call.op.kind, call.op.action) {
        (
            _,
            "replace_project_attributes"
            | "replace_project_attributes_by_name"
            | "replace_package_attributes"
            | "replace_package_attributes_by_name"
            | "replace_binary_attributes"
            | "replace_binary_attributes_by_name"
            | "set_role",
        )
        | ("create", _) => Method::POST,
        ("replace", _) => Method::PUT,
        ("delete", _) => Method::DELETE,
        _ => return Err(invalid()),
    };
    let uri = call.uri()?;
    let (body, mime) = if matches!(call.op.action, "put_config" | "put_yocto_config") {
        // Both tools accept YAML directly; the conditional browser endpoint
        // accepts that unchanged YAML in its edit document.
        let body = serde_json::to_vec(&serde_json::json!({
            "content": call.body.as_deref(),
            "comment": call.params.get("comment"),
        }))
        .map_err(ApiError::internal)?;
        (Body::from(body), Some("application/json"))
    } else {
        let mime = match call.op.body {
            "json" => Some("application/json"),
            "xml" => Some("application/xml"),
            "text" => Some("text/plain"),
            _ => None,
        };
        (call.body.map_or_else(Body::empty, Body::from), mime)
    };
    proxy(
        state,
        identity,
        method,
        uri,
        body,
        mime,
        call.if_match.as_deref(),
        trace,
    )
    .await
}

#[derive(Default)]
pub(crate) struct Condition(Option<HeaderValue>);

impl<S: Sync> FromRequestParts<S> for Condition {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(
            parts
                .extensions
                .get::<ConditionalWrite>()
                .and_then(|_| parts.headers.get(header::IF_MATCH))
                .cloned(),
        ))
    }
}

impl Condition {
    pub(crate) fn expected(&self) -> Option<&HeaderValue> {
        self.0.as_ref()
    }

    pub(crate) fn check(&self, current: Option<&str>) -> Result<(), ApiError> {
        let current = current.unwrap_or(ABSENT);
        if let Some(expected) = self.expected()
            && expected.as_bytes() != current.as_bytes()
        {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "precondition_failed",
                "Content has changed; reload before saving",
            )
            .header(
                header::ETAG,
                HeaderValue::from_str(current).map_err(ApiError::internal)?,
            ));
        }
        Ok(())
    }

    pub(crate) fn check_value<T: Serialize + ?Sized>(
        &self,
        current: Option<&T>,
    ) -> Result<(), ApiError> {
        if self.expected().is_none() {
            return Ok(());
        }
        let tag = current.map(etag).transpose()?;
        self.check(tag.as_deref())
    }
}

pub(crate) const ABSENT: &str = "\"0\"";

pub(crate) fn etag(value: &(impl Serialize + ?Sized)) -> Result<String, ApiError> {
    let canonical = serde_json::to_string(value).map_err(ApiError::internal)?;
    Ok(meta::etag(&canonical))
}

pub(crate) fn with_tag(mut response: Response, tag: &str) -> Result<Response, ApiError> {
    response.headers_mut().insert(
        header::ETAG,
        HeaderValue::from_str(tag).map_err(ApiError::internal)?,
    );
    Ok(response)
}
