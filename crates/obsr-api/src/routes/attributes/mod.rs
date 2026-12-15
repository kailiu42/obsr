//! OBS attribute catalog and source metadata, separate from source file uploads.

mod catalog;
mod instances;
mod read;

use axum::{
    Router,
    body::Bytes,
    extract::{FromRequest, Request},
    http::{HeaderValue, StatusCode},
};
use obsr_db::source::attributes::{AttributeError, PgAttributes};
use obsr_model::{
    types::Login,
    xml::{self, attribute::Definition},
};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::PgTransaction;

use crate::{app::AppState, auth::Principal, error::ApiError};

pub(super) fn router() -> Router<AppState> {
    catalog::router().merge(instances::router())
}

async fn parse_request<T: DeserializeOwned + Serialize>(
    request: Request,
    state: &AppState,
    schema: &'static str,
) -> Result<T, ApiError> {
    let body = Bytes::from_request(request, state).await.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "validation_failed",
                "Could not read attribute XML",
            )
        }
    })?;
    if let Ok(input) = std::str::from_utf8(&body)
        && let Ok(value) = xml::from_str_strict(input)
    {
        return Ok(value);
    }
    let summary = if body.is_empty() {
        format!("Document is empty, not allowed for {schema}")
    } else {
        format!("{schema} validation error: Malformed or unrecognized attribute XML")
    };
    Err(ApiError::new(
        StatusCode::BAD_REQUEST,
        "validation_failed",
        summary,
    ))
}

fn invalid(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_attribute_error", message)
}

fn login(principal: &Principal) -> Result<&Login, ApiError> {
    match principal {
        Principal::User { login, .. } => Ok(login),
        Principal::Anonymous => Err(ApiError::authentication_required()),
    }
}

async fn instance_types(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
    name: &str,
) -> Result<Vec<Definition>, ApiError> {
    PgAttributes
        .definitions(tx, namespace)
        .await
        .map_err(|error| match error {
            AttributeError::NotFound => unknown_type(namespace, name),
            other => db(other),
        })
}

async fn load_definition(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
    name: &str,
) -> Result<Definition, ApiError> {
    instance_types(tx, namespace, name)
        .await?
        .into_iter()
        .find(|definition| definition.name == name)
        .ok_or_else(|| unknown_type(namespace, name))
}

fn check_name(name: &str) -> Result<(), ApiError> {
    if name.trim().is_empty()
        || name.contains([':', '/'])
        || name.chars().any(char::is_control)
        || name.chars().count() > 255
        || matches!(name, "." | "..")
    {
        return Err(invalid("Invalid attribute name or namespace"));
    }
    Ok(())
}

fn unknown(namespace: &str, name: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_attribute",
        format!("Unknown attribute '{namespace}':'{name}'"),
    )
}

fn unknown_type(namespace: &str, name: &str) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_attribute_type",
        format!("Attribute Type {namespace}:{name} does not exist"),
    )
}

fn db(error: AttributeError) -> ApiError {
    match error {
        AttributeError::NotFound => ApiError::missing(),
        AttributeError::Invalid(message) => invalid(message),
        other => ApiError::internal(other),
    }
}

fn validate_values(def: &Definition, values: &[String]) -> Result<(), ApiError> {
    if let Some(count) = def.count
        && values.len() != count as usize
    {
        return Err(value_error(format!(
            "has {} values, but only {count} are allowed",
            values.len()
        )));
    }
    if let Some(allowed) = &def.allowed
        && !allowed.values.is_empty()
        && let Some(value) = values.iter().find(|v| !allowed.values.contains(v))
    {
        return Err(value_error(format!(
            "Value '{value}' is not allowed. Please use one of: {}",
            allowed.values.join(", ")
        )));
    }
    Ok(())
}

fn value_error(message: String) -> ApiError {
    // OBS also sends the validation text as X-Opensuse-Errorcode. Do not
    // reflect multiline or oversized XML values into an HTTP header.
    if message.len() > 4096 || HeaderValue::from_str(&message).is_err() {
        return invalid("Invalid attribute values");
    }
    let summary = format!("Values {message}");
    ApiError::new(StatusCode::BAD_REQUEST, message, summary)
}
