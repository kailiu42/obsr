//! Project SCC policy, shared by the Bearer and browser APIs.

use std::{borrow::Cow, fmt};

use axum::{
    Extension, Json, Router,
    extract::{
        Path, State,
        rejection::{JsonRejection, PathRejection},
    },
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use obsr_db::build::scc::{
    SccError,
    policy::{self, PolicyRecord},
};
use obsr_model::{
    scc::{EffectivePolicy, Equivalence, PolicyMode, PolicyOptions, PolicyRevision, Scope},
    types::ProjectName,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode, Subject},
    error::ApiError,
    source::meta,
};

pub(super) fn router() -> Router<AppState> {
    Router::new().route(
        "/obsr/v1/projects/{project}/scc-policy",
        get(get_policy).put(put_policy),
    )
}

#[derive(Serialize)]
struct PolicyDocument {
    revision: PolicyRevision,
    effective_revision: PolicyRevision,
    explicit: PolicyOptions,
    effective: EffectivePolicy,
}

pub(crate) struct PolicyEdit(PolicyOptions);

impl<'de> Deserialize<'de> for PolicyEdit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object;

        impl<'de> Visitor<'de> for Object {
            type Value = PolicyEdit;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an SCC policy object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                PolicyOptions::deserialize(MapAccessDeserializer::new(map)).map(PolicyEdit)
            }
        }

        // A positional sequence must not be accepted as a policy replacement.
        deserializer.deserialize_map(Object)
    }
}

fn document(tag: String, record: PolicyRecord) -> Response {
    (
        [
            (header::ETAG, tag.as_str()),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        Json(PolicyDocument {
            revision: record.revision,
            effective_revision: record.effective_revision,
            explicit: record.explicit,
            effective: record.effective,
        }),
    )
        .into_response()
}

fn etag(project_id: i64, revision: PolicyRevision) -> String {
    format!("\"scc-policy-{project_id}-{}\"", revision.0)
}

async fn get_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
) -> Result<Response, ApiError> {
    read(&state, &principal, &super::projects::project_name(path)?).await
}

async fn put_policy(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    headers: HeaderMap,
    body: Result<Json<PolicyEdit>, JsonRejection>,
) -> Result<Response, ApiError> {
    replace(
        &state,
        &principal,
        &super::projects::project_name(path)?,
        &headers,
        body,
    )
    .await
}

pub(crate) async fn read(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<Response, ApiError> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(ApiError::internal)?;
    let subject = match principal {
        Principal::Anonymous => Subject::public(),
        Principal::User { user_id, .. } => Subject::for_owner(&mut tx, *user_id).await?,
    };
    let scope = subject.project_snapshot(&mut tx, project).await?;
    let id = scope.id();
    let record = policy::get_policy(&mut *tx, id)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(document(etag(id, record.revision), record))
}

pub(crate) async fn replace(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    headers: &HeaderMap,
    body: Result<Json<PolicyEdit>, JsonRejection>,
) -> Result<Response, ApiError> {
    let Principal::User { user_id, .. } = principal else {
        return Err(Denial::Forbidden.into());
    };
    let capabilities = match &body {
        Ok(Json(PolicyEdit(options))) if options.mode.unwrap_or_default() != PolicyMode::Legacy => {
            state.scc_policy_capabilities.snapshot().await
        }
        _ => Default::default(),
    };
    // Use the same project lock as metadata and prjconf edits. Authorize
    // against fresh account and project facts after waiting for the lock.
    let mut tx = meta::write_lock(state, project).await?;
    let subject = Subject::for_owner(&mut tx, *user_id).await?;
    let scope = subject.project_snapshot(&mut tx, project).await?;
    let id = scope
        .modify(LockMode::Enforce)
        .map_err(|denial| {
            meta::operation_denial(
                denial,
                "update_project_not_authorized",
                "No permission to update this project's configuration",
            )
        })?
        .target()
        .id;
    let login = subject.login().ok_or(Denial::Forbidden)?;

    let mut expected = headers.get_all(header::IF_MATCH).into_iter();
    let supplied = expected.next().ok_or_else(|| {
        ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "Supply the current ETag in If-Match",
        )
    })?;
    let current = policy::get_policy(&mut *tx, id)
        .await
        .map_err(ApiError::internal)?;
    let tag = etag(id, current.revision);
    if expected.next().is_some() || supplied.as_bytes() != tag.as_bytes() {
        return Err(conflict());
    }

    let Json(PolicyEdit(new)) = body.map_err(|error| {
        if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
            ApiError::body_too_large()
        } else {
            invalid_policy("Expected a JSON object containing only valid SCC policy fields")
        }
    })?;
    if new != current.explicit {
        new.validate(project)
            .map_err(|error| invalid_policy(error.to_string()))?;
        if new.scope.unwrap_or_default() == Scope::Internal
            && new
                .downstream_edges
                .as_ref()
                .is_some_and(|edges| !edges.is_empty())
        {
            return Err(invalid_policy(
                "downstream SCC edges require internal-and-downstream scope",
            ));
        }
        let capabilities = capabilities.current();
        match new.mode.unwrap_or_default() {
            PolicyMode::Legacy => {}
            PolicyMode::Observe if !capabilities.observe => {
                return Err(unavailable("Observe mode is not available"));
            }
            PolicyMode::Bounded if !capabilities.bounded => {
                return Err(unavailable(
                    "Bounded mode with candidate isolation is not available",
                ));
            }
            _ if new.equivalence == Some(Equivalence::RpmInterfaceV1)
                && !capabilities.rpm_interface_v1 =>
            {
                return Err(unavailable("RPM interface equivalence is not available"));
            }
            _ => {}
        }
    }
    // The DB CAS remains authoritative even if a non-HTTP writer bypasses the
    // source lock. It also keeps policy, audit and outbox in this transaction.
    let record = policy::write_policy(&mut tx, id, current.revision, new, login)
        .await
        .map_err(|error| match error {
            SccError::Conflict => conflict(),
            SccError::InvalidInput => {
                invalid_policy("Select only configured repository architecture targets")
            }
            error => ApiError::internal(error),
        })?;
    tx.commit().await.map_err(ApiError::internal)?;
    let tag = if record.revision == current.revision {
        tag
    } else {
        etag(id, record.revision)
    };
    Ok(document(tag, record))
}

fn invalid_policy(message: impl Into<Cow<'static, str>>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_scc_policy", message)
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::PRECONDITION_FAILED,
        "scc_policy_conflict",
        "SCC policy has changed; reload before saving",
    )
}

fn unavailable(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "scc_capability_unavailable", message)
}
