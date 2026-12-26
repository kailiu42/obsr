use axum::{
    Extension, Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::{StatusCode, Uri},
    response::Response,
    routing::{delete, get},
};
use obsr_db::{
    advisory,
    auth::{
        groups::{GroupRepository, PgGroups},
        users::{PgUsers, UserRepository},
    },
    source::attributes::{AttributeError, PgAttributes},
};
use obsr_model::xml::attribute::{Definition, Namespace, Rule};
use sqlx::PgTransaction;

use super::{check_name, db, invalid, login, parse_request, unknown, validate_values};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, Subject},
    error::ApiError,
    mcp::{
        PureRead,
        conditional::{self, Condition},
    },
    routes::projects::{directory, entry},
    source::{api_ok, xml as xml_response},
};

const MAX_DEFINITION_VALUE_CHARS: usize = 65_535;

/// Routes for attribute namespaces and types, separate from their source instances.
pub(super) fn router() -> Router<AppState> {
    Router::new()
        .route("/attribute", get(list_namespaces))
        .route("/attribute/", get(list_namespaces))
        .route(
            "/attribute/{namespace}",
            get(list_definitions).delete(delete_namespace),
        )
        .route(
            "/attribute/{namespace}/_meta",
            get(show_namespace)
                .put(put_namespace)
                .post(put_namespace)
                .delete(delete_namespace),
        )
        .route("/attribute/{namespace}/{name}", delete(delete_definition))
        .route(
            "/attribute/{namespace}/{name}/_meta",
            get(show_definition)
                .put(put_definition)
                .post(put_definition)
                .delete(delete_definition),
        )
}

async fn list_namespaces(State(state): State<AppState>) -> Result<Response, ApiError> {
    let mut tx = state.meta_locks.begin().await.map_err(ApiError::internal)?;
    let namespaces = PgAttributes.namespaces(&mut tx).await.map_err(db)?;
    tx.commit().await.map_err(ApiError::internal)?;
    directory(
        namespaces
            .into_iter()
            .map(|namespace| entry(namespace.name, None))
            .collect(),
        true,
    )
}

async fn list_definitions(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
) -> Result<Response, ApiError> {
    let namespace = namespace_path(path)?;
    let mut tx = state.meta_locks.begin().await.map_err(ApiError::internal)?;
    let definitions = definitions(&mut tx, &namespace).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    directory(
        definitions
            .into_iter()
            .map(|definition| entry(definition.name, None))
            .collect(),
        true,
    )
}

async fn show_namespace(
    State(state): State<AppState>,
    path: Result<Path<String>, PathRejection>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, ApiError> {
    let name = namespace_path(path)?;
    let mut tx = state.meta_locks.begin().await.map_err(ApiError::internal)?;
    let namespace = namespace(&mut tx, &name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    catalog_response(&namespace, pure.is_some())
}

async fn show_definition(
    State(state): State<AppState>,
    path: Result<Path<(String, String)>, PathRejection>,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, ApiError> {
    let (namespace, name) = definition_path(path)?;
    let mut tx = state.meta_locks.begin().await.map_err(ApiError::internal)?;
    let definition = definition_at(&mut tx, &namespace, &name)
        .await?
        .ok_or_else(|| unknown(&namespace, &name))?;
    tx.commit().await.map_err(ApiError::internal)?;
    catalog_response(&definition, pure.is_some())
}

fn catalog_response(
    value: &impl serde::Serialize,
    conditional: bool,
) -> Result<Response, ApiError> {
    let response = xml_response(value)?;
    if conditional {
        conditional::with_tag(response, &conditional::etag(value)?)
    } else {
        Ok(response)
    }
}

async fn put_namespace(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<String>, PathRejection>,
    uri: Uri,
    condition: Condition,
    request: Request,
) -> Result<Response, ApiError> {
    require_admin(&subject)?;
    let name = namespace_path(path)?;
    let namespace: Namespace = parse_request(request, &state, "attribute_namespace_meta").await?;
    if namespace.name != name {
        return Err(path_mismatch(&uri));
    }

    let mut tx = write_transaction(&state).await?;
    let existing = PgAttributes
        .lock_namespace(&mut tx, &name)
        .await
        .map_err(db)?;
    require_admin(&state.authz.subject_uncached(&principal).await?)?;
    check_namespace(&mut tx, &condition, &name, existing.is_some()).await?;
    let result = PgAttributes.put_namespace(&mut tx, &namespace).await;
    catalog_result(&mut tx, &namespace.modifiable_by, result).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(api_ok())
}

async fn delete_namespace(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<String>, PathRejection>,
    condition: Condition,
) -> Result<Response, ApiError> {
    require_admin(&subject)?;
    let namespace = namespace_path(path)?;
    let login = login(&principal)?;
    let mut tx = write_transaction(&state).await?;
    let existing = PgAttributes
        .lock_namespace(&mut tx, &namespace)
        .await
        .map_err(db)?;
    require_admin(&state.authz.subject_uncached(&principal).await?)?;
    check_namespace(&mut tx, &condition, &namespace, existing.is_some()).await?;
    PgAttributes
        .delete_namespace(&mut tx, &namespace, login)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(api_ok())
}

async fn put_definition(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(String, String)>, PathRejection>,
    uri: Uri,
    condition: Condition,
    request: Request,
) -> Result<Response, ApiError> {
    let (namespace, name) = definition_path(path)?;
    let definition: Definition = parse_request(request, &state, "attrib_type").await?;
    if definition.namespace != namespace || definition.name != name {
        return Err(path_mismatch(&uri));
    }

    let mut tx = lock_type(&state, &namespace).await?;
    let old = definition_at(&mut tx, &namespace, &name).await?;
    let action = if old.is_some() {
        TypeAction::Update
    } else {
        TypeAction::Create
    };
    authorize_type(
        &state,
        &principal,
        &mut tx,
        &namespace,
        old.as_ref(),
        action,
    )
    .await?;
    condition.check_value(old.as_ref())?;
    validate_definition_values(&definition)?;
    let result = PgAttributes.put_definition(&mut tx, &definition).await;
    catalog_result(&mut tx, &definition.modifiable_by, result).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(api_ok())
}

async fn delete_definition(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(String, String)>, PathRejection>,
    condition: Condition,
) -> Result<Response, ApiError> {
    let (namespace, name) = definition_path(path)?;
    let mut tx = lock_type(&state, &namespace).await?;
    if let Some(old) = definition_at(&mut tx, &namespace, &name).await? {
        authorize_type(
            &state,
            &principal,
            &mut tx,
            &namespace,
            Some(&old),
            TypeAction::Delete,
        )
        .await?;
        condition.check_value(Some(&old))?;
        PgAttributes
            .delete_definition(&mut tx, &namespace, &name, login(&principal)?)
            .await
            .map_err(db)?;
    } else {
        condition.check(None)?;
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(api_ok())
}

fn namespace_path(path: Result<Path<String>, PathRejection>) -> Result<String, ApiError> {
    let Path(namespace) = path.map_err(|_| invalid("Invalid attribute namespace path"))?;
    check_name(&namespace)?;
    Ok(namespace)
}

fn definition_path(
    path: Result<Path<(String, String)>, PathRejection>,
) -> Result<(String, String), ApiError> {
    let Path((namespace, name)) = path.map_err(|_| invalid("Invalid attribute definition path"))?;
    check_name(&namespace)?;
    check_name(&name)?;
    Ok((namespace, name))
}

fn validate_definition_values(definition: &Definition) -> Result<(), ApiError> {
    if [&definition.defaults, &definition.allowed]
        .into_iter()
        .flatten()
        .flat_map(|list| &list.values)
        .any(|value| {
            value.len() > MAX_DEFINITION_VALUE_CHARS
                && value.chars().nth(MAX_DEFINITION_VALUE_CHARS).is_some()
        })
    {
        return Err(invalid(
            "Attribute definition values must not exceed 65535 characters",
        ));
    }

    // An empty container configures no defaults; an empty value is invalid.
    if let Some(defaults) = definition
        .defaults
        .as_ref()
        .filter(|list| !list.values.is_empty())
    {
        if defaults.values.iter().any(|value| value.trim().is_empty()) {
            return Err(invalid("Attribute default values must not be blank"));
        }
        validate_values(definition, &defaults.values)?;
    }
    Ok(())
}

async fn namespace(tx: &mut PgTransaction<'_>, name: &str) -> Result<Namespace, ApiError> {
    PgAttributes
        .namespaces(tx)
        .await
        .map_err(db)?
        .into_iter()
        .find(|namespace| namespace.name == name)
        .ok_or_else(missing_namespace)
}

async fn check_namespace(
    tx: &mut PgTransaction<'_>,
    condition: &Condition,
    name: &str,
    exists: bool,
) -> Result<(), ApiError> {
    if condition.expected().is_none() {
        return Ok(());
    }
    if !exists {
        return condition.check(None);
    }
    condition.check_value(Some(&namespace(tx, name).await?))
}

async fn definitions(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
) -> Result<Vec<Definition>, ApiError> {
    PgAttributes
        .definitions(tx, namespace)
        .await
        .map_err(|error| match error {
            AttributeError::NotFound => missing_namespace(),
            _ => db(error),
        })
}

async fn definition_at(
    tx: &mut PgTransaction<'_>,
    namespace: &str,
    name: &str,
) -> Result<Option<Definition>, ApiError> {
    Ok(definitions(tx, namespace)
        .await?
        .into_iter()
        .find(|definition| definition.name == name))
}

pub(super) async fn write_transaction(
    state: &AppState,
) -> Result<PgTransaction<'static>, ApiError> {
    let mut tx = state.meta_locks.begin().await.map_err(ApiError::internal)?;
    // The namespace reader takes catalog-wide shared locks. Serialize catalog
    // writers before taking any exclusive namespace lock to avoid lock inversion.
    advisory::xact_lock(&mut tx, "attribute-catalog", "definitions")
        .await
        .map_err(ApiError::internal)?;
    Ok(tx)
}

async fn lock_type(state: &AppState, namespace: &str) -> Result<PgTransaction<'static>, ApiError> {
    let mut tx = write_transaction(state).await?;
    PgAttributes
        .lock_namespace(&mut tx, namespace)
        .await
        .map_err(db)?
        .ok_or_else(missing_namespace)?;
    Ok(tx)
}

enum TypeAction {
    Create,
    Update,
    Delete,
}

async fn authorize_type(
    state: &AppState,
    principal: &Principal,
    tx: &mut PgTransaction<'_>,
    namespace_name: &str,
    old: Option<&Definition>,
    action: TypeAction,
) -> Result<(), ApiError> {
    let subject = state.authz.subject_uncached(principal).await?;
    let namespace = namespace(tx, namespace_name).await?;
    if subject.can_manage_attribute_type(login(principal)?, &namespace, old) {
        return Ok(());
    }
    let (code, verb) = match action {
        TypeAction::Create => ("create_attrib_type_not_authorized", "create"),
        TypeAction::Update => ("update_attrib_type_not_authorized", "update"),
        TypeAction::Delete => ("delete_attrib_type_not_authorized", "delete"),
    };
    Err(ApiError::new(
        StatusCode::FORBIDDEN,
        code,
        format!("Sorry, you are not authorized to {verb} this attrib type."),
    ))
}

fn require_admin(subject: &Subject) -> Result<(), ApiError> {
    subject.require_admin().map_err(|denial| match denial {
        Denial::AdminRequired => ApiError::new(
            StatusCode::FORBIDDEN,
            "admin_required",
            "Admin Privileges Required",
        ),
        _ => denial.into(),
    })
}

fn missing_namespace() -> ApiError {
    not_found("Couldn't find AttribNamespace")
}

fn not_found(summary: &'static str) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", summary)
}

async fn catalog_result(
    tx: &mut PgTransaction<'_>,
    rules: &[Rule],
    result: Result<(), AttributeError>,
) -> Result<(), ApiError> {
    if !matches!(
        result,
        Err(AttributeError::Invalid(
            "unknown attribute rule user or group"
        ))
    ) {
        return result.map_err(db);
    }
    // The DA layer checks all rule references in one write. Only diagnose the
    // individual reference after a rejection, for the matching OBS status.
    for rule in rules {
        if let Some(user) = &rule.user
            && PgUsers
                .get_by_login(tx, user)
                .await
                .map_err(ApiError::internal)?
                .is_none()
        {
            return Err(not_found("Couldn't find User"));
        }
        if let Some(group) = &rule.group
            && PgGroups
                .get_by_title(tx, group)
                .await
                .map_err(ApiError::internal)?
                .is_none()
        {
            return Err(not_found("Couldn't find Group"));
        }
    }
    Err(not_found("Couldn't find attribute rule user or group"))
}

fn path_mismatch(uri: &Uri) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "illegal_request",
        format!(
            "Illegal request: PUT/POST {}: path does not match content",
            uri.path()
        ),
    )
}
