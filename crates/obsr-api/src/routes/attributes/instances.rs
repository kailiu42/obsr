use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
};

use axum::{
    Extension, Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::Uri,
    response::Response,
    routing::get,
};
use obsr_db::source::attributes::PgAttributes;
use obsr_model::{
    types::{PackageName, ProjectName},
    xml::attribute::{Attributes, Definition},
};
use serde::Deserialize;
use sqlx::PgTransaction;
use url::form_urlencoded;

use crate::{
    app::AppState,
    auth::Principal,
    authz::{AttributeContainer, Subject},
    error::ApiError,
    mcp::{PureRead, conditional::Condition},
    source::{self, api_ok, meta::lock_project},
};

use super::{
    catalog, check_name, db, instance_types, invalid, load_definition, login, read, unknown_type,
    validate_values,
};

pub(super) fn router() -> Router<AppState> {
    let mut router = Router::new();
    for base in [
        "/source/{project}/_attribute",
        "/source/{project}/{package}/_attribute",
        "/source/{project}/{package}/{binary}/_attribute",
    ] {
        let collection = get(show).post(replace).put(reject_upload);
        router = router
            .route(base, collection.clone())
            .route(&format!("{base}/{{attribute}}"), collection.delete(delete));
    }
    router
}

async fn reject_upload() -> ApiError {
    source::unsupported("_attribute")
}

#[derive(Deserialize)]
struct Target {
    project: ProjectName,
    package: Option<PackageName>,
    binary: Option<String>,
    attribute: Option<String>,
}

type TargetPath = Result<Path<Target>, PathRejection>;

#[derive(Default)]
pub(super) struct ReadQuery<'a> {
    pub(super) revision: Option<Cow<'a, str>>,
    pub(super) history: bool,
    pub(super) with_project: bool,
    pub(super) with_default: bool,
}

impl Target {
    fn parse(path: TargetPath, uri: &Uri) -> Result<(Self, ReadQuery<'_>), ApiError> {
        let Path(mut target) = path.map_err(|_| invalid("Invalid attribute path"))?;
        if target
            .package
            .as_ref()
            .is_some_and(|p| p.as_str() == "_project")
        {
            target.package = None;
        }
        let mut query = ReadQuery::default();
        let mut binary = None;
        for (name, value) in form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes()) {
            match name.as_ref() {
                "binary" => {
                    if binary.replace(value).is_some() {
                        return Err(invalid("Duplicate binary parameter"));
                    }
                }
                // Rails switches on presence, not the parameter's string value.
                "rev" => {
                    query.revision = Some(value);
                    query.history = true;
                }
                "meta" | "view" => query.history = true,
                "with_project" => query.with_project = true,
                "with_default" => query.with_default = true,
                _ => {}
            }
        }
        if let Some(binary) = binary {
            match &target.binary {
                Some(path) if path != &binary => {
                    return Err(invalid("Binary in query does not match the path"));
                }
                None => target.binary = Some(binary.into_owned()),
                Some(_) => {}
            }
        }
        if let Some(binary) = &target.binary
            && (target.package.is_none() || !valid_binary(binary))
        {
            return Err(invalid("Invalid binary attribute scope"));
        }
        Ok((target, query))
    }

    fn key(&self) -> Result<Option<(&str, &str)>, ApiError> {
        let Some(key) = &self.attribute else {
            return Ok(None);
        };
        let (namespace, name) = key
            .split_once(':')
            .ok_or_else(|| invalid("Expected NAMESPACE:NAME"))?;
        check_name(namespace)?;
        check_name(name)?;
        Ok(Some((namespace, name)))
    }

    async fn visible<'a>(
        &self,
        state: &AppState,
        actor: &'a Subject,
    ) -> Result<AttributeContainer<'a>, ApiError> {
        Ok(match &self.package {
            Some(package) => AttributeContainer::Package(
                state.authz.package(actor, &self.project, package).await?,
            ),
            None => AttributeContainer::Project(state.authz.project(actor, &self.project).await?),
        })
    }

    fn batch(&self, mut batch: Attributes) -> Result<Attributes, ApiError> {
        if batch.attributes.is_empty() {
            return Err(invalid("An attribute is required"));
        }
        let key = self.key()?;
        let mut targets = HashSet::with_capacity(batch.attributes.len());
        for item in &mut batch.attributes {
            check_name(&item.namespace)?;
            check_name(&item.name)?;
            if key.is_some_and(|(ns, name)| ns != item.namespace || name != item.name) {
                return Err(invalid("Attribute name does not match path"));
            }
            if let Some(binary) = &item.binary {
                if self.package.is_none()
                    || !valid_binary(binary)
                    || self.binary.as_ref().is_some_and(|b| b != binary)
                {
                    return Err(invalid("Invalid binary attribute scope"));
                }
            } else {
                item.binary.clone_from(&self.binary);
            }
            if !targets.insert((&item.namespace, &item.name, &item.binary)) {
                return Err(invalid("Duplicate attribute target"));
            }
        }
        Ok(batch)
    }
}

fn valid_binary(binary: &str) -> bool {
    !binary.trim().is_empty()
        && !binary.contains('/')
        && !binary.chars().any(char::is_control)
        && binary.chars().count() <= 255
        && !matches!(binary, "." | "..")
}

async fn show(
    State(state): State<AppState>,
    path: TargetPath,
    Extension(actor): Extension<Subject>,
    uri: Uri,
    pure: Option<Extension<PureRead>>,
) -> Result<Response, ApiError> {
    let (mut target, query) = Target::parse(path, &uri)?;
    let container = target.visible(&state, &actor).await?;
    let scope = container.scope(target.binary.take());
    // A catalog writer holding an exclusive lock may need the main pool to
    // refresh the subject. Readers waiting for that lock must not exhaust it.
    let mut tx = state.meta_locks.begin().await.map_err(ApiError::internal)?;
    read::show(&mut tx, &scope, target.key()?, query, pure.is_some()).await
}

async fn write_transaction(
    state: &AppState,
    project: &ProjectName,
) -> Result<PgTransaction<'static>, ApiError> {
    // A catalog deletion can change instances even without the project lock.
    let mut tx = catalog::write_transaction(state).await?;
    lock_project(&mut tx, project).await?;
    Ok(tx)
}

// DA holds shared namespace locks through the enclosing transaction. Acquire
// each once in a stable order, independent of the client's attribute order.
async fn lock_batch<'a>(
    tx: &mut PgTransaction<'_>,
    batch: &'a Attributes,
) -> Result<BTreeMap<&'a str, Vec<Definition>>, ApiError> {
    let mut namespaces = BTreeMap::new();
    for item in &batch.attributes {
        namespaces
            .entry(item.namespace.as_str())
            .or_insert(item.name.as_str());
    }
    let mut catalog = BTreeMap::new();
    for (namespace, name) in namespaces {
        catalog.insert(namespace, instance_types(tx, namespace, name).await?);
    }
    Ok(catalog)
}

async fn replace(
    State(state): State<AppState>,
    path: TargetPath,
    Extension(principal): Extension<Principal>,
    condition: Condition,
    request: Request,
) -> Result<Response, ApiError> {
    let login = login(&principal)?;
    let (mut target, _) = Target::parse(path, request.uri())?;
    let batch = target.batch(super::parse_request(request, &state, "attributes").await?)?;
    let mut tx = write_transaction(&state, &target.project).await?;
    // Refresh policy after both waits, but disclose lookup errors only after
    // checking visibility of the requested container.
    let catalog = lock_batch(&mut tx, &batch).await;
    let actor = state.authz.subject_uncached(&principal).await?;
    let container = target.visible(&state, &actor).await?;
    if condition.expected().is_some() {
        let scope = container.scope(target.binary.take());
        read::check(&mut tx, &scope, target.key()?, &condition).await?;
    }
    let catalog = catalog?;
    let lookup = |namespace: &str, name: &str| {
        let types = catalog.get(namespace)?;
        let index = types
            .binary_search_by(|def| def.name.as_str().cmp(name))
            .ok()?;
        types.get(index)
    };
    for item in &batch.attributes {
        let def = lookup(&item.namespace, &item.name)
            .ok_or_else(|| unknown_type(&item.namespace, &item.name))?;
        validate_values(def, &item.values)?;
        if !item.issues.is_empty()
            && (!def.issue_list
                || item
                    .issues
                    .iter()
                    .any(|issue| issue.name.trim().is_empty() || issue.tracker.trim().is_empty()))
        {
            return Err(invalid("Invalid attribute issues"));
        }
    }
    let permit = container.replace_attributes(&batch, lookup)?;
    let change = permit.target();
    PgAttributes
        .replace(&mut tx, change.owner, change.batch, login)
        .await
        .map_err(db)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(api_ok())
}

async fn delete(
    State(state): State<AppState>,
    path: TargetPath,
    Extension(principal): Extension<Principal>,
    uri: Uri,
    condition: Condition,
) -> Result<Response, ApiError> {
    let login = login(&principal)?;
    let (mut target, _) = Target::parse(path, &uri)?;
    let binary = target.binary.take();
    let (namespace, name) = target.key()?.ok_or_else(ApiError::missing)?;
    let mut tx = write_transaction(&state, &target.project).await?;
    let def = load_definition(&mut tx, namespace, name).await;
    let actor = state.authz.subject_uncached(&principal).await?;
    let container = target.visible(&state, &actor).await?;
    let scope = container.scope(binary);
    read::check(&mut tx, &scope, Some((namespace, name)), &condition).await?;
    let def = def?;
    let current = PgAttributes.list(&mut tx, &scope).await.map_err(db)?;
    if !current
        .attributes
        .iter()
        .any(|a| a.namespace == namespace && a.name == name)
    {
        return Err(ApiError::missing());
    }
    let permit = container.delete_attribute(scope.binary, &def)?;
    let change = permit.target();
    if !PgAttributes
        .delete(&mut tx, &change.scope, change.namespace, change.name, login)
        .await
        .map_err(db)?
    {
        return Err(ApiError::missing());
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(api_ok())
}
