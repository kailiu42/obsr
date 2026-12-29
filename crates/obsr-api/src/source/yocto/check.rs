//! Conditional replacement of composition-owned logical package check rules.

use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use obsr_db::{
    source::{
        meta::{FlagSpec, MetaError},
        projects::{PgProjects, ProjectError, ProjectRepository},
    },
    yocto::{
        check_rules::{self, CheckRulesError},
        views::{self, PlanRef, UnitFilter},
    },
};
use obsr_model::{
    types::{FlagKind, FlagState, MultibuildName, PackageName, ProjectName},
    xml::{
        self,
        project::{FlagRule, FlagScope},
    },
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;

use super::{ReferenceMemo, read_snapshot, references_forbidden, write_actor};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, Subject},
    error::ApiError,
    source::meta,
};

const UNMATCHED: HeaderName = HeaderName::from_static("x-obsr-check-unmatched");

#[derive(Deserialize, Serialize)]
#[serde(rename = "check")]
struct CheckXml {
    #[serde(rename = "$value", default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<FlagRule>,
}

pub(crate) fn parse_xml(body: &[u8]) -> Result<Vec<FlagSpec>, ApiError> {
    let content = std::str::from_utf8(body).map_err(|error| invalid_rules(error.to_string()))?;
    let document: CheckXml =
        xml::from_str_strict(content).map_err(|error| invalid_rules(error.to_string()))?;
    document
        .rules
        .into_iter()
        .map(|rule| {
            let (state, scope) = match rule {
                FlagRule::Enable(scope) => (FlagState::Enable, scope),
                FlagRule::Disable(scope) => (FlagState::Disable, scope),
                _ => return Err(invalid_rules("Expected an enable or disable rule")),
            };
            Ok(FlagSpec {
                kind: FlagKind::Check,
                state,
                repository: scope.repository,
                arch: scope.arch,
            })
        })
        .collect()
}

fn render_xml(flags: &[FlagSpec]) -> Result<String, ApiError> {
    let rules = flags
        .iter()
        .map(|flag| {
            let scope = FlagScope {
                arch: flag.arch.clone(),
                repository: flag.repository.clone(),
            };
            match flag.state {
                FlagState::Enable => FlagRule::Enable(scope),
                FlagState::Disable => FlagRule::Disable(scope),
            }
        })
        .collect();
    xml::to_string(&CheckXml { rules }).map_err(ApiError::internal)
}

pub(crate) struct Document {
    pub(crate) flags: Vec<FlagSpec>,
    pub(crate) xml: String,
    pub(crate) headers: HeaderMap,
}

impl Document {
    fn new(flags: Vec<FlagSpec>, unmatched: bool) -> Result<Self, ApiError> {
        let xml = render_xml(&flags)?;
        let tag = HeaderValue::try_from(meta::etag(&xml)).map_err(ApiError::internal)?;
        let mut headers = HeaderMap::new();
        headers.insert(header::ETAG, tag);
        if unmatched {
            headers.insert(UNMATCHED, HeaderValue::from_static("true"));
        }
        Ok(Self {
            flags,
            xml,
            headers,
        })
    }
}

pub(crate) struct ExpectedTag(Option<HeaderValue>);

pub(crate) fn required_if_match(headers: &HeaderMap) -> Result<ExpectedTag, ApiError> {
    let mut values = headers.get_all(header::IF_MATCH).iter();
    let first = values.next().ok_or_else(|| {
        ApiError::new(
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "Supply the current ETag in If-Match",
        )
    })?;
    // Replacing requires one exact validator, not a wildcard or an ETag list.
    Ok(ExpectedTag(values.next().is_none().then(|| first.clone())))
}

pub(crate) async fn read(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: &PackageName,
) -> Result<Document, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    scope.source_access()?;
    let id = scope.id();
    let mut rules = check_rules::snapshot(&mut tx, id, std::slice::from_ref(package))
        .await
        .map_err(check_error)?;
    let mapped = package_visible(&mut tx, &actor, id, package).await?;
    let (flags, unmatched) = if let Some(flags) = rules.unmatched.remove(package) {
        (flags, true)
    } else if let Some(flags) = rules.packages.remove(package) {
        (flags, false)
    } else if mapped {
        (Vec::new(), false)
    } else {
        return Err(unknown_package());
    };
    tx.commit().await.map_err(ApiError::internal)?;
    Document::new(flags, unmatched)
}

pub(crate) async fn write(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: &PackageName,
    expected: &ExpectedTag,
    flags: Vec<FlagSpec>,
) -> Result<Document, ApiError> {
    if flags.iter().any(|flag| flag.kind != FlagKind::Check) {
        return Err(check_error(CheckRulesError::InvalidKind));
    }
    let mut tx = meta::write_lock(state, project).await?;
    let actor = write_actor(&mut tx, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    let id = meta::authorize_project_update(&scope)?.target().id;
    scope.source_access()?;
    let locked = PgProjects
        .lock(&mut tx, id)
        .await
        .map_err(|error| match error {
            ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
            error => ApiError::internal(error),
        })?;
    let actor = write_actor(&mut tx, principal).await?;
    let (scope, _) = actor.project_in(&mut tx, locked).await?;
    let _authorized = meta::authorize_project_update(&scope)?;
    scope.source_access()?;
    let mapped = package_visible(&mut tx, &actor, id, package).await?;

    let locked = check_rules::lock_package(&mut tx, id, package)
        .await
        .map_err(check_error)?;
    let previous = locked.rules();
    let current_tag = meta::etag(&render_xml(previous)?);
    if expected.0.as_ref().map(HeaderValue::as_bytes) != Some(current_tag.as_bytes()) {
        return Err(ApiError::new(
            StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            "Check rules have changed; reload before saving",
        )
        .header(
            header::ETAG,
            HeaderValue::try_from(current_tag).map_err(ApiError::internal)?,
        ));
    }
    if !mapped && previous.is_empty() {
        return Err(unknown_package());
    }
    if !state.check_writes && previous != flags.as_slice() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "check_writes_disabled",
            "Check rule writes are disabled",
        ));
    }
    // The DB compares logical origins against the current plan, not retained
    // plans, when admitting additions. Recheck provenance after a replacement
    // that added a rule, since a target can install a newer plan independently.
    let added = flags.iter().any(|flag| !previous.contains(flag));
    if added && !mapped {
        return Err(check_error(CheckRulesError::UnmatchedPackage(
            package.clone(),
        )));
    }
    locked.replace(&flags).await.map_err(check_error)?;
    if added && !package_visible(&mut tx, &actor, id, package).await? {
        return Err(check_error(CheckRulesError::UnmatchedPackage(
            package.clone(),
        )));
    }
    let unmatched = !flags.is_empty()
        && check_rules::snapshot(&mut tx, id, std::slice::from_ref(package))
            .await
            .map_err(check_error)?
            .unmatched
            .contains_key(package);
    if added && unmatched {
        return Err(check_error(CheckRulesError::UnmatchedPackage(
            package.clone(),
        )));
    }
    let document = Document::new(flags, unmatched)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(document)
}

/// Restrict both transports to the same references as the plan views. A saved
/// rule may outlive all its plans; composition visibility then suffices.
async fn package_visible(
    conn: &mut PgConnection,
    actor: &Subject,
    project_id: i64,
    package: &PackageName,
) -> Result<bool, ApiError> {
    let mut memo = ReferenceMemo::default();
    if !memo.current(conn, actor, project_id).await? {
        return Err(references_forbidden());
    }
    // The same names that are source packages in OBS need not be logical
    // mothers: the plan treats anything after the first colon as a flavor.
    if package.as_str().contains(':') {
        return Ok(false);
    }
    let mut found = false;
    let mother = MultibuildName::try_from(package.as_str()).map_err(ApiError::internal)?;
    let prefix = format!("{package}:");
    for target in views::targets(conn, project_id, None, None)
        .await
        .map_err(ApiError::internal)?
    {
        let Some(installed) = target.installed else {
            continue;
        };
        if !plan_contains(conn, installed.id, &mother, &prefix).await? {
            continue;
        }
        let plan = views::plan(conn, &target.target, PlanRef::Id(installed.id))
            .await
            .map_err(ApiError::internal)?
            .ok_or_else(references_forbidden)?;
        if !memo.plan(conn, actor, &plan.context).await? {
            return Err(references_forbidden());
        }
        found = true;
    }
    Ok(found)
}

async fn plan_contains(
    conn: &mut PgConnection,
    plan: i64,
    mother: &MultibuildName,
    prefix: &str,
) -> Result<bool, ApiError> {
    if views::unit(conn, plan, mother)
        .await
        .map_err(ApiError::internal)?
        .is_some()
    {
        return Ok(true);
    }
    // Flavor-only plans are valid. Scan the indexed name range after the
    // mother until it reaches the colon prefix or passes it.
    let mut filter = UnitFilter {
        status: None,
        root: None,
        after: Some(mother.clone()),
        limit: 32,
    };
    while let Some(rows) = views::units(conn, plan, &filter)
        .await
        .map_err(ApiError::internal)?
    {
        let last_page = rows.len() < filter.limit as usize;
        for row in rows {
            let name = row.unit.as_str();
            if name >= prefix {
                return Ok(name.starts_with(prefix));
            }
            filter.after = Some(row.unit);
        }
        if last_page {
            break;
        }
    }
    Ok(false)
}

fn unknown_package() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_package",
        "Logical package not found",
    )
}

fn invalid_rules(message: impl Into<std::borrow::Cow<'static, str>>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_check_rules", message)
}

fn check_error(error: CheckRulesError) -> ApiError {
    match error {
        CheckRulesError::NotComposition => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_yocto_role",
            "Expected a Yocto composition project",
        ),
        CheckRulesError::InvalidKind
        | CheckRulesError::UnmatchedPackage(_)
        | CheckRulesError::Metadata(
            MetaError::UnknownArch(_) | MetaError::UnknownRepository(_) | MetaError::DuplicateFlag,
        ) => invalid_rules(error.to_string()),
        _ => ApiError::internal(error),
    }
}
