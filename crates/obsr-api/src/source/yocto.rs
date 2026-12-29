//! Authorization and persistence for project roles and versioned composition YAML.

pub(crate) mod check;

use std::collections::{BTreeSet, HashMap};

use axum::http::{HeaderValue, StatusCode};
use obsr_db::{
    source::{
        meta::{RepositoryPathKind, RepositorySpec},
        packages::{PackageRepository, PgPackages},
        projects::{PageLimit, PgProjects, ProjectRepository},
    },
    yocto::{
        config::{self, ConfigError, NewYoctoConfig, YoctoConfigRevision, YoctoConfigRevisionPage},
        domains,
        projects::{self, YoctoProject, YoctoProjectError},
        views::PlanContext,
    },
};
use obsr_model::{
    types::ProjectName,
    yocto::{YoctoConfig, YoctoRole},
};
use serde::Deserialize;
use sqlx::{PgConnection, PgTransaction};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode, Subject},
    error::ApiError,
    mcp::conditional::{self, Condition},
    source::{invalid, meta},
    ui::events::results_changed,
};

pub(crate) const MAX_CONFIG_BYTES: usize = 256 * 1024;
pub(crate) const INITIAL_CONFIG_ETAG: &str = "\"0\"";
const DEFAULT_HISTORY_LIMIT: u16 = 100;

#[derive(Debug)]
pub(crate) struct RoleView {
    pub(crate) role: Option<YoctoRole>,
    pub(crate) domain: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct HistoryQuery {
    before: Option<i64>,
    limit: Option<u16>,
}

#[derive(Debug)]
pub(crate) struct ConfigEdit<'a> {
    pub(crate) body: &'a [u8],
    pub(crate) comment: Option<&'a str>,
    pub(crate) if_match: Option<&'a HeaderValue>,
}

/// Resolves a live project whose source may be read, without relying on cached policy.
pub(crate) async fn require_source_access(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<i64, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    scope.source_access()?;
    let id = scope.id();
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(id)
}

pub(crate) async fn read_role(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    pure: bool,
) -> Result<(RoleView, Option<String>), ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    // A lock does not revoke a maintainer's ability to see the domain.
    let reveal_domain = scope.modify(LockMode::Ignore).is_ok();
    let settings = projects::by_project(&mut tx, scope.id())
        .await
        .map_err(project_error)?;
    let view = role_view(&mut tx, settings.as_ref(), reveal_domain).await?;
    let tag = if pure && reveal_domain {
        Some(match settings.as_ref() {
            Some(settings) => conditional::etag(&role_state(settings))?,
            None => conditional::ABSENT.to_owned(),
        })
    } else {
        None
    };
    tx.commit().await.map_err(ApiError::internal)?;
    Ok((view, tag))
}

pub(crate) async fn set_role(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    role: YoctoRole,
    condition: Condition,
) -> Result<RoleView, ApiError> {
    let mut tx = meta::write_lock(state, project).await?;
    let actor = write_actor(&mut tx, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    let authorized = scope.modify(LockMode::Enforce)?;
    let id = scope.id();
    let settings = projects::by_project(&mut tx, id)
        .await
        .map_err(project_error)?;
    check_role(&condition, settings.as_ref())?;
    if let Some(settings) = settings {
        if settings.role != role {
            return Err(project_error(YoctoProjectError::RoleConflict));
        }
        return role_view(&mut tx, Some(&settings), true).await;
    }

    let mut bootstrapped = false;
    if role == YoctoRole::Layer {
        let limit = PageLimit::new(1).expect("one package is a valid page size");
        let packages = PgPackages
            .list_live_names_page(&mut tx, id, None, limit)
            .await
            .map_err(ApiError::internal)?;
        if !packages.items.is_empty() {
            return Err(project_error(YoctoProjectError::LivePackages));
        }

        let mut spec = PgProjects
            .load_meta(&mut tx, id)
            .await
            .map_err(ApiError::internal)?;
        match spec.children.repositories.as_slice() {
            [] => {
                spec.children.repositories.push(RepositorySpec {
                    name: "layer".parse().map_err(ApiError::internal)?,
                    rebuild: None,
                    block: None,
                    linked_build: None,
                    paths: Vec::new(),
                    architectures: Vec::new(),
                });
                let login = actor.login().ok_or(Denial::Forbidden)?;
                meta::bootstrap_layer_repository(state, &authorized, &spec, login).await?;
                bootstrapped = true;
            }
            [repo] if repo.name.as_str() == "layer" && repo.architectures.is_empty() => {}
            _ => {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_layer_repository",
                    "A layer project requires one repository named layer and no architectures",
                ));
            }
        }
    }

    let installed = projects::install_role(&mut tx, id, role).await;
    // The trusted metadata path commits the repository independently of role installation.
    if bootstrapped {
        state.authz.invalidate().await;
    }
    let settings = installed.map_err(project_error)?;
    let view = role_view(&mut tx, Some(&settings), true).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    results_changed(state, project.as_str()).await;
    Ok(view)
}

fn role_state(settings: &YoctoProject) -> (YoctoRole, Option<i64>) {
    (settings.role, settings.domain_id)
}

pub(crate) fn check_role(
    condition: &Condition,
    settings: Option<&YoctoProject>,
) -> Result<(), ApiError> {
    condition.check_value(settings.map(role_state).as_ref())
}

pub(crate) async fn read_config(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    rev: Option<i64>,
) -> Result<YoctoConfigRevision, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    scope.source_access()?;
    if rev.is_some_and(|rev| rev <= 0) {
        return Err(invalid("rev"));
    }
    let revision = config::get(&mut tx, scope.id(), rev)
        .await
        .map_err(config_error)?
        .ok_or_else(config_not_found)?;
    let parsed = YoctoConfig::parse(&revision.content).map_err(ApiError::internal)?;
    check_references(
        &mut tx,
        &actor,
        scope.id(),
        Some(&parsed),
        ReferenceCheck::Read,
    )
    .await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(revision)
}

pub(crate) async fn history(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    query: HistoryQuery,
) -> Result<YoctoConfigRevisionPage, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    scope.source_access()?;
    if query.before.is_some_and(|rev| rev <= 0) {
        return Err(invalid("before"));
    }
    let limit = PageLimit::new(query.limit.unwrap_or(DEFAULT_HISTORY_LIMIT))
        .ok_or_else(|| invalid("limit"))?;
    let id = scope.id();
    let parsed = config::get(&mut tx, id, None)
        .await
        .map_err(config_error)?
        .map(|revision| YoctoConfig::parse(&revision.content))
        .transpose()
        .map_err(ApiError::internal)?;
    check_references(&mut tx, &actor, id, parsed.as_ref(), ReferenceCheck::Read).await?;
    let result = config::revision_page(&mut tx, id, query.before, limit)
        .await
        .map_err(config_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(result)
}

pub(crate) async fn write_config(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    edit: ConfigEdit<'_>,
) -> Result<YoctoConfigRevision, ApiError> {
    let mut tx = meta::write_lock(state, project).await?;
    let actor = write_actor(&mut tx, principal).await?;
    let scope = actor.project_snapshot(&mut tx, project).await?;
    let id = scope.modify(LockMode::Enforce)?.target().id;
    if !projects::by_project(&mut tx, id)
        .await
        .map_err(project_error)?
        .is_some_and(|project| project.role == YoctoRole::Composition)
    {
        return Err(config_error(ConfigError::InvalidRole));
    }

    if let Some(expected) = edit.if_match {
        let current = config::get(&mut tx, id, None).await.map_err(config_error)?;
        let tag = current.as_ref().map(config_etag);
        if expected.as_bytes() != tag.as_deref().unwrap_or(INITIAL_CONFIG_ETAG).as_bytes() {
            return Err(ApiError::new(
                StatusCode::PRECONDITION_FAILED,
                "precondition_failed",
                "Configuration has changed; reload before saving",
            ));
        }
    }

    let content = std::str::from_utf8(edit.body).map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_yocto_config",
            "Expected UTF-8 YAML",
        )
    })?;
    let parsed = YoctoConfig::parse(content).map_err(|error| config_error(error.into()))?;
    check_references(&mut tx, &actor, id, Some(&parsed), ReferenceCheck::Write).await?;
    let login = actor.login().ok_or(Denial::Forbidden)?;
    let revision = config::commit(
        &mut tx,
        id,
        NewYoctoConfig {
            content,
            user_login: login,
            comment: edit.comment,
        },
    )
    .await
    .map_err(config_error)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(revision)
}

/// A revision-specific tag, including when the same YAML is committed again.
pub(crate) fn config_etag(revision: &YoctoConfigRevision) -> String {
    format!("\"{}-{}\"", revision.rev, revision.sha256)
}

#[derive(Clone, Copy)]
enum ReferenceCheck {
    Read,
    Write,
}

impl ReferenceCheck {
    fn denied(self) -> ApiError {
        match self {
            Self::Read => ApiError::new(
                StatusCode::FORBIDDEN,
                "yocto_references_forbidden",
                "No permission to read the configuration's project references",
            ),
            Self::Write => ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_yocto_reference",
                "A configuration project reference is unavailable",
            ),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum ReferenceAccess {
    Readable(i64),
    Missing,
    Hidden,
    Protected,
}

/// Policy decisions and snapshot ownership are reusable only in one read transaction.
#[derive(Default)]
pub(super) struct ReferenceMemo {
    projects: HashMap<ProjectName, ReferenceAccess>,
    current: HashMap<i64, bool>,
    snapshots: HashMap<(i64, i64), bool>,
}

impl ReferenceMemo {
    pub(super) async fn plan(
        &mut self,
        conn: &mut PgConnection,
        actor: &Subject,
        context: &PlanContext,
    ) -> Result<bool, ApiError> {
        let bitbake = &context.bitbake;
        let core = &context.core_snapshot;
        let sources = [
            (&bitbake.project, bitbake.snapshot_id),
            (&core.project, core.snapshot_id),
        ];
        for (name, snapshot) in sources.into_iter().chain(
            context
                .layers
                .iter()
                .map(|layer| (&layer.project, layer.snapshot_id)),
        ) {
            if !self.frozen(conn, actor, name, snapshot).await? {
                return Ok(false);
            }
        }
        // The explicit report name also identifies a project and must not expose a second
        // identity. Scheduler contexts use the owner of the bundled snapshot for both.
        if let Some(project) = &context.core_project
            && project != &core.project
            && !self.frozen(conn, actor, project, core.snapshot_id).await?
        {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) async fn access(
        &mut self,
        conn: &mut PgConnection,
        actor: &Subject,
        name: &ProjectName,
    ) -> Result<ReferenceAccess, ApiError> {
        if let Some(&access) = self.projects.get(name) {
            return Ok(access);
        }
        let access = match actor.project_snapshot(conn, name).await {
            Ok(scope) => match scope.source_access() {
                Ok(()) => ReferenceAccess::Readable(scope.id()),
                Err(Denial::SourceAccess) => ReferenceAccess::Protected,
                Err(error) => return Err(error.into()),
            },
            Err(Denial::UnknownProject(_)) => {
                if PgProjects
                    .get_by_name(conn, name)
                    .await
                    .map_err(ApiError::internal)?
                    .is_some()
                {
                    ReferenceAccess::Hidden
                } else {
                    ReferenceAccess::Missing
                }
            }
            Err(error) => return Err(error.into()),
        };
        self.projects.insert(name.clone(), access);
        Ok(access)
    }

    pub(super) async fn current(
        &mut self,
        conn: &mut PgConnection,
        actor: &Subject,
        id: i64,
    ) -> Result<bool, ApiError> {
        if let Some(&allowed) = self.current.get(&id) {
            return Ok(allowed);
        }
        let parsed = config::get(conn, id, None)
            .await
            .map_err(config_error)?
            .map(|revision| YoctoConfig::parse(&revision.content))
            .transpose()
            .map_err(ApiError::internal)?;
        let allowed = self
            .check(conn, actor, id, parsed.as_ref(), ReferenceCheck::Read)
            .await?;
        self.current.insert(id, allowed);
        Ok(allowed)
    }

    pub(super) async fn frozen(
        &mut self,
        conn: &mut PgConnection,
        actor: &Subject,
        name: &ProjectName,
        snapshot: i64,
    ) -> Result<bool, ApiError> {
        let ReferenceAccess::Readable(id) = self.access(conn, actor, name).await? else {
            return Ok(false);
        };
        // A live project reusing a deleted project's name cannot authorize its old snapshot.
        if let Some(&allowed) = self.snapshots.get(&(id, snapshot)) {
            return Ok(allowed);
        }
        let allowed = obsr_db::yocto::layers::by_id(conn, id, snapshot)
            .await
            .map_err(ApiError::internal)?
            .is_some();
        self.snapshots.insert((id, snapshot), allowed);
        Ok(allowed)
    }

    async fn check(
        &mut self,
        conn: &mut PgConnection,
        actor: &Subject,
        project_id: i64,
        parsed: Option<&YoctoConfig>,
        check: ReferenceCheck,
    ) -> Result<bool, ApiError> {
        let metadata = PgProjects
            .load_meta(conn, project_id)
            .await
            .map_err(ApiError::internal)?;
        let paths = metadata.children.repositories.iter().flat_map(|repo| {
            repo.paths
                .iter()
                .filter(|path| path.kind == RepositoryPathKind::Path)
                .map(|path| path.target.project())
        });
        let mut references: BTreeSet<&ProjectName> = paths.collect();
        if let Some(parsed) = parsed {
            references.insert(&parsed.bitbake.project);
            references.extend(parsed.pins.keys());
        }

        let mut bitbake_id = None;
        for name in references {
            match self.access(conn, actor, name).await? {
                ReferenceAccess::Readable(id) => {
                    if parsed.is_some_and(|parsed| &parsed.bitbake.project == name) {
                        bitbake_id = Some(id);
                    }
                }
                // Configuration reads tolerate dangling references; frozen plans do not.
                ReferenceAccess::Missing if matches!(check, ReferenceCheck::Read) => {}
                _ => return Ok(false),
            }
        }

        if let (ReferenceCheck::Write, Some(id)) = (check, bitbake_id)
            && !projects::by_project(conn, id)
                .await
                .map_err(project_error)?
                .is_some_and(|project| project.role == YoctoRole::Bitbake)
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_bitbake_project",
                "The BitBake project reference must have the bitbake role",
            ));
        }
        Ok(true)
    }
}

pub(super) fn references_forbidden() -> ApiError {
    ReferenceCheck::Read.denied()
}

async fn check_references(
    conn: &mut PgConnection,
    actor: &Subject,
    project_id: i64,
    parsed: Option<&YoctoConfig>,
    check: ReferenceCheck,
) -> Result<(), ApiError> {
    if ReferenceMemo::default()
        .check(conn, actor, project_id, parsed, check)
        .await?
    {
        Ok(())
    } else {
        Err(check.denied())
    }
}

pub(super) async fn read_snapshot(
    state: &AppState,
    principal: &Principal,
) -> Result<(PgTransaction<'static>, Subject), ApiError> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(ApiError::internal)?;
    let actor = match principal {
        Principal::Anonymous => Subject::public(),
        Principal::User { user_id, .. } => Subject::for_owner(&mut tx, *user_id).await?,
    };
    Ok((tx, actor))
}

pub(super) async fn write_actor(
    conn: &mut PgConnection,
    principal: &Principal,
) -> Result<Subject, ApiError> {
    match principal {
        Principal::Anonymous => Err(Denial::Forbidden.into()),
        Principal::User { user_id, .. } => Ok(Subject::for_owner(conn, *user_id).await?),
    }
}

async fn role_view(
    conn: &mut PgConnection,
    settings: Option<&YoctoProject>,
    reveal_domain: bool,
) -> Result<RoleView, ApiError> {
    let domain = match settings.and_then(|settings| settings.domain_id) {
        Some(id) if reveal_domain => domains::list(conn)
            .await
            .map_err(ApiError::internal)?
            .into_iter()
            .find(|summary| summary.domain.id == id)
            .map(|summary| summary.domain.name),
        _ => None,
    };
    Ok(RoleView {
        role: settings.map(|settings| settings.role),
        domain,
    })
}

fn config_not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_yocto_config",
        "Yocto configuration not found",
    )
}

fn config_error(error: ConfigError) -> ApiError {
    match error {
        ConfigError::InvalidRole | ConfigError::InvalidConfig(_) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_yocto_config",
            error.to_string(),
        ),
        ConfigError::Project(error) => project_error(error),
        _ => ApiError::internal(error),
    }
}

pub(crate) fn project_error(error: YoctoProjectError) -> ApiError {
    let (status, code) = match &error {
        YoctoProjectError::NotFound => (StatusCode::NOT_FOUND, "unknown_project"),
        YoctoProjectError::NoRole => (StatusCode::BAD_REQUEST, "missing_yocto_role"),
        YoctoProjectError::RoleConflict => (StatusCode::CONFLICT, "yocto_role_conflict"),
        YoctoProjectError::LivePackages | YoctoProjectError::InvalidSource => {
            (StatusCode::BAD_REQUEST, "invalid_yocto_role")
        }
        YoctoProjectError::Database(error)
            if error
                .as_database_error()
                .is_some_and(|db| db.is_foreign_key_violation()) =>
        {
            return ApiError::missing();
        }
        _ => return ApiError::internal(error),
    };
    ApiError::new(status, code, error.to_string())
}
