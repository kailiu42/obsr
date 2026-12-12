use std::{
    collections::{HashMap, HashSet, hash_map::Entry},
    str::FromStr,
};

use axum::{
    Extension,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::{StatusCode, Uri},
    response::Response,
};
use obsr_backend::{BackendError, BackendErrorKind, BuildControlQuery};
use obsr_db::source::{
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
};
use obsr_model::types::{MultibuildName, PackageCode, ProjectName, Prp, RepoName};
use url::form_urlencoded;

use crate::{
    app::AppState,
    authz::{Denial, LockMode, Subject},
    build::{BuildCommands, BuildReadError, access::source_package},
    error::ApiError,
    routes::build::query::{Query, check_combinations, unsupported},
    source::{backend_ok, invalid},
    ui::events,
};

enum Command {
    Build(BuildAction),
    Unpublish,
}

enum BuildAction {
    Rebuild,
    Abort,
    Wipe,
}

impl Command {
    // Recognized but unsupported commands still go through OBS permission checks.
    fn parse(value: &str, uri: &Uri) -> Result<Option<Self>, ApiError> {
        match value {
            "rebuild" => Ok(Some(Self::Build(BuildAction::Rebuild))),
            "abortbuild" | "killbuild" => Ok(Some(Self::Build(BuildAction::Abort))),
            "wipe" => Ok(Some(Self::Build(BuildAction::Wipe))),
            "unpublish" => Ok(Some(Self::Unpublish)),
            "restartbuild" | "sendsysrq" => Ok(None),
            _ => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "illegal_request",
                format!("unsupported POST command {value} to {}", uri.path()),
            )),
        }
    }
}

pub(crate) async fn post(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    uri: Uri,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("Invalid project name"))?;
    let scope = state.authz.project(&subject, &project).await?;

    // OBS checks the command before permission, but validates backend parameters
    // only after permission. Do not look up a package just to format a denial.
    let command = raw_values(raw.as_deref())
        .find_map(|(name, value)| (name == "cmd").then_some(value))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_parameter",
                "Missing parameter 'cmd'",
            )
        })?;
    let action = Command::parse(&command, &uri)?;
    let authorized = scope.modify(LockMode::Enforce).map_err(|denial| {
        let remap = matches!(denial, Denial::Forbidden | Denial::Locked);
        let error = ApiError::from(denial);
        if !remap {
            return error;
        }
        let package = raw_values(raw.as_deref())
            .find_map(|(name, value)| (name == "package").then_some(value));
        let summary = package.map_or_else(
            || format!("No permission to execute command on project {project}"),
            |package| format!("No permission to execute command on package {package}"),
        );
        ApiError::new(StatusCode::FORBIDDEN, "execute_cmd_no_permission", summary)
    })?;

    let query = Query::parse(
        raw.as_deref(),
        &["cmd", "comment", "sysrq"],
        &["repository", "arch", "package", "code", "wipe"],
        &["lastbuild"],
    )?;
    let action = action.ok_or_else(|| unsupported(&command))?;
    for name in ["lastbuild", "comment", "sysrq"] {
        if query.one(name).is_some() {
            return Err(unsupported(name));
        }
    }
    if !query.many("wipe").is_empty() {
        return Err(unsupported("wipe options"));
    }
    let target = authorized.target();
    let project = &target.name;
    match action {
        Command::Build(action) => {
            let repositories = typed_values(&query, "repository")?;
            let arches = typed_values(&query, "arch")?;
            let packages = typed_values(&query, "package")?;
            let codes: Vec<_> = unique(query.many("code")).map(PackageCode::from).collect();
            check_combinations(
                "repository/arch/code",
                &[repositories.len(), arches.len(), codes.len()],
            )?;
            check_packages(&state, target.id, &packages).await?;

            let commands = commands(&state)?;
            let mut selection = BuildControlQuery::new(project.clone());
            selection.packages = packages;
            for repository in choices(&repositories) {
                selection.repository = repository.cloned();
                for arch in choices(&arches) {
                    selection.arch = arch.cloned();
                    for code in choices(&codes) {
                        selection.code = code.cloned();
                        action.run(commands, &selection).await?;
                    }
                }
            }
        }
        Command::Unpublish => {
            if ["arch", "package", "code"]
                .iter()
                .any(|name| !query.many(name).is_empty())
            {
                return Err(unsupported("filtered unpublish"));
            }
            let repositories = typed_values(&query, "repository")?;
            let repositories = publication_repos(&state, target.id, repositories).await?;
            let commands = commands(&state)?;
            for repository in repositories {
                commands
                    .unpublish(&Prp::new(project.clone(), repository))
                    .await?;
            }
        }
    }
    events::results_changed(&state, project.as_str()).await;
    // build_controller.rb:15-20 forwards build commands.
    Ok(backend_ok())
}

fn commands(state: &AppState) -> Result<&dyn BuildCommands, ApiError> {
    state
        .build_control
        .as_deref()
        .ok_or_else(|| BuildReadError::Kind(BackendErrorKind::Unavailable).into())
}

impl BuildAction {
    async fn run(
        &self,
        commands: &dyn BuildCommands,
        query: &BuildControlQuery,
    ) -> Result<(), BackendError> {
        match self {
            Self::Rebuild => commands.rebuild(query).await,
            Self::Abort => commands.abort(query).await,
            Self::Wipe => commands.wipe(query).await,
        }
    }
}

fn raw_values(raw: Option<&str>) -> form_urlencoded::Parse<'_> {
    form_urlencoded::parse(raw.unwrap_or_default().as_bytes())
}

fn unique(values: &[String]) -> impl Iterator<Item = &str> {
    let mut seen = HashSet::new();
    values
        .iter()
        .map(String::as_str)
        .filter(move |value| seen.insert(*value))
}

fn typed_values<T: FromStr>(query: &Query, name: &str) -> Result<Vec<T>, ApiError> {
    unique(query.many(name))
        .map(|value| value.parse().map_err(|_| invalid(name)))
        .collect()
}

fn choices<T>(values: &[T]) -> impl Iterator<Item = Option<&T>> {
    values
        .iter()
        .map(Some)
        .chain(values.is_empty().then_some(None))
}

async fn check_packages(
    state: &AppState,
    project_id: i64,
    packages: &[MultibuildName],
) -> Result<(), ApiError> {
    if packages.is_empty() {
        return Ok(());
    }
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let mut exists = HashMap::new();
    let mut unknown = Vec::new();
    for package in packages {
        let found = match exists.entry(source_package(package)?) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let found = PgPackages
                    .get_by_name(&mut conn, project_id, entry.key())
                    .await
                    .map_err(ApiError::internal)?
                    .is_some();
                *entry.insert(found)
            }
        };
        if !found {
            unknown.push(package.as_str());
        }
    }
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "unknown_package",
            format!("unknown package: {}", unknown.join(" ")),
        ))
    }
}

async fn publication_repos(
    state: &AppState,
    project_id: i64,
    repositories: Vec<RepoName>,
) -> Result<Vec<RepoName>, ApiError> {
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let meta = PgProjects
        .load_meta(&mut conn, project_id)
        .await
        .map_err(BackendError::from)?;
    let configured = meta
        .children
        .repositories
        .into_iter()
        .filter(|repository| !repository.architectures.is_empty())
        .map(|repository| repository.name);
    if repositories.is_empty() {
        return Ok(configured.collect());
    }
    let configured: HashSet<_> = configured.collect();
    for repository in &repositories {
        if !configured.contains(repository) {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_repository",
                format!("unknown repository '{repository}'"),
            ));
        }
    }
    Ok(repositories)
}
