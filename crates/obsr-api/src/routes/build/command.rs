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
use obsr_model::types::{Arch, MultibuildName, PackageCode, ProjectName, Prp, RepoName, SysrqKey};
use url::form_urlencoded;

use crate::{
    app::AppState,
    authz::{Denial, LockMode, Subject},
    build::{
        BuildCommands, BuildReadError,
        access::{authorize_package_commands, source_package},
    },
    error::ApiError,
    routes::build::query::{Query, check_combinations, unsupported},
    source::{backend_ok, invalid},
    ui::events,
};

enum Command {
    Build(BuildAction),
    Sysrq,
    Unpublish,
}

enum BuildAction {
    Rebuild,
    Abort,
    Restart,
    Wipe,
    Sysrq(SysrqKey),
}

impl Command {
    fn parse(value: &str, uri: &Uri) -> Result<Self, ApiError> {
        match value {
            "rebuild" => Ok(Self::Build(BuildAction::Rebuild)),
            "abortbuild" | "killbuild" => Ok(Self::Build(BuildAction::Abort)),
            "restartbuild" => Ok(Self::Build(BuildAction::Restart)),
            "wipe" => Ok(Self::Build(BuildAction::Wipe)),
            "unpublish" => Ok(Self::Unpublish),
            "sendsysrq" => Ok(Self::Sysrq),
            _ => Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "illegal_request",
                format!("unsupported POST command {value} to {}", uri.path()),
            )),
        }
    }
}

/// Restart schedules a replacement with a new job id. Unlike upstream Perl,
/// we forward `0` as well as space (which the worker's `valid_sysrq` rejects).
/// Delivery is best effort per job; facade infrastructure errors still return 5xx.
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
    let (project_id, authorized_packages) = match scope.modify(LockMode::Enforce) {
        Ok(authorized) => (authorized.target().id, None),
        Err(Denial::Forbidden) => {
            let packages = required_packages(raw.as_deref(), &project)?;
            authorize_package_commands(&state, &subject, &project, &packages)
                .await
                .map_err(|error| {
                    command_denial(error.denial, &project, Some(error.package.as_str()))
                })?;
            (scope.id(), Some(packages))
        }
        Err(Denial::Locked) => {
            let package = raw_values(raw.as_deref())
                .find_map(|(name, value)| (name == "package").then_some(value));
            return Err(command_denial(Denial::Locked, &project, package.as_deref()));
        }
        Err(denial) => return Err(denial.into()),
    };

    let query = Query::parse(
        raw.as_deref(),
        &["cmd", "comment", "sysrq"],
        &["repository", "arch", "package", "code", "wipe"],
        &["lastbuild"],
    )?;
    if !query.many("wipe").is_empty() {
        return Err(unsupported("wipe options"));
    }
    if matches!(action, Command::Unpublish) && !query.many("code").is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "400",
            "code filter not supported for unpublish",
        ));
    }
    let repositories = typed_values(&query, "repository")?;
    let arches = typed_values(&query, "arch")?;
    let packages = match authorized_packages {
        Some(packages) => packages,
        None => typed_values(&query, "package")?,
    };
    match action {
        Command::Unpublish => {
            let publications = publication_repos(&state, project_id, repositories, &arches).await?;
            check_packages(&state, project_id, &packages).await?;
            let commands = commands(&state)?;
            for (repository, selected) in publications {
                let prp = Prp::new(project.clone(), repository);
                if arches.is_empty() {
                    commands.unpublish(&prp, None, &packages).await?;
                } else {
                    for arch in &selected {
                        commands.unpublish(&prp, Some(arch), &packages).await?;
                    }
                }
            }
        }
        Command::Build(_) | Command::Sysrq => {
            let codes: Vec<_> = unique(query.many("code")).map(PackageCode::from).collect();
            check_combinations(
                "repository/arch/code",
                &[repositories.len(), arches.len(), codes.len()],
            )?;
            check_packages(&state, project_id, &packages).await?;
            let action = if let Command::Build(action) = action {
                action
            } else if let Some(key) = query.one("sysrq").and_then(|key| key.parse().ok()) {
                BuildAction::Sysrq(key)
            } else {
                return Ok(backend_ok());
            };
            let mut selection = BuildControlQuery::new(project.clone());
            selection.packages = packages;
            selection.lastbuild = query.flag("lastbuild");
            action
                .run_combinations(commands(&state)?, selection, &repositories, &arches, &codes)
                .await?;
            if matches!(action, BuildAction::Sysrq(_)) {
                return Ok(backend_ok());
            }
        }
    }
    events::results_changed(&state, project.as_str()).await;
    // build_controller.rb:15-20 forwards build commands.
    Ok(backend_ok())
}

// Parse only the authorization targets here. Other filters are validated after access.
fn required_packages(
    raw: Option<&str>,
    project: &ProjectName,
) -> Result<Vec<MultibuildName>, ApiError> {
    let mut packages = Vec::new();
    let mut seen = HashSet::new();
    for (name, value) in raw_values(raw) {
        if name == "package" && !seen.contains(&value) {
            let package = value
                .parse()
                .map_err(|_| command_denial(Denial::Forbidden, project, Some(&value)))?;
            packages.push(package);
            seen.insert(value);
        }
    }
    if packages.is_empty() {
        return Err(command_denial(Denial::Forbidden, project, None));
    }
    Ok(packages)
}

fn command_denial(denial: Denial, project: &ProjectName, package: Option<&str>) -> ApiError {
    let remap = matches!(denial, Denial::Forbidden | Denial::Locked);
    let error = ApiError::from(denial);
    if !remap {
        return error;
    }
    let summary = package.map_or_else(
        || format!("No permission to execute command on project {project}"),
        |package| format!("No permission to execute command on package {package}"),
    );
    ApiError::new(StatusCode::FORBIDDEN, "execute_cmd_no_permission", summary)
}

/// Validates source package names and dispatches a single, already authorized rebuild.
pub(crate) async fn rebuild_selection(
    state: &AppState,
    project_id: i64,
    selection: &BuildControlQuery,
) -> Result<(), ApiError> {
    check_packages(state, project_id, &selection.packages).await?;
    BuildAction::Rebuild
        .run(commands(state)?, selection)
        .await?;
    Ok(())
}

fn commands(state: &AppState) -> Result<&dyn BuildCommands, ApiError> {
    state
        .build_control
        .as_deref()
        .ok_or_else(|| BuildReadError::Kind(BackendErrorKind::Unavailable).into())
}

impl BuildAction {
    async fn run_combinations(
        &self,
        commands: &dyn BuildCommands,
        mut selection: BuildControlQuery,
        repositories: &[RepoName],
        arches: &[Arch],
        codes: &[PackageCode],
    ) -> Result<(), BackendError> {
        for repository in choices(repositories) {
            selection.repository = repository.cloned();
            for arch in choices(arches) {
                selection.arch = arch.cloned();
                for code in choices(codes) {
                    selection.code = code.cloned();
                    self.run(commands, &selection).await?;
                }
            }
        }
        Ok(())
    }

    async fn run(
        &self,
        commands: &dyn BuildCommands,
        selection: &BuildControlQuery,
    ) -> Result<(), BackendError> {
        match self {
            Self::Rebuild => commands.rebuild(selection).await,
            Self::Abort => commands.abort(selection).await,
            Self::Restart => commands.restart(selection).await,
            Self::Wipe => commands.wipe(selection).await,
            Self::Sysrq(key) => commands.sysrq(selection, *key).await,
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
    arches: &[Arch],
) -> Result<Vec<(RepoName, Vec<Arch>)>, ApiError> {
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
        .map(|repository| (repository.name, repository.architectures));
    let mut selected: Vec<_> = if repositories.is_empty() {
        configured.collect()
    } else {
        let mut configured: HashMap<_, _> = configured.collect();
        repositories
            .into_iter()
            .map(|repository| {
                configured.remove_entry(&repository).ok_or_else(|| {
                    ApiError::new(
                        StatusCode::NOT_FOUND,
                        "unknown_repository",
                        format!("unknown repository '{repository}'"),
                    )
                })
            })
            .collect::<Result<_, _>>()?
    };
    if !arches.is_empty() {
        selected.retain_mut(|(_, configured)| {
            configured.retain(|arch| arches.contains(arch));
            !configured.is_empty()
        });
        if selected.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "400",
                "no repository defined",
            ));
        }
    }
    Ok(selected)
}
