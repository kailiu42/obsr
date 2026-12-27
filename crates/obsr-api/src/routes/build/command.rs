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
use obsr_backend::{BackendError, BuildControlAction, BuildControlQuery};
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
        access::{authorize_package_commands, source_package},
        control::{ControlPreview, commands},
    },
    error::ApiError,
    routes::build::query::{Query, check_combinations, unsupported},
    source::{backend_ok, invalid, yocto_plan::authorize_build_control},
    ui::events,
};

enum Command {
    Build(BuildControlAction),
    Sysrq,
    Unpublish,
}

impl Command {
    fn parse(value: &str, uri: &Uri) -> Result<Self, ApiError> {
        match value {
            "rebuild" => Ok(Self::Build(BuildControlAction::Rebuild)),
            "abortbuild" | "killbuild" => Ok(Self::Build(BuildControlAction::Abort)),
            "restartbuild" => Ok(Self::Build(BuildControlAction::Restart)),
            "wipe" => Ok(Self::Build(BuildControlAction::Wipe)),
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
    if let Some(command) = prepare(&state, &subject, project, &uri, raw.as_deref()).await? {
        command.execute_legacy(&state).await?;
    }
    Ok(backend_ok())
}

pub(crate) async fn prepare(
    state: &AppState,
    subject: &Subject,
    project: ProjectName,
    uri: &Uri,
    raw: Option<&str>,
) -> Result<Option<PreparedCommand>, ApiError> {
    let scope = state.authz.project(subject, &project).await?;

    // OBS checks the command before permission, but validates backend parameters
    // only after permission. Do not look up a package just to format a denial.
    let command = raw_values(raw)
        .find_map(|(name, value)| (name == "cmd").then_some(value))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "missing_parameter",
                "Missing parameter 'cmd'",
            )
        })?;
    let action = Command::parse(&command, uri)?;
    let (project_id, authorized_packages) = match scope.modify(LockMode::Enforce) {
        Ok(authorized) => (authorized.target().id, None),
        Err(Denial::Forbidden) => {
            let packages = required_packages(raw, &project)?;
            authorize_package_commands(state, subject, &project, &packages)
                .await
                .map_err(|error| {
                    command_denial(error.denial, &project, Some(error.package.as_str()))
                })?;
            (scope.id(), Some(packages))
        }
        Err(Denial::Locked) => {
            let package =
                raw_values(raw).find_map(|(name, value)| (name == "package").then_some(value));
            return Err(command_denial(Denial::Locked, &project, package.as_deref()));
        }
        Err(denial) => return Err(denial.into()),
    };

    let query = Query::parse(
        raw,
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
    let (action, filters) = match action {
        Command::Unpublish => {
            let publications = publication_repos(state, project_id, repositories, &arches).await?;
            check_packages(state, project_id, &packages).await?;
            (
                BuildControlAction::Unpublish,
                Filters::Publication {
                    repositories: publications,
                    limit_arches: !arches.is_empty(),
                },
            )
        }
        Command::Build(_) | Command::Sysrq => {
            let codes: Vec<_> = unique(query.many("code")).map(PackageCode::from).collect();
            check_combinations(
                "repository/arch/code",
                &[repositories.len(), arches.len(), codes.len()],
            )?;
            if matches!(
                action,
                Command::Build(BuildControlAction::Rebuild | BuildControlAction::Abort)
            ) {
                validate_control_packages(
                    state,
                    subject,
                    project_id,
                    &project,
                    &repositories,
                    &arches,
                    &packages,
                )
                .await?;
            } else {
                check_packages(state, project_id, &packages).await?;
            }
            let action = if let Command::Build(action) = action {
                action
            } else {
                let Some(key) = query
                    .one("sysrq")
                    .and_then(|key| key.parse::<SysrqKey>().ok())
                else {
                    return Ok(None);
                };
                BuildControlAction::Sysrq(key)
            };
            (
                action,
                Filters::Build {
                    repositories,
                    arches,
                    codes,
                },
            )
        }
    };
    let mut selection = BuildControlQuery::new(project);
    selection.packages = packages;
    selection.lastbuild = query.flag("lastbuild");
    Ok(Some(PreparedCommand {
        project_id,
        action,
        selection,
        filters,
    }))
}

enum Filters {
    Build {
        repositories: Vec<RepoName>,
        arches: Vec<Arch>,
        codes: Vec<PackageCode>,
    },
    Publication {
        repositories: Vec<(RepoName, Vec<Arch>)>,
        limit_arches: bool,
    },
}

pub(crate) struct PreparedCommand {
    project_id: i64,
    action: BuildControlAction,
    selection: BuildControlQuery,
    filters: Filters,
}

type BuildFilter<'a> = (
    Option<&'a RepoName>,
    Option<&'a Arch>,
    Option<&'a PackageCode>,
);

impl Filters {
    fn build_selections(&self) -> impl Iterator<Item = BuildFilter<'_>> {
        let filters = match self {
            Self::Build {
                repositories,
                arches,
                codes,
            } => Some((repositories, arches, codes)),
            Self::Publication { .. } => None,
        };
        filters
            .into_iter()
            .flat_map(|(repositories, arches, codes)| {
                choices(repositories).flat_map(move |repository| {
                    choices(arches).flat_map(move |arch| {
                        choices(codes).map(move |code| (repository, arch, code))
                    })
                })
            })
    }

    fn publication_selections(&self) -> impl Iterator<Item = (&RepoName, Option<&Arch>)> {
        let filters = match self {
            Self::Build { .. } => None,
            Self::Publication {
                repositories,
                limit_arches,
            } => Some((repositories, *limit_arches)),
        };
        filters
            .into_iter()
            .flat_map(|(repositories, limit_arches)| {
                repositories.iter().flat_map(move |(repository, arches)| {
                    choices(if limit_arches { arches } else { &[] })
                        .map(move |arch| (repository, arch))
                })
            })
    }
}

impl PreparedCommand {
    pub(crate) fn action(&self) -> BuildControlAction {
        self.action
    }

    async fn execute_legacy(self, state: &AppState) -> Result<(), ApiError> {
        let commands = commands(state)?;
        let mut selection = self.selection;
        for (repository, arch, code) in self.filters.build_selections() {
            selection.repository = repository.cloned();
            selection.arch = arch.cloned();
            selection.code = code.cloned();
            match self.action {
                BuildControlAction::Rebuild => commands.rebuild(&selection).await?,
                BuildControlAction::Abort => commands.abort(&selection).await?,
                BuildControlAction::Restart => commands.restart(&selection).await?,
                BuildControlAction::Wipe => commands.wipe(&selection).await?,
                BuildControlAction::Sysrq(key) => commands.sysrq(&selection, key).await?,
                BuildControlAction::Unpublish => unreachable!("publication uses different filters"),
            }
        }
        for (repository, arch) in self.filters.publication_selections() {
            let prp = Prp::new(selection.project.clone(), repository.clone());
            commands.unpublish(&prp, arch, &selection.packages).await?;
        }
        if !matches!(self.action, BuildControlAction::Sysrq(_)) {
            events::results_changed(state, selection.project.as_str()).await;
        }
        Ok(())
    }

    pub(crate) async fn preview(self, state: &AppState) -> Result<ControlPreview, ApiError> {
        let commands = commands(state)?;
        let mut preview = ControlPreview::new(self.project_id);
        let mut selection = self.selection;
        let publications = self
            .filters
            .publication_selections()
            .map(|(repo, arch)| (Some(repo), arch, None));
        for (repository, arch, code) in self.filters.build_selections().chain(publications) {
            selection.repository = repository.cloned();
            selection.arch = arch.cloned();
            selection.code = code.cloned();
            preview.add(commands, self.action, &selection).await?;
        }
        Ok(preview)
    }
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
    commands(state)?.rebuild(selection).await?;
    Ok(())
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

/// Composition units come from the installed plans, not local source packages.
pub(crate) async fn validate_control_packages(
    state: &AppState,
    subject: &Subject,
    project_id: i64,
    project: &ProjectName,
    repositories: &[RepoName],
    arches: &[Arch],
    packages: &[MultibuildName],
) -> Result<bool, ApiError> {
    let mut tx = state
        .pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await
        .map_err(ApiError::internal)?;
    let composition =
        authorize_build_control(&mut tx, subject, project, repositories, arches, packages).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    if !composition {
        check_packages(state, project_id, packages).await?;
    }
    Ok(composition)
}

pub(crate) async fn check_packages(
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
