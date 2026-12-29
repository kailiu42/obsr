use std::collections::{HashMap, HashSet, hash_map::Entry};

use axum::http::StatusCode;
use obsr_db::{
    auth::{
        groups::{GroupRepository, PgGroups},
        users::{PgUsers, UserRepository},
    },
    config::{ConfigurationRepository, PgConfiguration},
    source::{
        meta::{
            FlagSpec, GroupSpec, PersonSpec, RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
        },
        packages::{DevelopmentPackage, PackageMetaSpec},
        projects::{LinkRevisionMode, ProjectLinkSpec, ProjectMetaSpec},
    },
};
use obsr_model::{
    types::{FlagKind, FlagState, PackageName, ProjectKind, ProjectName, Prp},
    xml::{
        PackageMeta, ProjectMeta,
        package::{PackageChild, PackageDevel},
        project::{
            FlagRule, FlagSet, GroupRole, PersonRole, ProjectChild, ReleaseTrigger, Repository,
            RepositoryChild, VRevMode,
        },
    },
};

use crate::{
    app::AppState,
    authz::{Denial, Subject},
    error::ApiError,
    source::unsupported,
};

use super::validation_failed;

pub(super) fn project(meta: ProjectMeta) -> Result<(ProjectMetaSpec, Option<String>), ApiError> {
    let mut spec = ProjectMetaSpec::default();
    let mut scm_url = None;
    let fields = &mut spec.fields;
    let children = &mut spec.children;
    fields.title = meta.title.unwrap_or_default();
    fields.description = meta.description.unwrap_or_default();
    if let Some(kind) = meta.kind {
        fields.kind = kind;
    }

    let mut kinds = HashSet::new();
    for child in meta.children {
        let (kind, set) = match child {
            ProjectChild::Url(value) => {
                set_once(&mut fields.url, value, "url")?;
                continue;
            }
            ProjectChild::Devel(devel) => {
                set_once(&mut fields.devel_project, devel.project, "devel")?;
                continue;
            }
            ProjectChild::Link(link) => {
                spec.links.push(ProjectLinkSpec {
                    project: link.project,
                    vrevmode: match link.vrev_mode {
                        None => LinkRevisionMode::Standard,
                        Some(VRevMode::Unextend) => LinkRevisionMode::Unextend,
                        Some(VRevMode::Extend) => LinkRevisionMode::Extend,
                    },
                });
                continue;
            }
            ProjectChild::Person(person) => {
                children.people.push(person_spec(person));
                continue;
            }
            ProjectChild::Group(group) => {
                children.groups.push(group_spec(group));
                continue;
            }
            ProjectChild::Repository(repo) => {
                let (repo, targets) = repository(repo)?;
                if !targets.is_empty() {
                    children.release_targets.insert(repo.name.clone(), targets);
                }
                children.repositories.push(repo);
                continue;
            }
            ProjectChild::Lock(set) => (FlagKind::Lock, set),
            ProjectChild::Build(set) => (FlagKind::Build, set),
            ProjectChild::Publish(set) => (FlagKind::Publish, set),
            ProjectChild::DebugInfo(set) => (FlagKind::Debuginfo, set),
            ProjectChild::UseForBuild(set) => (FlagKind::UseForBuild, set),
            ProjectChild::Check(set) => (FlagKind::Check, set),
            ProjectChild::BinaryDownload(set) => (FlagKind::BinaryDownload, set),
            ProjectChild::SourceAccess(set) => (FlagKind::SourceAccess, set),
            ProjectChild::Access(set) => (FlagKind::Access, set),
            ProjectChild::MountProject(_) => return Err(unsupported("mountproject")),
            ProjectChild::RemoteUrl(_) => return Err(unsupported("remoteurl")),
            ProjectChild::RemoteProject(_) => return Err(unsupported("remoteproject")),
            ProjectChild::ScmSync(url) => {
                set_once(&mut scm_url, url, "scmsync")?;
                continue;
            }
            ProjectChild::Maintenance(_) => return Err(unsupported("maintenance")),
            ProjectChild::Config(_) => return Err(unsupported("config")),
            _ => return Err(unsupported("project metadata element")),
        };
        append_flags(&mut kinds, &mut children.flags, kind, set)?;
    }
    Ok((spec, scm_url))
}

pub(super) fn package(
    project: &ProjectName,
    name: &PackageName,
    meta: PackageMeta,
) -> Result<(PackageMetaSpec, Option<String>), ApiError> {
    let mut spec = PackageMetaSpec::default();
    let mut scm_url = None;
    let fields = &mut spec.fields;
    let children = &mut spec.children;
    let mut title = None;
    let mut description = None;
    let mut kinds = HashSet::new();

    for child in meta.children {
        let (kind, set) = match child {
            PackageChild::Title(value) => {
                set_once(&mut title, value, "title")?;
                continue;
            }
            PackageChild::Description(value) => {
                set_once(&mut description, value, "description")?;
                continue;
            }
            PackageChild::Devel(PackageDevel {
                project: target_project,
                package: target_package,
            }) => {
                set_once(
                    &mut fields.devel_package,
                    DevelopmentPackage {
                        project: target_project.unwrap_or_else(|| project.clone()),
                        package: target_package.unwrap_or_else(|| name.clone()),
                    },
                    "devel",
                )?;
                continue;
            }
            PackageChild::ReleaseName(value) => {
                set_once(&mut fields.releasename, value, "releasename")?;
                continue;
            }
            PackageChild::Url(value) => {
                set_once(&mut fields.url, value, "url")?;
                continue;
            }
            PackageChild::BcntSyncTag(value) => {
                set_once(&mut fields.bcntsynctag, value, "bcntsynctag")?;
                continue;
            }
            PackageChild::Person(person) => {
                children.people.push(person_spec(person));
                continue;
            }
            PackageChild::Group(group) => {
                children.groups.push(group_spec(group));
                continue;
            }
            PackageChild::Lock(set) => (FlagKind::Lock, set),
            PackageChild::Build(set) => (FlagKind::Build, set),
            PackageChild::Publish(set) => (FlagKind::Publish, set),
            PackageChild::DebugInfo(set) => (FlagKind::Debuginfo, set),
            PackageChild::UseForBuild(set) => (FlagKind::UseForBuild, set),
            PackageChild::Check(set) => (FlagKind::Check, set),
            PackageChild::BinaryDownload(set) => (FlagKind::BinaryDownload, set),
            PackageChild::SourceAccess(set) => (FlagKind::SourceAccess, set),
            PackageChild::Access(set) => (FlagKind::Access, set),
            PackageChild::ScmSync(url) => {
                set_once(&mut scm_url, url, "scmsync")?;
                continue;
            }
            PackageChild::Enable(_) => return Err(unsupported("package-level enable")),
            PackageChild::Disable(_) => return Err(unsupported("package-level disable")),
            _ => return Err(unsupported("package metadata element")),
        };
        append_flags(&mut kinds, &mut children.flags, kind, set)?;
    }
    fields.title = title.unwrap_or_default();
    fields.description = description.unwrap_or_default();
    Ok((spec, scm_url))
}

fn set_once<T>(field: &mut Option<T>, value: T, name: &str) -> Result<(), ApiError> {
    if field.replace(value).is_some() {
        return Err(validation_failed(format!("Duplicate {name} element")));
    }
    Ok(())
}

fn append_flags(
    kinds: &mut HashSet<FlagKind>,
    flags: &mut Vec<FlagSpec>,
    kind: FlagKind,
    set: FlagSet,
) -> Result<(), ApiError> {
    if !kinds.insert(kind) {
        return Err(validation_failed(format!("Duplicate {kind} element")));
    }
    let start = flags.len();
    for rule in set.rules {
        let (state, scope) = match rule {
            FlagRule::Enable(scope) => (FlagState::Enable, scope),
            FlagRule::Disable(scope) => (FlagState::Disable, scope),
            _ => return Err(unsupported("flag rule")),
        };
        flags.push(FlagSpec {
            kind,
            state,
            repository: scope.repository,
            arch: scope.arch,
        });
    }
    if kind == FlagKind::Check {
        let mut scopes = HashSet::new();
        if flags[start..]
            .iter()
            .any(|flag| !scopes.insert((&flag.repository, &flag.arch)))
        {
            return Err(validation_failed("Duplicate check rule scope"));
        }
    }
    Ok(())
}

fn person_spec(person: PersonRole) -> PersonSpec {
    PersonSpec {
        login: person.user_id,
        role: person.role,
    }
}

fn group_spec(group: GroupRole) -> GroupSpec {
    GroupSpec {
        title: group.group_id,
        role: group.role,
    }
}

fn repository(repo: Repository) -> Result<(RepositorySpec, Vec<Prp>), ApiError> {
    let mut spec = RepositorySpec {
        name: repo.name,
        rebuild: repo.rebuild,
        block: repo.block,
        linked_build: repo.linked_build,
        paths: Vec::new(),
        architectures: Vec::new(),
    };
    let mut release_targets = Vec::new();
    for child in repo.children {
        let (kind, target) = match child {
            RepositoryChild::Path(path) => (RepositoryPathKind::Path, path),
            RepositoryChild::HostSystem(path) => (RepositoryPathKind::HostSystem, path),
            RepositoryChild::Arch(arch) => {
                spec.architectures.push(arch);
                continue;
            }
            RepositoryChild::Download(_) => return Err(unsupported("download")),
            RepositoryChild::ReleaseTarget(target) => {
                if target.trigger != Some(ReleaseTrigger::Manual) {
                    return Err(unsupported(
                        "releasetarget without an explicit manual trigger",
                    ));
                }
                release_targets.push(Prp::new(target.project, target.repository));
                continue;
            }
            RepositoryChild::Base(_) => return Err(unsupported("base")),
            RepositoryChild::Status(_) => return Err(unsupported("repository status")),
            RepositoryChild::CrossHostArch(_) => return Err(unsupported("crosshostarch")),
            _ => return Err(unsupported("repository metadata element")),
        };
        spec.paths.push(RepositoryPathSpec {
            kind,
            target: Prp::new(target.project, target.repository),
        });
    }
    Ok((spec, release_targets))
}

pub(super) async fn validate_project(
    state: &AppState,
    actor: &Subject,
    project: &ProjectName,
    spec: &mut ProjectMetaSpec,
) -> Result<(), ApiError> {
    for reference in spec
        .links
        .iter()
        .map(|link: &ProjectLinkSpec| &link.project)
        .chain(&spec.fields.devel_project)
    {
        state.authz.project(actor, reference).await?;
        if reference == project {
            return Err(validation_failed(
                "Project cannot link to or develop itself",
            ));
        }
    }
    validate_repository_references(state, actor, project, spec).await?;
    let children = &mut spec.children;
    validate_assignments(
        state,
        &children.people,
        &mut children.groups,
        &children.repositories,
        &children.flags,
    )
    .await
}

async fn validate_repository_references(
    state: &AppState,
    actor: &Subject,
    project: &ProjectName,
    spec: &ProjectMetaSpec,
) -> Result<(), ApiError> {
    let children = &spec.children;
    if !children.release_targets.is_empty() && spec.fields.kind != ProjectKind::Standard {
        return Err(validation_failed(
            "Manual release targets require an ordinary source project",
        ));
    }

    let repositories = &children.repositories;
    let mut foreign = HashMap::new();
    for repository in repositories {
        let releases = children.release_targets.get(&repository.name);
        let references = repository
            .paths
            .iter()
            .map(|path| (&path.target, false))
            .chain(releases.into_iter().flatten().map(|target| (target, true)));
        let mut seen_releases = HashSet::new();
        for (target, release) in references {
            if release && !seen_releases.insert(target) {
                return Err(validation_failed(format!(
                    "Duplicate release target {target}"
                )));
            }
            let target_project = target.project();
            let target_repository = target.repository();
            let kind = if target_project == project {
                if target_repository == &repository.name {
                    return Err(validation_failed("Repository cannot reference itself"));
                }
                // Creation and replacement may introduce a local target in the same request.
                if !repositories
                    .iter()
                    .any(|repo| &repo.name == target_repository)
                {
                    return Err(repository_access_failure(target));
                }
                spec.fields.kind
            } else {
                let (kind, names) = match foreign.entry(target_project) {
                    Entry::Occupied(entry) => entry.into_mut(),
                    Entry::Vacant(entry) => {
                        state
                            .authz
                            .project(actor, target_project)
                            .await
                            .map_err(|denial| match denial {
                                Denial::UnknownProject(_) => repository_access_failure(target),
                                denial => denial.into(),
                            })?;
                        let target_spec = state
                            .sources
                            .project_meta(target_project)
                            .await
                            .map_err(|err| {
                                if err.code == "unknown_project" {
                                    repository_access_failure(target)
                                } else {
                                    err.into()
                                }
                            })?;
                        entry.insert((
                            target_spec.fields.kind,
                            target_spec
                                .children
                                .repositories
                                .into_iter()
                                .map(|repo| repo.name)
                                .collect::<HashSet<_>>(),
                        ))
                    }
                };
                if !names.contains(target_repository) {
                    return Err(repository_access_failure(target));
                }
                *kind
            };
            if release && kind != ProjectKind::Standard {
                return Err(validation_failed(
                    "Manual release targets require an ordinary destination project",
                ));
            }
        }
    }
    Ok(())
}

pub(super) async fn validate_package(
    state: &AppState,
    actor: &Subject,
    project: &ProjectName,
    name: &PackageName,
    spec: &mut PackageMetaSpec,
) -> Result<(), ApiError> {
    if let Some(target) = &spec.fields.devel_package {
        state
            .authz
            .package(actor, &target.project, &target.package)
            .await
            .map_err(|denial| match denial {
                Denial::UnknownProject(_) => Denial::UnknownPackage {
                    project: target.project.clone(),
                    package: target.package.clone(),
                }
                .into(),
                denial => ApiError::from(denial),
            })?;
        if &target.project == project && &target.package == name {
            return Err(validation_failed("Package cannot develop itself"));
        }
    }
    let children = &mut spec.children;
    validate_assignments(
        state,
        &children.people,
        &mut children.groups,
        &[],
        &children.flags,
    )
    .await
}

fn repository_access_failure(target: &Prp) -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "repository_access_failure",
        format!("Repository {target} is not accessible"),
    )
}

async fn validate_assignments(
    state: &AppState,
    people: &[PersonSpec],
    groups: &mut [GroupSpec],
    repositories: &[RepositorySpec],
    flags: &[FlagSpec],
) -> Result<(), ApiError> {
    let check_archs = repositories
        .iter()
        .any(|repo| !repo.architectures.is_empty())
        || flags.iter().any(|flag| flag.arch.is_some());
    if people.is_empty() && groups.is_empty() && !check_archs {
        return Ok(());
    }
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    for person in people {
        if PgUsers
            .get_by_login(&mut conn, &person.login)
            .await
            .map_err(ApiError::internal)?
            .is_none()
        {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Unknown user {}", person.login),
            ));
        }
    }
    for group in groups {
        let found = PgGroups
            .get_by_title(&mut conn, &group.title)
            .await
            .map_err(ApiError::internal)?;
        let Some(found) = found else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "relationship_save",
                format!("Unknown group {}", group.title),
            ));
        };
        // Persist the catalog spelling in history as well as in normalized metadata.
        group.title = found.title;
    }
    if !check_archs {
        return Ok(());
    }
    let catalog = PgConfiguration
        .list_architectures(&mut conn)
        .await
        .map_err(ApiError::internal)?;
    let catalog: HashSet<_> = catalog.into_iter().map(|entry| entry.name).collect();
    let archs = repositories
        .iter()
        .flat_map(|repo| &repo.architectures)
        .chain(flags.iter().filter_map(|flag| flag.arch.as_ref()));
    for arch in archs {
        if !catalog.contains(arch) {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "not_found",
                format!("Unknown architecture {arch}"),
            ));
        }
    }
    Ok(())
}
