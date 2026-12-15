//! Ordered source service inheritance and the identities used to fence a commit.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::http::StatusCode;
use md5::Digest as _;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::project_services::{PgProjectServices, ProjectServiceRepository};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_db::source::services::{self, ProjectVersion, RunSelector, RunState};
use obsr_model::service::{
    MAX_SERVICE_BYTES, MAX_SERVICE_STEPS, ServiceMark, ServicePlan, ServiceStep,
};
use obsr_model::types::{PackageName, ProjectName, Rev, Sha256, SrcMd5};
use obsr_model::xml::{ProjectServices, Services};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{ServicePlanPreview, ServiceTarget};
use sqlx::{PgConnection, PgTransaction};

use super::SrcstoreState;
use super::expand::read_plan_blob;
use super::routes::lower_hex;
use super::state::{database_error, not_found};
use crate::link::spec::{self, TargetRef};

const MAX_INHERITANCE_DEPTH: usize = 64;

/// Read the numbered revision and dependency identities for a run or merge.
///
/// # Errors
///
/// Fails if the live package is unavailable, or the configuration or its storage is invalid.
pub(super) async fn preview(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
) -> Result<ServicePlanPreview, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let owner = PgProjects
        .get_by_name(&mut conn, project)
        .await
        .map_err(database_error)?;
    let owner = state.require_owner(owner)?;
    if package.as_str() == "_project" {
        let mut scan = Scan::default();
        let mut steps = Vec::new();
        scan.visit_projects(&mut conn, project.clone(), &mut steps)
            .await?;
        scan.plan = ServicePlan::new(steps).map_err(invalid_plan)?;
        return Ok(ServicePlanPreview {
            fingerprint: scan.fingerprint(None, None)?,
            authorization: scan.hops,
            project_plan: scan.plan,
            package_id: None,
            head: None,
        });
    }
    let package_id = PgPackages
        .get_by_name(&mut conn, owner.id, package)
        .await
        .map_err(database_error)?
        .ok_or_else(|| not_found("package_not_found", "source package not found"))?
        .id;
    let head = PgSources
        .get_revision(&mut conn, package_id, RevisionSelector::Latest)
        .await
        .map_err(database_error)?;
    let entries = match &head {
        Some(head) => read_tree(&mut conn, package_id, &head.srcmd5).await?,
        None => Vec::new(),
    };
    let scan = Scan::package(state, &mut conn, project, package, &entries).await?;
    let fingerprint = scan.fingerprint(Some(package_id), head.as_ref())?;
    let mut project_steps = scan.plan.into_steps();
    project_steps.drain(..scan.package_steps);
    Ok(ServicePlanPreview {
        authorization: scan.hops,
        fingerprint,
        project_plan: ServicePlan::new(project_steps).map_err(invalid_plan)?,
        package_id: Some(package_id),
        head: head.map(|head| head.rev),
    })
}

#[derive(Debug, Default)]
pub(super) struct Scan {
    pub(super) plan: ServicePlan,
    pub(super) versions: Vec<ProjectVersion>,
    pub(super) cross_shard_link: bool,
    package_steps: usize,
    projects: BTreeMap<ProjectName, Option<ProjectInput>>,
    packages: Vec<PackageInput>,
    hops: Vec<ServiceTarget>,
    visited: HashSet<i64>,
}

#[derive(Debug, PartialEq, Eq)]
struct ProjectInput {
    id: i64,
    definition: Option<Rev>,
    links: Vec<ProjectName>,
}

#[derive(Debug, PartialEq, Eq)]
struct PackageInput {
    project: ProjectName,
    package: PackageName,
    target: TargetRef,
    project_id: Option<i64>,
    package_id: Option<i64>,
    snapshot: Option<LinkedRevision>,
}

#[derive(Debug, PartialEq, Eq)]
struct LinkedRevision {
    rev: Option<Rev>,
    digest: SrcMd5,
}

impl Scan {
    pub(super) async fn package(
        state: &SrcstoreState,
        conn: &mut PgConnection,
        project: &ProjectName,
        package: &PackageName,
        entries: &[TreeEntry],
    ) -> Result<Self, ApiError> {
        let mut scan = Self::default();
        if matches!(package.as_str(), "_project" | "_pattern" | "_product") {
            return Ok(scan);
        }
        let mut steps = match find(entries, "_service") {
            Some(entry) => {
                let bytes = read_plan_blob(state, package, entry, MAX_SERVICE_BYTES as u64)
                    .await?
                    .ok_or_else(|| invalid_plan("package _service exceeds its size limit"))?;
                Services::parse(&bytes)
                    .map_err(invalid_plan)?
                    .into_plan()
                    .into_steps()
            }
            None => Vec::new(),
        };
        scan.package_steps = steps.len();
        scan.visit_projects(conn, project.clone(), &mut steps)
            .await?;
        let mut link = read_link(state, package, entries).await?;
        let mut from = (project.clone(), package.clone());
        let mut pinned = None;
        while let Some(spec) = link {
            if scan.packages.len() == MAX_INHERITANCE_DEPTH {
                return Err(invalid_plan("package service inheritance is too deep"));
            }
            let target_project = spec.project.unwrap_or_else(|| from.0.clone());
            let target_package = spec.package.map_or_else(
                || from.1.clone(),
                |name| PackageName::try_from(name.as_str()).expect("validated link target"),
            );
            let target = match pinned.take() {
                Some(digest) => TargetRef::Tree(digest),
                None => {
                    match TargetRef::parse(spec.rev.as_ref().map_or("latest", |rev| rev.as_str())) {
                        Ok(target) => target,
                        Err(_) => break,
                    }
                }
            };
            if scan.packages.iter().any(|input| {
                input.project == target_project
                    && input.package == target_package
                    && input.target == target
            }) {
                break;
            }
            let (input, shard) =
                PackageInput::read(conn, target_project, target_package, target).await?;
            scan.hops.push(ServiceTarget {
                project: input.project.clone(),
                package: Some(input.package.clone()),
            });
            scan.cross_shard_link |= shard.is_some_and(|shard| shard != state.shard().id.0);
            if input.package_id.is_some() {
                scan.visit_projects(conn, input.project.clone(), &mut steps)
                    .await?;
            }
            link = match (input.package_id, &input.snapshot, shard) {
                (Some(id), Some(snapshot), Some(shard)) if shard == state.shard().id.0 => {
                    let mut entries = read_tree(conn, id, &snapshot.digest).await?;
                    if let Some(inner) = marker(&entries, PseudoEntry::Link)
                        && let Some(local) = marker(&entries, PseudoEntry::Local)
                    {
                        pinned = Some(inner.clone().into());
                        entries = read_tree(conn, id, &local.clone().into()).await?;
                    }
                    read_link(state, &input.package, &entries).await?
                }
                _ => None,
            };
            from = (input.project.clone(), input.package.clone());
            scan.packages.push(input);
        }
        scan.plan = ServicePlan::new(steps).map_err(invalid_plan)?;
        Ok(scan)
    }

    pub(super) fn selects_server_steps(&self, state: &SrcstoreState) -> Result<bool, ApiError> {
        Ok(state
            .policy()
            .select_server_steps(&self.plan)
            .map_err(invalid_plan)?
            .next()
            .is_some())
    }

    async fn visit_projects(
        &mut self,
        conn: &mut PgConnection,
        root: ProjectName,
        steps: &mut Vec<ServiceStep>,
    ) -> Result<(), ApiError> {
        let mut pending = vec![root];
        while let Some(name) = pending.pop() {
            if self.projects.contains_key(&name) {
                continue;
            }
            let project = PgProjects
                .get_by_name(conn, &name)
                .await
                .map_err(database_error)?;
            self.hops.push(ServiceTarget {
                project: name.clone(),
                package: None,
            });
            let Some(project) = project else {
                self.projects.insert(name, None);
                continue;
            };
            if !self.visited.insert(project.id) {
                continue;
            }
            if self.visited.len() > MAX_INHERITANCE_DEPTH {
                return Err(invalid_plan("too many inherited service projects"));
            }
            let links = project_links(conn, project.id).await?;
            let definition = PgProjectServices
                .get(conn, project.id, None)
                .await
                .map_err(database_error)?;
            if let Some(definition) = &definition
                && let Some(bytes) = &definition.content
            {
                let document = ProjectServices::parse(bytes).map_err(invalid_plan)?;
                let local = document.local_plan().steps();
                if steps.len() + local.len() > MAX_SERVICE_STEPS {
                    return Err(invalid_plan("too many inherited service steps"));
                }
                steps.extend_from_slice(local);
                self.versions.push(ProjectVersion {
                    project_id: project.id,
                    rev: definition.rev,
                });
                // OBS gives project metadata links priority over service links, regardless
                // of where the latter appear among the document's local service entries.
                pending.extend(
                    document
                        .links()
                        .iter()
                        .rev()
                        .map(|link| link.project.clone()),
                );
            }
            pending.extend(links.iter().rev().cloned());
            self.projects.insert(
                name,
                Some(ProjectInput {
                    id: project.id,
                    definition: definition.map(|definition| definition.rev),
                    links,
                }),
            );
        }
        Ok(())
    }

    pub(super) async fn lock_projects<'scan>(
        tx: &mut PgTransaction<'_>,
        root: i64,
        scans: impl IntoIterator<Item = &'scan Self>,
    ) -> Result<bool, ApiError> {
        let mut ids = BTreeSet::from([root]);
        for scan in scans {
            ids.extend(scan.projects.values().flatten().map(|input| input.id));
            ids.extend(scan.packages.iter().filter_map(|input| input.project_id));
        }
        // The ordinary package commit lock already protects the parent against both
        // definition writes and deletion, without serializing unrelated packages.
        if ids.len() == 1 {
            return Ok(true);
        }
        for id in ids {
            match PgProjects.lock(tx, id).await {
                Ok(_) => {}
                Err(ProjectError::NotFound) if id != root => return Ok(false),
                Err(ProjectError::NotFound) => {
                    return Err(not_found("project_not_found", "source project not found"));
                }
                Err(err) => return Err(database_error(err)),
            }
        }
        Ok(true)
    }

    pub(super) async fn is_current(&self, conn: &mut PgConnection) -> Result<bool, ApiError> {
        for (name, input) in &self.projects {
            let project = PgProjects
                .get_by_name(conn, name)
                .await
                .map_err(database_error)?;
            match (input, project) {
                (Some(input), Some(project)) if input.id == project.id => {
                    let definition = PgProjectServices
                        .get(conn, project.id, None)
                        .await
                        .map_err(database_error)?;
                    if input.definition != definition.map(|definition| definition.rev)
                        || input.links != project_links(conn, project.id).await?
                    {
                        return Ok(false);
                    }
                }
                (None, None) => {}
                _ => return Ok(false),
            }
        }
        for input in &self.packages {
            let current = PackageInput::read(
                conn,
                input.project.clone(),
                input.package.clone(),
                input.target.clone(),
            )
            .await?
            .0;
            if *input != current {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn fingerprint(
        &self,
        package_id: Option<i64>,
        head: Option<&SourceRevision>,
    ) -> Result<Sha256, ApiError> {
        let projects = self
            .projects
            .iter()
            .map(|(name, input)| {
                (
                    name,
                    input
                        .as_ref()
                        .map(|input| (input.id, input.definition, &input.links)),
                )
            })
            .collect::<Vec<_>>();
        let packages = self
            .packages
            .iter()
            .map(|input| {
                let selector = match &input.target {
                    TargetRef::Latest => (None, None),
                    TargetRef::Number(rev) => (Some(rev), None),
                    TargetRef::Tree(digest) => (None, Some(digest)),
                };
                (
                    &input.project,
                    &input.package,
                    input.project_id,
                    input.package_id,
                    selector,
                    input
                        .snapshot
                        .as_ref()
                        .map(|snapshot| (snapshot.rev, &snapshot.digest)),
                )
            })
            .collect::<Vec<_>>();
        let json = serde_json::to_vec(&(
            package_id,
            head.map(|head| (head.rev, &head.srcmd5)),
            &self.plan,
            projects,
            packages,
        ))
        .map_err(database_error)?;
        Ok(lower_hex(&sha2::Sha256::digest(json))
            .try_into()
            .expect("a SHA-256 digest is a valid plan fingerprint"))
    }

    pub(super) async fn has_result(
        &self,
        conn: &mut PgConnection,
        package_id: i64,
        head: Option<&SourceRevision>,
    ) -> Result<bool, ApiError> {
        let root = head.map(|head| (package_id, head.rev));
        let inherited = self
            .packages
            .iter()
            .filter_map(|input| Some((input.package_id?, input.snapshot.as_ref()?.rev?)));
        for (package, rev) in root.into_iter().chain(inherited) {
            if services::get(conn, RunSelector::Revision(package, rev))
                .await
                .map_err(database_error)?
                .is_some_and(|run| run.state == RunState::Succeeded)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl PackageInput {
    async fn read(
        conn: &mut PgConnection,
        project: ProjectName,
        package: PackageName,
        target: TargetRef,
    ) -> Result<(Self, Option<i64>), ApiError> {
        let owner = PgProjects
            .get_by_name(conn, &project)
            .await
            .map_err(database_error)?;
        let package_id = if let Some(owner) = &owner {
            PgPackages
                .get_by_name(conn, owner.id, &package)
                .await
                .map_err(database_error)?
                .map(|package| package.id)
        } else {
            None
        };
        let snapshot = match (package_id, &target) {
            (Some(id), TargetRef::Latest) => revision(conn, id, RevisionSelector::Latest).await?,
            (Some(id), TargetRef::Number(rev)) if rev.get() != 0 => {
                revision(conn, id, RevisionSelector::Number(*rev)).await?
            }
            (Some(id), TargetRef::Tree(digest)) => {
                let revision = revision(conn, id, RevisionSelector::SrcMd5(digest)).await?;
                if revision.is_some()
                    || PgSources
                        .get_tree(conn, id, digest)
                        .await
                        .map_err(database_error)?
                        .is_some()
                {
                    match revision {
                        Some(revision) => Some(revision),
                        None => {
                            let result = match digest.as_str().parse() {
                                Ok(mark) => services::get(conn, RunSelector::Mark(id, &mark))
                                    .await
                                    .map_err(database_error)?,
                                Err(_) => None,
                            };
                            Some(LinkedRevision {
                                rev: result.map(|run| run.rev),
                                digest: digest.clone(),
                            })
                        }
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        let project_id = owner.as_ref().map(|project| project.id);
        let shard = owner.map(|project| project.src_shard_id);
        Ok((
            Self {
                project,
                package,
                target,
                project_id,
                package_id,
                snapshot,
            },
            shard,
        ))
    }
}

async fn revision(
    conn: &mut PgConnection,
    package: i64,
    selector: RevisionSelector<'_>,
) -> Result<Option<LinkedRevision>, ApiError> {
    Ok(PgSources
        .get_revision(conn, package, selector)
        .await
        .map_err(database_error)?
        .map(|revision| LinkedRevision {
            rev: Some(revision.rev),
            digest: revision.srcmd5,
        }))
}

async fn project_links(
    conn: &mut PgConnection,
    project: i64,
) -> Result<Vec<ProjectName>, ApiError> {
    let meta = PgProjects
        .load_meta(conn, project)
        .await
        .map_err(database_error)?;
    Ok(meta.links.into_iter().map(|link| link.project).collect())
}

pub(super) fn controls(entries: &[TreeEntry]) -> [Option<&TreeEntry>; 2] {
    [find(entries, "_service"), find(entries, "_link")]
}

fn find<'a>(entries: &'a [TreeEntry], name: &str) -> Option<&'a TreeEntry> {
    entries.iter().find(|entry| entry.name() == name)
}

async fn read_link(
    state: &SrcstoreState,
    package: &PackageName,
    entries: &[TreeEntry],
) -> Result<Option<obsr_model::xml::Link>, ApiError> {
    let Some(link) = find(entries, "_link") else {
        return Ok(None);
    };
    let bytes = read_plan_blob(state, package, link, crate::link::patch::MAX_BYTES as u64).await?;
    // Broken links remain check-in-able. Link expansion reports their diagnostic.
    Ok(bytes.and_then(|bytes| spec::parse(&bytes).ok()))
}

async fn read_tree(
    conn: &mut PgConnection,
    package_id: i64,
    digest: &SrcMd5,
) -> Result<Vec<TreeEntry>, ApiError> {
    PgSources
        .get_tree(conn, package_id, digest)
        .await
        .map_err(database_error)?
        .ok_or_else(|| database_error("service source revision references a missing tree"))
}

pub(super) fn marker(entries: &[TreeEntry], kind: PseudoEntry) -> Option<&obsr_model::types::Md5> {
    entries.iter().find_map(|entry| match entry {
        TreeEntry::Pseudo { kind: found, md5 } if *found == kind => Some(md5),
        _ => None,
    })
}

/// Internal tree key for the link input frozen at enqueue, not the public result tree key.
pub(super) fn service_input_key(mark: &ServiceMark) -> SrcMd5 {
    let mut hash = md5::Md5::new();
    hash.update(b"obsr.source-service.input.v1\0");
    hash.update(mark.as_str().as_bytes());
    lower_hex(&hash.finalize())
        .try_into()
        .expect("an MD5 is a valid source checksum")
}

fn invalid_plan(error: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "invalid_service_plan",
        error.to_string(),
    )
}
