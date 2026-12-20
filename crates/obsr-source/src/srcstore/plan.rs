//! Ordered source service inheritance and the identities used to fence a commit.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use axum::http::StatusCode;
use md5::Digest as _;
use obsr_db::advisory;
use obsr_db::source::packages::{PackageError, PackageRepository, PgPackages};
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
use obsr_storage_client::v1::collaboration::{ReadObservation, ReadSelection};
use obsr_storage_client::v1::{ServicePlanPreview, ServiceTarget};
use sqlx::{PgConnection, PgTransaction};

use super::SrcstoreState;
use super::expand::blob::{self, Blob, Location};
use super::expand::read_plan_blob;
use super::routes::lower_hex;
use super::state::{database_error, not_found};
use crate::link::spec::{self, TargetRef};

const MAX_INHERITED_INPUTS: usize = 64;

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
        scan.walk(
            state,
            &mut conn,
            Visit {
                project: project.clone(),
                selection: None,
            },
            None,
            &mut steps,
        )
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
    package_steps: usize,
    projects: BTreeMap<ProjectName, Option<ProjectInput>>,
    packages: Vec<PackageInput>,
    hops: Vec<ServiceTarget>,
    linked_results: BTreeSet<(i64, Rev)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Visit {
    project: ProjectName,
    selection: Option<Selection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Selection {
    package: PackageName,
    target: TargetRef,
    source_chain: bool,
}

#[derive(Debug)]
struct ProjectInput {
    id: i64,
    shard: i64,
    links: Vec<ProjectName>,
    services: Option<ProjectServicesInput>,
}

#[derive(Debug)]
struct ProjectServicesInput {
    rev: Option<Rev>,
    links: Vec<ProjectName>,
}

#[derive(Debug)]
struct PackageInput {
    project: ProjectName,
    package: PackageName,
    target: TargetRef,
    project_id: Option<i64>,
    snapshot: PackageSnapshot,
}

#[derive(Debug, PartialEq, Eq)]
struct PackageSnapshot {
    id: Option<i64>,
    revision: Option<LinkedRevision>,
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
        scan.observe_package(state, conn, project, package, entries)
            .await?;
        Ok(scan)
    }

    /// Keeps the scan's observations when parsing or resolving a service input fails.
    pub(super) async fn observe_package(
        &mut self,
        state: &SrcstoreState,
        conn: &mut PgConnection,
        project: &ProjectName,
        package: &PackageName,
        entries: &[TreeEntry],
    ) -> Result<(), ApiError> {
        if matches!(package.as_str(), "_project" | "_pattern" | "_product") {
            return Ok(());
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
        self.package_steps = steps.len();
        self.walk(
            state,
            conn,
            Visit {
                project: project.clone(),
                selection: Some(Selection {
                    package: package.clone(),
                    target: TargetRef::Latest,
                    source_chain: true,
                }),
            },
            Some(entries),
            &mut steps,
        )
        .await?;
        self.plan = ServicePlan::new(steps).map_err(invalid_plan)?;
        Ok(())
    }

    pub(super) fn selects_server_steps(&self, state: &SrcstoreState) -> Result<bool, ApiError> {
        Ok(state
            .policy()
            .select_server_steps(&self.plan)
            .map_err(invalid_plan)?
            .next()
            .is_some())
    }

    /// Existing source resources read to resolve this plan, in first-visit order.
    pub(super) fn authorization(&self) -> &[ServiceTarget] {
        &self.hops
    }

    pub(super) fn read_observations(&self, read: &mut Vec<ReadObservation>) {
        use super::collaboration::hash;
        read.extend(self.projects.iter().map(|(name, project)| {
            let project = project.as_ref();
            let selections = project
                .and_then(|row| row.services.as_ref())
                .map(|input| ReadSelection {
                    selector: "project_service:latest".to_owned(),
                    rev: input.rev,
                    srcmd5: None,
                    upload: None,
                })
                .into_iter()
                .collect();
            ReadObservation {
                project: name.clone(),
                package: None,
                project_id: project.map(|row| row.id),
                package_id: None,
                shard: project.map(|row| row.shard),
                selections,
                metadata: hash(format_args!("{project:?}")),
            }
        }));
        read.extend(self.packages.iter().map(|input| {
            let revision = input.snapshot.revision.as_ref();
            let selector = match &input.target {
                TargetRef::Latest => "latest".to_owned(),
                TargetRef::Number(rev) => rev.to_string(),
                TargetRef::Tree(digest) => digest.to_string(),
            };
            ReadObservation {
                project: input.project.clone(),
                package: Some(input.package.clone()),
                project_id: input.project_id,
                package_id: input.snapshot.id,
                shard: self.projects[&input.project].as_ref().map(|row| row.shard),
                selections: vec![ReadSelection {
                    selector,
                    rev: revision.and_then(|row| row.rev),
                    srcmd5: revision.map(|row| row.digest.clone()),
                    upload: None,
                }],
                metadata: hash(format_args!("{input:?}")),
            }
        }));
    }

    async fn walk(
        &mut self,
        state: &SrcstoreState,
        conn: &mut PgConnection,
        root: Visit,
        mut candidate: Option<&[TreeEntry]>,
        steps: &mut Vec<ServiceStep>,
    ) -> Result<(), ApiError> {
        let mut pending = vec![(root, true)];
        let mut seen = HashSet::new();
        while let Some((visit, may_inherit)) = pending.pop() {
            if !seen.insert((visit.clone(), may_inherit)) {
                continue;
            }
            self.load_project(conn, &visit.project).await?;
            // OBS stops collecting services at a repeated project, even when
            // the package or revision differs. The actual source chain must
            // still be resolved and fenced, but cannot collect more services.
            let inherits = may_inherit
                && self.projects[&visit.project]
                    .as_ref()
                    .is_some_and(|project| project.services.is_none());
            if !inherits
                && !visit
                    .selection
                    .as_ref()
                    .is_some_and(|selection| selection.source_chain)
            {
                continue;
            }
            if let Some(selection) = &visit.selection {
                let link = if let Some(entries) = candidate.take() {
                    link_visit(state, &visit.project, selection, entries, None, None).await?
                } else {
                    let Some(index) = self
                        .resolve_package(conn, &visit.project, selection)
                        .await?
                    else {
                        continue;
                    };
                    let input = &self.packages[index];
                    if selection.source_chain
                        && let (Some(id), Some(rev)) = (
                            input.snapshot.id,
                            input.snapshot.revision.as_ref().and_then(|row| row.rev),
                        )
                    {
                        self.linked_results.insert((id, rev));
                    }
                    // When a package is inherited from a project link, the metadata
                    // traversal below already visits the actual package. Follow its
                    // link here only if this is also the root's source chain.
                    if selection.source_chain || input.project == visit.project {
                        let shard = self.projects[&input.project]
                            .as_ref()
                            .map(|project| project.shard);
                        input.link(state, conn, selection, shard).await?
                    } else {
                        None
                    }
                };
                if let Some(link) = link {
                    pending.push((link, inherits));
                }
            }
            if inherits
                && let Some(project) = self.visit_project(conn, &visit.project, steps).await?
            {
                let selection = visit.selection.as_ref().map(Selection::for_project_link);
                let service_links = project.services.iter().flat_map(|services| &services.links);
                // Push in reverse so metadata links precede service links, which
                // in turn precede the package's own _link.
                pending.extend(project.links.iter().chain(service_links).rev().map(|name| {
                    (
                        Visit {
                            project: name.clone(),
                            selection: selection.clone(),
                        },
                        true,
                    )
                }));
            }
        }
        Ok(())
    }

    async fn load_project(
        &mut self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> Result<(), ApiError> {
        if self.projects.contains_key(name) {
            return Ok(());
        }
        if self.projects.len() == MAX_INHERITED_INPUTS {
            return Err(invalid_plan("too many inherited service projects"));
        }
        let project = PgProjects
            .get_by_name(conn, name)
            .await
            .map_err(database_error)?;
        let input = match project {
            Some(project) => Some(ProjectInput {
                id: project.id,
                shard: project.src_shard_id,
                links: project_links(conn, project.id).await?,
                services: None,
            }),
            None => None,
        };
        if input.is_some() {
            self.hops.push(ServiceTarget {
                project: name.clone(),
                package: None,
            });
        }
        self.projects.insert(name.clone(), input);
        Ok(())
    }

    async fn visit_project(
        &mut self,
        conn: &mut PgConnection,
        name: &ProjectName,
        steps: &mut Vec<ServiceStep>,
    ) -> Result<Option<&ProjectInput>, ApiError> {
        let Some(project) = self.projects.get_mut(name).and_then(Option::as_mut) else {
            return Ok(None);
        };
        if project.services.is_none() {
            let definition = PgProjectServices
                .get(conn, project.id, None)
                .await
                .map_err(database_error)?;
            let input = project.services.insert(ProjectServicesInput {
                rev: definition.as_ref().map(|definition| definition.rev),
                links: Vec::new(),
            });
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
                input
                    .links
                    .extend(document.links().iter().map(|link| link.project.clone()));
            }
        }
        Ok(Some(project))
    }

    async fn resolve_package(
        &mut self,
        conn: &mut PgConnection,
        project: &ProjectName,
        selection: &Selection,
    ) -> Result<Option<usize>, ApiError> {
        let mut pending = vec![project.clone()];
        let mut seen = HashSet::new();
        while let Some(name) = pending.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            self.load_project(conn, &name).await?;
            let project = self.projects[&name].as_ref();
            let index = if let Some(index) = self.packages.iter().position(|input| {
                input.project == name
                    && input.package == selection.package
                    && input.target == selection.target
            }) {
                index
            } else {
                if self.packages.len() == MAX_INHERITED_INPUTS {
                    return Err(invalid_plan("too many inherited service packages"));
                }
                let project_id = project.map(|project| project.id);
                let snapshot =
                    PackageSnapshot::read(conn, project_id, &selection.package, &selection.target)
                        .await?;
                if snapshot.id.is_some() {
                    let hop = ServiceTarget {
                        project: name.clone(),
                        package: Some(selection.package.clone()),
                    };
                    if !self.hops.contains(&hop) {
                        self.hops.push(hop);
                    }
                }
                let index = self.packages.len();
                self.packages.push(PackageInput {
                    project: name,
                    package: selection.package.clone(),
                    target: selection.target.clone(),
                    project_id,
                    snapshot,
                });
                index
            };
            if self.packages[index].snapshot.id.is_some() {
                return Ok(Some(index));
            }
            if let Some(project) = project {
                pending.extend(project.links.iter().rev().cloned());
            }
        }
        Ok(None)
    }

    /// Fence missing names and lock project rows before package rows, in stable order.
    /// The caller still locks its own package to read HEAD when there are no other packages.
    pub(super) async fn lock_projects<'scan>(
        tx: &mut PgTransaction<'_>,
        root_project: i64,
        root_package: i64,
        scans: impl IntoIterator<Item = &'scan Self>,
    ) -> Result<bool, ApiError> {
        Self::lock_inputs(
            tx,
            Some(root_project),
            Some(root_package),
            LockInputs::default(),
            scans,
        )
        .await
    }

    pub(super) async fn lock_inputs<'scan>(
        tx: &mut PgTransaction<'_>,
        root_project: Option<i64>,
        root_package: Option<i64>,
        LockInputs {
            mut missing_projects,
            mut project_ids,
            mut package_ids,
            mut exclusive_project,
        }: LockInputs,
        scans: impl IntoIterator<Item = &'scan Self>,
    ) -> Result<bool, ApiError> {
        project_ids.extend(root_project);
        package_ids.extend(root_package);
        for scan in scans {
            for (name, input) in &scan.projects {
                match input {
                    Some(project) => {
                        project_ids.insert(project.id);
                    }
                    None => {
                        missing_projects.insert(name.clone());
                    }
                }
            }
            for input in &scan.packages {
                if let Some(id) = input.snapshot.id {
                    package_ids.insert(id);
                } else if input.project_id.is_some() {
                    exclusive_project = true;
                }
            }
        }
        for name in missing_projects {
            advisory::xact_lock(tx, "source-project-name", name.as_str())
                .await
                .map_err(database_error)?;
        }
        // A missing package has no row to lock. Its creator or restorer takes
        // a shared lock on the parent, so take an exclusive lock on that parent.
        // Without a missing package, same-project commits can share their parent lock.
        if project_ids.len() > 1 || exclusive_project {
            for id in project_ids {
                match PgProjects.lock(tx, id).await {
                    Ok(_) => {}
                    Err(ProjectError::NotFound) if Some(id) != root_project => return Ok(false),
                    Err(ProjectError::NotFound) => {
                        return Err(not_found("project_not_found", "source project not found"));
                    }
                    Err(err) => return Err(database_error(err)),
                }
            }
        }
        if package_ids.len() > 1 || exclusive_project {
            for id in package_ids {
                match PgPackages.lock(tx, id).await {
                    Ok(_) => {}
                    Err(PackageError::NotFound) if Some(id) != root_package => return Ok(false),
                    Err(PackageError::NotFound) => {
                        return Err(not_found("package_not_found", "source package not found"));
                    }
                    Err(err) => return Err(database_error(err)),
                }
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
                (Some(input), Some(project))
                    if input.id == project.id && input.shard == project.src_shard_id =>
                {
                    if input.links != project_links(conn, project.id).await? {
                        return Ok(false);
                    }
                    if let Some(services) = &input.services {
                        let definition = PgProjectServices
                            .get(conn, project.id, None)
                            .await
                            .map_err(database_error)?;
                        if services.rev != definition.map(|definition| definition.rev) {
                            return Ok(false);
                        }
                    }
                }
                (None, None) => {}
                _ => return Ok(false),
            }
        }
        for input in &self.packages {
            let current =
                PackageSnapshot::read(conn, input.project_id, &input.package, &input.target)
                    .await?;
            if input.snapshot != current {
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
                    input.as_ref().map(|input| {
                        (
                            input.id,
                            input.shard,
                            input.services.as_ref().map(|services| services.rev),
                            &input.links,
                        )
                    }),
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
                    input.snapshot.id,
                    selector,
                    input
                        .snapshot
                        .revision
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
        for (package, rev) in root.into_iter().chain(self.linked_results.iter().copied()) {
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

#[derive(Default)]
pub(super) struct LockInputs {
    pub missing_projects: BTreeSet<ProjectName>,
    pub project_ids: BTreeSet<i64>,
    pub package_ids: BTreeSet<i64>,
    pub exclusive_project: bool,
}

impl Selection {
    fn for_project_link(&self) -> Self {
        Self {
            source_chain: false,
            ..self.clone()
        }
    }
}

impl PackageInput {
    async fn link(
        &self,
        state: &SrcstoreState,
        conn: &mut PgConnection,
        selection: &Selection,
        shard: Option<i64>,
    ) -> Result<Option<Visit>, ApiError> {
        let (Some(id), Some(revision)) = (self.snapshot.id, &self.snapshot.revision) else {
            return Ok(None);
        };
        let entries = read_tree(conn, id, &revision.digest).await?;
        if let Some(inner) = marker(&entries, PseudoEntry::Link)
            && let Some(local) = marker(&entries, PseudoEntry::Local)
        {
            let local = read_tree(conn, id, &local.clone().into()).await?;
            return link_visit(state, &self.project, selection, &local, Some(inner), shard).await;
        }
        link_visit(state, &self.project, selection, &entries, None, shard).await
    }
}

impl PackageSnapshot {
    async fn read(
        conn: &mut PgConnection,
        project_id: Option<i64>,
        package: &PackageName,
        target: &TargetRef,
    ) -> Result<Self, ApiError> {
        let id = if let Some(project_id) = project_id {
            PgPackages
                .get_by_name(conn, project_id, package)
                .await
                .map_err(database_error)?
                .map(|package| package.id)
        } else {
            None
        };
        let revision = match (id, target) {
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
        Ok(Self { id, revision })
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

async fn link_visit(
    state: &SrcstoreState,
    project: &ProjectName,
    selection: &Selection,
    entries: &[TreeEntry],
    pinned: Option<&obsr_model::types::Md5>,
    shard: Option<i64>,
) -> Result<Option<Visit>, ApiError> {
    let Some(link) = find(entries, "_link") else {
        return Ok(None);
    };
    let limit = crate::link::patch::MAX_BYTES as u64;
    let bytes = if let Some(shard) = shard.filter(|shard| *shard != state.shard().id.0) {
        let blob = Blob::from_entry(link).ok_or_else(|| invalid_plan("invalid link tree"))?;
        blob::read(
            state,
            Location::project(project, &selection.package, shard),
            blob,
            limit,
        )
        .await?
    } else {
        read_plan_blob(state, &selection.package, link, limit).await?
    };
    // Broken links remain check-in-able. Link expansion reports their diagnostic.
    let Some(link) = bytes.and_then(|bytes| spec::parse(&bytes).ok()) else {
        return Ok(None);
    };
    let target = match pinned {
        Some(digest) => TargetRef::Tree(digest.clone().into()),
        None => {
            let Ok(target) =
                TargetRef::parse(link.rev.as_ref().map_or("latest", |rev| rev.as_str()))
            else {
                return Ok(None);
            };
            target
        }
    };
    Ok(Some(Visit {
        project: link.project.unwrap_or_else(|| project.clone()),
        selection: Some(Selection {
            package: link.package.map_or_else(
                || selection.package.clone(),
                |name| PackageName::try_from(name.as_str()).expect("validated link target"),
            ),
            target,
            source_chain: selection.source_chain,
        }),
    }))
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
