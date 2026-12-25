use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use axum::http::StatusCode;
use obsr_db::source::meta::FlagSpec;
use obsr_db::source::packages::{Package, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, Project, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_db::source::services::{self, RunSelector, RunState, ServiceRun};
use obsr_model::service::{ServiceMark, ServiceRunId};
use obsr_model::types::{FileName, FlagKind, PackageName, ProjectName, Rev, Sha256, SrcMd5};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{ReadObservation, ReadSelection};
use obsr_storage_client::v1::{LinkHop, ServiceTarget};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::PgConnection;

use super::SrcstoreState;
use super::expand::{self, Origin, blob, resolve};
use super::routes::lower_hex;
use crate::manifest::tree_digest;

/// The starting point for freezing a package's original input tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum Selection {
    Latest,
    Upload,
    Number(Rev),
    Tree(SrcMd5),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum View {
    Raw,
    Expanded,
    LinkTarget,
}

/// Resolving an absent package still produces guards for its lookup precedence.
pub(super) struct Lookup {
    pub(super) snapshot: Option<Snapshot>,
    pub(super) guards: Guards,
}

/// A selected manifest with an exact physical source for each content address.
pub(super) struct Snapshot<L = PhysicalLocation> {
    pub(super) project: ProjectName,
    pub(super) package: PackageName,
    pub(super) project_id: i64,
    pub(super) package_id: i64,
    pub(super) shard: i64,
    pub(super) rev: Option<Rev>,
    pub(super) is_upload: bool,
    pub(super) head: Option<Rev>,
    pub(super) srcmd5: SrcMd5,
    pub(super) xsrcmd5: SrcMd5,
    pub(super) link_target: Option<LinkHop>,
    pub(super) floating_link_base: Option<FloatingLinkBase>,
    pub(super) entries: Vec<TreeEntry>,
    location: L,
    pub(super) hops: Vec<LinkHop>,
    pub(super) has_service: bool,
}

/// Declared target of a link with no `rev`, together with its exact expanded input tree.
pub(super) struct FloatingLinkBase {
    pub(super) project: ProjectName,
    pub(super) package: PackageName,
    pub(super) digest: SrcMd5,
}

pub(super) struct PhysicalLocation {
    project: ProjectName,
    package: PackageName,
    shard: i64,
}

impl PhysicalLocation {
    fn from_node(node: resolve::Node) -> Self {
        Self {
            project: node.project,
            package: node.package,
            shard: node.shard,
        }
    }

    fn as_blob(&self) -> blob::Location<'_> {
        blob::Location::project(&self.project, &self.package, self.shard)
    }
}

pub(super) enum BlobSource {
    Physical(PhysicalLocation),
    Ephemeral(BTreeMap<FileName, Origin>),
}

pub(super) type ReadSnapshot = Snapshot<BlobSource>;

impl ReadSnapshot {
    pub(super) async fn read_blob(
        &self,
        state: &SrcstoreState,
        entry: &TreeEntry,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        let TreeEntry::File { name, .. } = entry else {
            return Err(expand::corrupt_tree("expected a source file"));
        };
        let location = match &self.location {
            BlobSource::Physical(location) => location.as_blob(),
            BlobSource::Ephemeral(origins) => match origins.get(name) {
                Some(Origin::Stored {
                    project,
                    package,
                    shard,
                }) => blob::Location::project(project, package, *shard),
                Some(Origin::Generated(bytes)) => {
                    return Ok((bytes.len() <= limit).then(|| bytes.to_vec()));
                }
                None => return Err(expand::corrupt_tree("expanded source file has no origin")),
            },
        };
        read_blob(state, location, entry, limit).await
    }
}

impl Snapshot {
    pub(super) async fn read_blob(
        &self,
        state: &SrcstoreState,
        entry: &TreeEntry,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        read_blob(state, self.location.as_blob(), entry, limit).await
    }

    pub(super) async fn stage_entries(
        &self,
        state: &SrcstoreState,
        target_package: &PackageName,
        entries: &[TreeEntry],
    ) -> Result<(), ApiError> {
        let destination = blob::Location::local(state, target_package);
        for entry in entries {
            if let Some(blob) = blob::Blob::from_entry(entry) {
                blob::stage(state, self.location.as_blob(), destination, blob).await?;
            }
        }
        Ok(())
    }
}

async fn read_blob(
    state: &SrcstoreState,
    location: blob::Location<'_>,
    entry: &TreeEntry,
    limit: usize,
) -> Result<Option<Vec<u8>>, ApiError> {
    let blob = blob::Blob::from_entry(entry)
        .ok_or_else(|| expand::corrupt_tree("expected a source file"))?;
    blob::read(state, location, blob, limit as u64).await
}

pub(super) trait Materialize {
    type Location: From<PhysicalLocation>;

    fn is_pure(&self) -> bool;

    async fn materialize(
        self,
        state: &SrcstoreState,
        chain: resolve::Chain,
    ) -> Result<(SrcMd5, Self::Location, Vec<TreeEntry>), ApiError>;
}

struct Persist;

impl Materialize for Persist {
    type Location = PhysicalLocation;

    fn is_pure(&self) -> bool {
        false
    }

    async fn materialize(
        self,
        state: &SrcstoreState,
        chain: resolve::Chain,
    ) -> Result<(SrcMd5, Self::Location, Vec<TreeEntry>), ApiError> {
        let (digest, node, entries) = expand::materialize(state, chain).await?;
        Ok((
            digest,
            PhysicalLocation::from_node(node),
            entries.map_err(|_| snapshot_link_error())?,
        ))
    }
}

impl From<PhysicalLocation> for BlobSource {
    fn from(location: PhysicalLocation) -> Self {
        Self::Physical(location)
    }
}

/// Diff snapshots cannot be passed to staging, regardless of how they were obtained.
#[derive(Clone, Copy, Default)]
pub(super) enum DiffMode {
    #[default]
    Persist,
    Pure,
}

impl Materialize for DiffMode {
    type Location = BlobSource;

    fn is_pure(&self) -> bool {
        matches!(self, Self::Pure)
    }

    async fn materialize(
        self,
        state: &SrcstoreState,
        chain: resolve::Chain,
    ) -> Result<(SrcMd5, Self::Location, Vec<TreeEntry>), ApiError> {
        match self {
            Self::Persist => {
                let (digest, location, entries) = Persist.materialize(state, chain).await?;
                Ok((digest, location.into(), entries))
            }
            Self::Pure => {
                let (digest, _, expansion) = expand::materialize_pure(state, chain).await?;
                let (entries, origins) = expansion.map_err(|_| snapshot_link_error())?;
                Ok((digest, BlobSource::Ephemeral(origins), entries))
            }
        }
    }
}

pub(super) async fn read(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    selection: Selection,
    view: View,
    linkrev: Option<&str>,
) -> Result<Lookup, ApiError> {
    let mut guards = Guards::default();
    let snapshot = read_guarded(
        state,
        project,
        package,
        selection,
        view,
        linkrev,
        &mut guards,
    )
    .await?;
    Ok(Lookup { snapshot, guards })
}

/// Keeps each lookup available to the authorization caller even if resolution stops early.
pub(super) async fn read_guarded(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    selection: Selection,
    view: View,
    linkrev: Option<&str>,
    guards: &mut Guards,
) -> Result<Option<Snapshot>, ApiError> {
    read_snapshot(
        state, project, package, selection, view, linkrev, guards, Persist,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "source selection and authorization context"
)]
pub(super) async fn read_snapshot<M: Materialize>(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    selection: Selection,
    view: View,
    linkrev: Option<&str>,
    guards: &mut Guards,
    mode: M,
) -> Result<Option<Snapshot<M::Location>>, ApiError> {
    resolve::validate_linkrev(linkrev)?;
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let Some(rows) = lookup_package(&mut conn, project, package, guards).await? else {
        return Ok(None);
    };
    let Some(node) = resolve::selected_node(&mut conn, &rows, &selection, guards, false).await?
    else {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "revision_not_found",
            "source revision not found",
        ));
    };
    drop(conn);
    let project = node.project.clone();
    let package = node.package.clone();
    let project_id = rows.project.id;
    let package_id = rows.package.id;
    let shard = node.shard;
    let mut rev = node.rev;
    let is_upload = node.is_upload;
    let head = node.head;
    let mut srcmd5 = node.srcmd5.clone();
    let mut link_target = None;
    let mut hops = Vec::new();
    let mut has_service = false;
    let mut floating_link_base = None;
    let (xsrcmd5, location, mut entries) = if view == View::Raw {
        let location = PhysicalLocation {
            project: node.project,
            package: node.package,
            shard,
        };
        (node.srcmd5, location.into(), node.entries)
    } else {
        let resolved = if mode.is_pure() {
            resolve::snapshot_chain_pure(state, node, linkrev, None, guards).await?
        } else {
            resolve::snapshot_chain(state, node, linkrev, guards).await?
        };
        if let Some((original_rev, original_srcmd5)) = resolved.source {
            rev = original_rev;
            srcmd5 = original_srcmd5;
        }
        let mut chain = match resolved.outcome {
            resolve::Outcome::Ready(chain) => chain,
            resolve::Outcome::LinkError(_) => return Err(snapshot_link_error()),
            resolve::Outcome::ServiceBlocked(_) => return Err(source_service_unavailable()),
        };
        hops = resolved.hops;
        has_service = resolved.service.is_some();
        link_target = hops.first().cloned();
        if view == View::LinkTarget {
            if chain.links.is_empty() {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "not_link",
                    "source is not a package link",
                ));
            }
            chain.links.remove(0);
        }
        let declared_target = chain
            .links
            .first()
            .filter(|_| view == View::Expanded && linkrev.is_some())
            .filter(|root| root.spec.rev.is_none())
            .map(|root| {
                let target_project = root.spec.project.as_ref().unwrap_or(&project).clone();
                let target_package = root.spec.package.as_ref().map_or_else(
                    || package.clone(),
                    |name| PackageName::try_from(name.as_str()).expect("link target was validated"),
                );
                (target_project, target_package)
            });
        let (digest, location, entries) = mode.materialize(state, chain).await?;
        if let Some((project, package)) = declared_target
            && let Some(md5) = super::plan::marker(&entries, PseudoEntry::Link)
        {
            floating_link_base = Some(FloatingLinkBase {
                project,
                package,
                digest: md5.clone().into(),
            });
        }
        (digest, location, entries)
    };
    entries.retain(|entry| matches!(entry, TreeEntry::File { .. }));
    let snapshot = Snapshot {
        project,
        package,
        project_id,
        package_id,
        shard,
        rev,
        is_upload,
        head,
        srcmd5,
        xsrcmd5,
        entries,
        link_target,
        floating_link_base,
        location,
        hops,
        has_service,
    };
    Ok(Some(snapshot))
}

fn link_error(error: String) -> ApiError {
    ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "link_error", error)
}

pub(super) fn snapshot_link_error() -> ApiError {
    link_error("source package link could not be expanded".to_owned())
}

pub(super) fn source_service_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "source_service_unavailable",
        "source service result is not ready",
    )
}

pub(in crate::srcstore) struct PackageRows {
    pub(in crate::srcstore) project: Project,
    pub(in crate::srcstore) package: Package,
    pub(in crate::srcstore) project_meta: ProjectMetaSpec,
    pub(in crate::srcstore) package_meta: PackageMetaSpec,
}

type ProjectInput = Option<(Project, ProjectMetaSpec)>;
type PackageInput = Option<(Package, PackageMetaSpec)>;

#[derive(Debug, Default)]
pub(super) struct Guards {
    projects: BTreeMap<ProjectName, ProjectInput>,
    packages: BTreeMap<(i64, PackageName), PackageInput>,
    revisions: Vec<(i64, Selection, RevisionInput)>,
    services: Vec<(i64, ServiceMark, ServiceInput)>,
    exact_trees: Vec<(i64, SrcMd5)>,
    missing_trees: Vec<(i64, SrcMd5)>,
    pub(super) access: Vec<ServiceTarget>,
}

#[derive(Default)]
struct InputHash(Hasher);

impl std::fmt::Write for InputHash {
    fn write_str(&mut self, part: &str) -> std::fmt::Result {
        self.0.update(part.as_bytes());
        Ok(())
    }
}

impl InputHash {
    fn finish(self) -> Sha256 {
        lower_hex(&self.0.finalize())
            .parse()
            .expect("32 digest bytes form SHA-256")
    }

    fn access_flags(&mut self, flags: &[FlagSpec]) {
        for flag in flags
            .iter()
            .filter(|flag| matches!(flag.kind, FlagKind::Access | FlagKind::SourceAccess))
        {
            write!(self, "{flag:?};").expect("writing to a digest cannot fail");
        }
    }
}

/// SQL selectors and the fingerprint of the source observations they produced.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct FrozenSource {
    pub(super) projects: Vec<ProjectName>,
    packages: Vec<(i64, PackageName)>,
    revisions: Vec<(i64, Selection)>,
    services: Vec<(i64, ServiceMark)>,
    exact_trees: Vec<(i64, SrcMd5)>,
    missing_trees: Vec<(i64, SrcMd5)>,
    access: Vec<ServiceTarget>,
    digest: Sha256,
}

impl FrozenSource {
    pub(super) fn packages(&self) -> impl Iterator<Item = &(i64, PackageName)> {
        self.packages.iter()
    }

    pub(super) async fn is_current(&self, conn: &mut PgConnection) -> Result<bool, ApiError> {
        let mut guards = Guards::default();
        for name in &self.projects {
            capture_project(conn, name, &mut guards).await?;
        }
        for (project, name) in &self.packages {
            guards.packages.insert(
                (*project, name.clone()),
                package_input(conn, *project, name).await?,
            );
        }
        for (package, selection) in &self.revisions {
            let revision = read_revision(conn, *package, selection).await?;
            guards
                .revisions
                .push((*package, selection.clone(), revision));
        }
        for (package, mark) in &self.services {
            let Some(run) = services::get(conn, RunSelector::Mark(*package, mark))
                .await
                .map_err(database_error)?
            else {
                return Ok(false);
            };
            guards.service(&run);
        }
        guards.exact_trees.clone_from(&self.exact_trees);
        for (package, digest) in &self.missing_trees {
            if PgSources
                .get_tree(conn, *package, digest)
                .await
                .map_err(database_error)?
                .is_some()
            {
                return Ok(false);
            }
        }
        guards.missing_trees.clone_from(&self.missing_trees);
        guards.access.clone_from(&self.access);
        Ok(guards.fingerprint()? == self.digest)
    }
}

impl Guards {
    pub(super) fn freeze(self) -> Result<FrozenSource, ApiError> {
        let digest = self.fingerprint()?;
        Ok(FrozenSource {
            projects: self.projects.into_keys().collect(),
            packages: self.packages.into_keys().collect(),
            revisions: self
                .revisions
                .into_iter()
                .map(|(id, selector, _)| (id, selector))
                .collect(),
            services: self
                .services
                .into_iter()
                .map(|(id, mark, _)| (id, mark))
                .collect(),
            exact_trees: self.exact_trees,
            missing_trees: self.missing_trees,
            access: self.access,
            digest,
        })
    }

    /// Projects the observations without exposing project or package metadata.
    pub(super) fn read_observations(&self, read: &mut Vec<ReadObservation>) {
        for target in &self.access {
            self.push_observation(read, &target.project, target.package.as_ref());
        }
        for (project, input) in &self.projects {
            if input.is_none()
                || !self
                    .access
                    .iter()
                    .any(|target| target.project == *project && target.package.is_none())
            {
                self.push_observation(read, project, None);
            }
        }
        for ((project_id, package), input) in &self.packages {
            let project = self
                .projects
                .iter()
                .find_map(|(name, input)| {
                    input
                        .as_ref()
                        .filter(|(row, _)| row.id == *project_id)
                        .map(|_| name)
                })
                .expect("package lookup observes its project");
            if input.is_none()
                || !self.access.iter().any(|target| {
                    target.project == *project && target.package.as_ref() == Some(package)
                })
            {
                self.push_observation(read, project, Some(package));
            }
        }
    }

    fn push_observation(
        &self,
        read: &mut Vec<ReadObservation>,
        name: &ProjectName,
        package: Option<&PackageName>,
    ) {
        let project = self.projects.get(name).and_then(Option::as_ref);
        let package_input = project.zip(package).and_then(|((row, _), name)| {
            self.packages
                .get(&(row.id, name.clone()))
                .and_then(Option::as_ref)
        });
        let package_id = package_input.map(|(row, _)| row.id);
        let mut selections = Vec::new();
        if let Some(id) = package_id {
            for (_, selector, input) in self
                .revisions
                .iter()
                .filter(|(package, _, _)| *package == id)
            {
                selections.push(ReadSelection {
                    selector: selector.label(),
                    rev: input.revision.as_ref().map(|row| row.rev),
                    srcmd5: input.srcmd5.clone(),
                    upload: input.upload.clone(),
                });
            }
            for (_, digest) in self
                .exact_trees
                .iter()
                .filter(|(package, _)| *package == id)
            {
                let found = !self
                    .missing_trees
                    .iter()
                    .any(|(package, missing)| *package == id && missing == digest);
                selections.push(ReadSelection {
                    selector: digest.to_string(),
                    rev: None,
                    srcmd5: found.then(|| digest.clone()),
                    upload: None,
                });
            }
            for (_, mark, input) in self
                .services
                .iter()
                .filter(|(package, _, _)| *package == id)
            {
                selections.push(ReadSelection {
                    selector: format!("service:{}:{:?}", mark.0, input.state),
                    rev: Some(input.rev),
                    srcmd5: Some(input.srcmd5.clone()),
                    upload: None,
                });
            }
        }
        let input = ReadObservation {
            project: name.clone(),
            package: package.cloned(),
            project_id: project.map(|(row, _)| row.id),
            package_id,
            shard: project.map(|(row, _)| row.src_shard_id),
            selections,
            metadata: super::collaboration::hash(format_args!("{project:?}{package_input:?}")),
        };
        if !read.contains(&input) {
            read.push(input);
        }
    }

    pub(in crate::srcstore) fn has_project(&self, name: &ProjectName) -> bool {
        self.project_identity(name).is_some()
    }

    pub(super) fn project_identity(&self, name: &ProjectName) -> Option<&Project> {
        self.projects
            .get(name)?
            .as_ref()
            .map(|(project, _)| project)
    }

    pub(super) fn project_meta(&self, name: &ProjectName) -> Option<&ProjectMetaSpec> {
        self.projects.get(name)?.as_ref().map(|(_, meta)| meta)
    }

    pub(in crate::srcstore) fn project_flags(
        &self,
        name: &ProjectName,
    ) -> &[obsr_db::source::meta::FlagSpec] {
        self.projects
            .get(name)
            .and_then(Option::as_ref)
            .map_or(&[], |(_, meta)| meta.children.flags.as_slice())
    }

    pub(super) fn project_ids(&self) -> impl Iterator<Item = i64> + '_ {
        self.projects
            .values()
            .filter_map(|p| p.as_ref().map(|(p, _)| p.id))
    }

    pub(super) fn package_ids(&self) -> impl Iterator<Item = i64> + '_ {
        self.packages
            .values()
            .filter_map(|p| p.as_ref().map(|(p, _)| p.id))
    }

    pub(super) fn missing_projects(&self) -> impl Iterator<Item = &ProjectName> + '_ {
        self.projects
            .iter()
            .filter_map(|(name, p)| p.is_none().then_some(name))
    }

    /// Fence the exact metadata consulted by the caller's read-authorization checks.
    pub(super) async fn observe_authorization(
        &mut self,
        conn: &mut PgConnection,
        targets: &[ServiceTarget],
    ) -> Result<(), ApiError> {
        for target in targets {
            capture_project(conn, &target.project, self).await?;
            if let (Some((project, _)), Some(name)) =
                (&self.projects[&target.project], &target.package)
                && let std::collections::btree_map::Entry::Vacant(slot) =
                    self.packages.entry((project.id, name.clone()))
            {
                slot.insert(package_input(conn, project.id, name).await?);
            }
        }
        Ok(())
    }

    pub(super) fn fingerprint(&self) -> Result<Sha256, ApiError> {
        // These ordered inputs contain both successful identities and negative lookups.
        // Write directly to the digest rather than building a second copy of the metadata.
        let mut hash = InputHash::default();
        write!(&mut hash, "{self:?}").expect("writing to a digest cannot fail");
        Ok(hash.finish())
    }

    /// Bind visibility observations without binding mutable source selectors. The
    /// caller still authorizes its current subject separately on every request.
    pub(super) fn expansion_authorization(&self) -> Sha256 {
        let mut hash = InputHash::default();
        for (name, input) in &self.projects {
            let id = input.as_ref().map(|(row, _)| row.id);
            write!(&mut hash, "project {name:?} {id:?};").expect("writing to a digest cannot fail");
            if let Some((_, meta)) = input {
                hash.access_flags(&meta.children.flags);
            }
        }
        for (name, input) in &self.packages {
            let id = input.as_ref().map(|(row, _)| row.id);
            write!(&mut hash, "package {name:?} {id:?};").expect("writing to a digest cannot fail");
            if let Some((_, meta)) = input {
                hash.access_flags(&meta.children.flags);
            }
        }
        hash.finish()
    }

    pub(super) async fn is_current(&self, conn: &mut PgConnection) -> Result<bool, ApiError> {
        for (name, previous) in &self.projects {
            if &project_input(conn, name).await? != previous {
                return Ok(false);
            }
        }
        for ((project, name), previous) in &self.packages {
            if &package_input(conn, *project, name).await? != previous {
                return Ok(false);
            }
        }
        for (package, selection, previous) in &self.revisions {
            if &read_revision(conn, *package, selection).await? != previous {
                return Ok(false);
            }
        }
        for (package, mark, previous) in &self.services {
            let run = services::get(conn, RunSelector::Mark(*package, mark))
                .await
                .map_err(database_error)?;
            if run.as_ref().map(ServiceInput::from).as_ref() != Some(previous) {
                return Ok(false);
            }
        }
        for (package, digest) in &self.missing_trees {
            if PgSources
                .get_tree(conn, *package, digest)
                .await
                .map_err(database_error)?
                .is_some()
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(in crate::srcstore) fn missing_tree(&mut self, package: i64, digest: &SrcMd5) {
        self.missing_trees.push((package, digest.clone()));
    }

    pub(in crate::srcstore) fn exact_tree(&mut self, package: i64, digest: &SrcMd5) {
        self.exact_trees.push((package, digest.clone()));
    }

    pub(in crate::srcstore) fn service(&mut self, run: &ServiceRun) {
        self.services
            .push((run.package_id, run.mark.clone(), ServiceInput::from(run)));
    }

    pub(in crate::srcstore) fn revision(
        &mut self,
        package: i64,
        selection: &Selection,
        previous: &RevisionInput,
    ) {
        let selector = if let Selection::Tree(digest) = selection {
            self.exact_trees.push((package, digest.clone()));
            let Some(revision) = &previous.revision else {
                // Trees are immutable, and package incarnations are checked separately.
                return;
            };
            Selection::Number(revision.rev)
        } else {
            selection.clone()
        };
        let input = if matches!(selection, Selection::Tree(_)) {
            RevisionInput {
                srcmd5: Some(
                    previous
                        .revision
                        .as_ref()
                        .expect("matched revision exists")
                        .srcmd5
                        .clone(),
                ),
                revision: previous.revision.clone(),
                upload: None,
            }
        } else {
            previous.clone()
        };
        self.revisions.push((package, selector, input));
    }

    fn add_access(&mut self, project: &ProjectName, package: Option<&PackageName>) {
        let target = ServiceTarget {
            project: project.clone(),
            package: package.cloned(),
        };
        if !self.access.contains(&target) {
            self.access.push(target);
        }
    }
}

impl Selection {
    pub(super) fn label(&self) -> String {
        match self {
            Self::Latest => "latest".to_owned(),
            Self::Upload => "upload".to_owned(),
            Self::Number(rev) => rev.to_string(),
            Self::Tree(digest) => digest.to_string(),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ServiceInput {
    id: ServiceRunId,
    state: RunState,
    rev: Rev,
    srcmd5: SrcMd5,
    plan: Sha256,
}

impl From<&ServiceRun> for ServiceInput {
    fn from(run: &ServiceRun) -> Self {
        Self {
            id: run.id,
            state: run.state,
            rev: run.rev,
            srcmd5: run.srcmd5.clone(),
            plan: run.plan_digest.clone(),
        }
    }
}

async fn project_input(
    conn: &mut PgConnection,
    name: &ProjectName,
) -> Result<ProjectInput, ApiError> {
    let project = PgProjects
        .get_by_name(conn, name)
        .await
        .map_err(database_error)?;
    let Some(project) = project else {
        return Ok(None);
    };
    let meta = PgProjects
        .load_meta(conn, project.id)
        .await
        .map_err(database_error)?;
    Ok(Some((project, meta)))
}

async fn package_input(
    conn: &mut PgConnection,
    project: i64,
    name: &PackageName,
) -> Result<PackageInput, ApiError> {
    let package = PgPackages
        .get_by_name(conn, project, name)
        .await
        .map_err(database_error)?;
    let Some(package) = package else {
        return Ok(None);
    };
    let meta = PgPackages
        .load_meta(conn, package.id)
        .await
        .map_err(database_error)?;
    Ok(Some((package, meta)))
}

pub(super) async fn lookup_project(
    conn: &mut PgConnection,
    name: &ProjectName,
    guards: &mut Guards,
) -> Result<Option<Project>, ApiError> {
    capture_project(conn, name, guards).await?;
    let project = guards.projects[name]
        .as_ref()
        .map(|(project, _)| project.clone());
    if project.is_some() {
        guards.add_access(name, None);
    }
    Ok(project)
}

async fn capture_project(
    conn: &mut PgConnection,
    name: &ProjectName,
    guards: &mut Guards,
) -> Result<(), ApiError> {
    if !guards.projects.contains_key(name) {
        guards
            .projects
            .insert(name.clone(), project_input(conn, name).await?);
    }
    Ok(())
}

/// Observe a physical aggregate input without applying project link inheritance.
pub(super) async fn lookup_package_exact(
    conn: &mut PgConnection,
    project: &ProjectName,
    package: &PackageName,
    guards: &mut Guards,
) -> Result<Option<i64>, ApiError> {
    let Some(project) = lookup_project(conn, project, guards).await? else {
        return Ok(None);
    };
    let key = (project.id, package.clone());
    if let std::collections::btree_map::Entry::Vacant(slot) = guards.packages.entry(key.clone()) {
        slot.insert(package_input(conn, project.id, package).await?);
    }
    let package_id = guards.packages[&key].as_ref().map(|(row, _)| row.id);
    if package_id.is_some() {
        guards.add_access(&project.name, Some(package));
    }
    Ok(package_id)
}

pub(in crate::srcstore) async fn lookup_package(
    conn: &mut PgConnection,
    project: &ProjectName,
    package: &PackageName,
    guards: &mut Guards,
) -> Result<Option<PackageRows>, ApiError> {
    lookup_package_until(conn, project, package, guards, |_| false).await
}

pub(in crate::srcstore) async fn lookup_package_until(
    conn: &mut PgConnection,
    project: &ProjectName,
    package: &PackageName,
    guards: &mut Guards,
    mut stop: impl FnMut(&ProjectName) -> bool,
) -> Result<Option<PackageRows>, ApiError> {
    let mut seen = HashSet::new();
    let mut pending = vec![project.clone()];
    while let Some(project_name) = pending.pop() {
        if !seen.insert(project_name.clone()) {
            continue;
        }
        if seen.len() > 128 {
            return Err(link_error(
                "project link search exceeds its limit".to_owned(),
            ));
        }
        capture_project(conn, &project_name, guards).await?;
        if stop(&project_name) {
            return Ok(None);
        }
        let Some((project, _)) = &guards.projects[&project_name] else {
            continue;
        };
        let project_id = project.id;
        guards.add_access(&project_name, None);
        let key = (project_id, package.clone());
        if !guards.packages.contains_key(&key) {
            let input = package_input(conn, project_id, package).await?;
            guards.packages.insert(key.clone(), input);
        }
        let (project, project_meta) = guards.projects[&project_name]
            .as_ref()
            .expect("observed live project");
        if let Some((package, package_meta)) = guards.packages[&key].as_ref().cloned() {
            let rows = PackageRows {
                project: project.clone(),
                package,
                project_meta: project_meta.clone(),
                package_meta,
            };
            guards.add_access(&project_name, Some(&rows.package.name));
            return Ok(Some(rows));
        }
        pending.extend(
            project_meta
                .links
                .iter()
                .rev()
                .map(|link| link.project.clone()),
        );
    }
    Ok(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::srcstore) struct RevisionInput {
    pub(in crate::srcstore) srcmd5: Option<SrcMd5>,
    pub(in crate::srcstore) revision: Option<SourceRevision>,
    pub(in crate::srcstore) upload: Option<SrcMd5>,
}

pub(in crate::srcstore) async fn read_revision(
    conn: &mut PgConnection,
    package: i64,
    selection: &Selection,
) -> Result<RevisionInput, ApiError> {
    let upload = if matches!(selection, Selection::Upload) {
        PgSources
            .get_upload(conn, package)
            .await
            .map_err(database_error)?
    } else {
        None
    };
    let selector = match selection {
        Selection::Number(rev) if rev.get() == 0 => None,
        Selection::Number(rev) => Some(RevisionSelector::Number(*rev)),
        Selection::Tree(digest) => Some(RevisionSelector::SrcMd5(digest)),
        _ => Some(RevisionSelector::Latest),
    };
    let revision = match selector {
        Some(selector) => PgSources
            .get_revision(conn, package, selector)
            .await
            .map_err(database_error)?,
        None => None,
    };
    let srcmd5 = match selection {
        Selection::Tree(digest) => Some(digest.clone()),
        Selection::Upload if upload.is_some() => upload.clone(),
        Selection::Number(rev) if rev.get() == 0 => Some(tree_digest(&[])),
        Selection::Number(_) => revision.as_ref().map(|r| r.srcmd5.clone()),
        _ => Some(
            revision
                .as_ref()
                .map_or_else(|| tree_digest(&[]), |r| r.srcmd5.clone()),
        ),
    };
    Ok(RevisionInput {
        srcmd5,
        revision,
        upload,
    })
}

fn database_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "read source collaboration snapshot");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "source_database_error",
        "could not read source metadata",
    )
}
