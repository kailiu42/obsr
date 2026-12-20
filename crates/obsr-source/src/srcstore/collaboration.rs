//! Preview, prepare and atomically register a source copy or branch.

use std::collections::BTreeSet;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use md5::Digest as _;
use obsr_db::events::{self, NewEvent};
use obsr_db::source::meta_revisions::{
    MetaOwner, MetaRevisionRepository, NewMetaRevision, PgMetaRevisions,
};
use obsr_db::source::packages::{Package, PackageMetaSpec, PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, Project, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, RevisionSelector, SourceRepository, SourceRevision, TreeEntry,
};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShardRepository};
use obsr_model::events::{
    EventPayload, ProjectChange, ProjectChangedV1, SourceChange, SourceChangedV1,
};
use obsr_model::types::{FileName, PackageName, Rev, RevSpec, Sha256, SrcMd5};
use obsr_model::xml::Link;
use obsr_model::xml::link::{LinkPatch, LinkPatches, MissingOk, NamedPatch};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{
    AggregateCandidate, CommandFailure, GuardedMutation, Mutation, MutationAuthorization,
    MutationDiscovery, MutationPreview, MutationResult, MutationTarget, Observed, PreparedMutation,
    ReadObservation, RenderedMetadata, SourceMutation, SourcePackage,
};
use serde::de::DeserializeOwned;
use sqlx::{PgConnection, PgPool, PgTransaction};

use super::branch::{self, BranchPlan};
use super::plan::{LockInputs, Scan};
use super::snapshot::{self, Guards, Lookup, Selection, View};
use super::state::{database_error, not_found};
use super::{SrcstoreState, commit, multibuild, routes};

pub(super) async fn command(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    Path(action): Path<String>,
    body: Result<Json<serde_json::Value>, JsonRejection>,
) -> Result<Response, ApiError> {
    fn decode<T: DeserializeOwned>(value: serde_json::Value) -> Result<T, ApiError> {
        serde_json::from_value(value)
            .map_err(|_| bad("invalid_command", "invalid source collaboration options"))
    }

    let Json(body) = body.map_err(|_| {
        bad(
            "invalid_command",
            "invalid source collaboration request body",
        )
    })?;
    Ok(match action.as_str() {
        "preview" => {
            let request = decode(body)?;
            let mut discovery = Discovery {
                capture: true,
                ..Discovery::default()
            };
            let outcome = Draft::read(&state, &request, &mut discovery)
                .await
                .and_then(|draft| draft.preview(&request));
            Json(MutationDiscovery {
                failed_target: outcome.is_err().then_some(discovery.target).flatten(),
                preview: Observed {
                    read: discovery.read,
                    outcome: outcome.map_err(command_failure),
                },
            })
            .into_response()
        }
        "prepare" | "apply" => {
            let GuardedMutation {
                request,
                preview,
                apply,
            } = decode(body)?;
            if (action == "apply") != apply.is_some() {
                return Err(bad(
                    "invalid_command",
                    "incorrect source collaboration phase",
                ));
            }
            if let Some((approved, xml)) = apply {
                // Preparation on apply is a recheck, not another authorization phase.
                let staged = stage_mutation(&state, request, &preview)
                    .await
                    .map_err(|_| conflict())?;
                let mut tx = state.db().pool().begin().await.map_err(database_error)?;
                let revision = staged.register(&mut tx, &approved, xml).await?;
                tx.commit().await.map_err(database_error)?;
                Json(revision).into_response()
            } else {
                let mut read = Vec::new();
                let observed = match stage_observed(&state, request, &preview, &mut read).await {
                    Ok(staged) => {
                        let PreparedMutation {
                            authorization,
                            read,
                        } = staged.authorization;
                        Observed {
                            read,
                            outcome: Ok(authorization),
                        }
                    }
                    Err(error) => Observed {
                        read,
                        outcome: Err(command_failure(error)),
                    },
                };
                Json(observed).into_response()
            }
        }
        _ => {
            return Err(not_found(
                "invalid_command",
                "unknown collaboration command",
            ));
        }
    })
}

/// Resolves the real source and destination preconditions before authorizing a mutation.
///
/// # Errors
/// Returns a source selection, metadata or storage error.
pub async fn preview_mutation(
    state: &SrcstoreState,
    request: &SourceMutation,
) -> Result<MutationPreview, ApiError> {
    Draft::read(state, request, &mut Discovery::default())
        .await?
        .preview(request)
}

/// Stages source blobs on the destination shard without publishing any target state.
///
/// The trusted caller authorizes the preview before staging. Perform this work
/// before beginning the transaction that will publish the result.
///
/// # Errors
/// Returns a conflict if the approved preview changed or the shard no longer owns
/// the target, or a verification or storage error if staging fails.
pub async fn stage_mutation(
    state: &SrcstoreState,
    request: SourceMutation,
    approved_preview: &Sha256,
) -> Result<StagedMutation, ApiError> {
    stage_observed(state, request, approved_preview, &mut Vec::new()).await
}

async fn stage_observed(
    state: &SrcstoreState,
    request: SourceMutation,
    approved_preview: &Sha256,
    read: &mut Vec<ReadObservation>,
) -> Result<StagedMutation, ApiError> {
    let draft = Draft::read(state, &request, &mut Discovery::default())
        .await
        .map_err(|_| conflict())?;
    let current = draft.preview(&request)?;
    if &current.fingerprint != approved_preview || state.shard().id.0 != current.target_shard {
        return Err(conflict());
    }
    let (commit, authorization) = draft.prepare(state, &request, &current, read).await?;
    Ok(StagedMutation {
        state: state.clone(),
        request,
        draft,
        commit,
        authorization: PreparedMutation {
            authorization,
            read: std::mem::take(read),
        },
        metadata: current.metadata,
    })
}

/// A staged source mutation whose immutable blobs are ready for transactional registration.
pub struct StagedMutation {
    state: SrcstoreState,
    request: SourceMutation,
    draft: Draft,
    commit: commit::CollaborationCommit,
    authorization: PreparedMutation,
    metadata: Sha256,
}

impl std::fmt::Debug for StagedMutation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedMutation")
            .field("target", &self.draft.target.name)
            .field("fingerprint", &self.authorization.authorization.fingerprint)
            .finish_non_exhaustive()
    }
}

impl StagedMutation {
    /// Returns the aggregate and read dependencies still requiring authorization.
    #[must_use]
    pub fn authorization(&self) -> &PreparedMutation {
        &self.authorization
    }

    /// Registers the authorized source in a caller-owned transaction on the storage database.
    ///
    /// Call before taking locks that would invert the name/project/package lock order.
    /// The caller commits this together with its other writes, or rolls back all of them.
    /// This method performs no blob I/O.
    ///
    /// # Errors
    /// Returns a conflict for stale approval or dependencies, or a metadata/database
    /// error during registration. The caller must roll back the transaction on error.
    pub async fn register(
        self,
        tx: &mut PgTransaction<'_>,
        approved: &Sha256,
        xml: RenderedMetadata,
    ) -> Result<MutationResult, ApiError> {
        let authorization = self.authorization.authorization;
        if approved != &authorization.fingerprint || xml.fingerprint != self.metadata {
            return Err(conflict());
        }
        self.draft
            .register(
                tx,
                &self.state,
                &self.request,
                self.commit,
                &authorization.project_meta,
                xml,
            )
            .await
    }
}

/// Read-only normalized metadata plan. The writer re-derives and checks its fingerprint.
#[derive(Debug)]
pub struct MetadataPlan {
    update_project: bool,
    pub package: Option<PackageMetaSpec>,
    /// Exact normalized policy at the destination, including unmodified metadata.
    pub final_project: ProjectMetaSpec,
    pub fingerprint: Sha256,
}

impl MetadataPlan {
    /// Returns the project metadata to render when it will be written by the mutation.
    #[must_use]
    pub fn project_update(&self) -> Option<&ProjectMetaSpec> {
        self.update_project.then_some(&self.final_project)
    }

    /// Binds the rendered or retained project policy to the storage candidate.
    #[must_use]
    pub fn project_meta_digest(&self) -> Sha256 {
        project_meta_digest(&self.final_project)
    }
}

fn project_meta_digest(meta: &ProjectMetaSpec) -> Sha256 {
    hash(format_args!("target-project-meta-v1:{meta:?}"))
}

/// Reconstructs metadata to render through the facade's canonical renderer.
///
/// # Errors
/// Returns a conflict if any observed input changed since the authorization preview.
pub async fn metadata_plan(
    pool: &PgPool,
    request: &SourceMutation,
    preview: &MutationPreview,
) -> Result<MetadataPlan, ApiError> {
    let mut tx = pool.begin().await.map_err(database_error)?;
    let target = Destination::load(&mut tx, &preview.target).await?;
    let metadata = Metadata::load(&mut tx, request, &target, &preview.source).await?;
    let fingerprint = metadata.fingerprint();
    if fingerprint != preview.metadata {
        return Err(conflict());
    }
    let (project, package) = metadata.into_changes();
    let update_project = project.is_some();
    let final_project = project.or(target.project_meta).ok_or_else(conflict)?;
    Ok(MetadataPlan {
        update_project,
        package,
        final_project,
        fingerprint,
    })
}

#[derive(Debug)]
enum Metadata {
    Copy {
        fingerprint: Sha256,
        package: Option<Box<PackageMetaSpec>>,
    },
    Branch(Box<BranchPlan>),
}

impl Metadata {
    async fn load(
        tx: &mut PgTransaction<'_>,
        request: &SourceMutation,
        target: &Destination,
        source: &SourcePackage,
    ) -> Result<Self, ApiError> {
        match &request.operation {
            Mutation::Copy(_) => {
                let project = PgProjects
                    .get_by_name(tx, &source.project)
                    .await
                    .map_err(database_error)?
                    .ok_or_else(source_missing)?;
                let package = PgPackages
                    .get_by_name(tx, project.id, &source.package)
                    .await
                    .map_err(database_error)?
                    .ok_or_else(source_missing)?;
                let meta = PgPackages
                    .load_meta(tx, package.id)
                    .await
                    .map_err(database_error)?;
                let create = target.package.is_none().then(|| {
                    let mut fields = meta.fields.clone();
                    fields.devel_package = None;
                    Box::new(PackageMetaSpec {
                        fields,
                        ..PackageMetaSpec::default()
                    })
                });
                Ok(Self::Copy {
                    fingerprint: hash(format_args!("{project:?}{package:?}{meta:?}{target:?}")),
                    package: create,
                })
            }
            Mutation::Branch(options) => Ok(Self::Branch(Box::new(
                branch::select(tx, options, &request.user).await?,
            ))),
        }
    }

    fn fingerprint(&self) -> Sha256 {
        match self {
            Self::Copy { fingerprint, .. } => fingerprint.clone(),
            Self::Branch(plan) => plan.digest(),
        }
    }

    fn final_project<'a>(
        &'a self,
        target: &'a Destination,
    ) -> Result<&'a ProjectMetaSpec, ApiError> {
        let change = match self {
            Self::Copy { .. } => None,
            Self::Branch(plan) => plan.project_meta.as_ref(),
        };
        change.or(target.project_meta.as_ref()).ok_or_else(conflict)
    }

    fn into_changes(self) -> (Option<ProjectMetaSpec>, Option<PackageMetaSpec>) {
        match self {
            Self::Copy { package, .. } => (None, package.map(|spec| *spec)),
            Self::Branch(plan) => (plan.project_meta, plan.package_meta),
        }
    }

    fn lock_inputs(&self, inputs: &mut LockInputs) {
        if let Self::Branch(plan) = self {
            for project in &plan.projects {
                if let Some(row) = &project.row {
                    inputs.project_ids.insert(row.id);
                } else {
                    inputs.missing_projects.insert(project.name.clone());
                }
            }
            for package in &plan.packages {
                if let Some(row) = &package.row {
                    inputs.package_ids.insert(row.id);
                } else {
                    inputs.exclusive_project = true;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct Destination {
    name: SourcePackage,
    project: Option<Project>,
    package: Option<Package>,
    project_meta: Option<ProjectMetaSpec>,
    package_meta: Option<PackageMetaSpec>,
    head: Option<SourceRevision>,
    upload: Option<SrcMd5>,
    shard: i64,
}

impl Destination {
    async fn load(conn: &mut PgConnection, name: &SourcePackage) -> Result<Self, ApiError> {
        let project = PgProjects
            .get_by_name(conn, &name.project)
            .await
            .map_err(database_error)?;
        let (package, project_meta, shard) = if let Some(project) = &project {
            (
                PgPackages
                    .get_by_name(conn, project.id, &name.package)
                    .await
                    .map_err(database_error)?,
                Some(
                    PgProjects
                        .load_meta(conn, project.id)
                        .await
                        .map_err(database_error)?,
                ),
                project.src_shard_id,
            )
        } else {
            (
                None,
                None,
                PgStorageShards
                    .resolve(conn, ShardKind::Src, &name.project)
                    .await
                    .map_err(database_error)?,
            )
        };
        let (package_meta, head, upload) = if let Some(package) = &package {
            (
                Some(
                    PgPackages
                        .load_meta(conn, package.id)
                        .await
                        .map_err(database_error)?,
                ),
                PgSources
                    .get_revision(conn, package.id, RevisionSelector::Latest)
                    .await
                    .map_err(database_error)?,
                PgSources
                    .get_upload(conn, package.id)
                    .await
                    .map_err(database_error)?,
            )
        } else {
            (None, None, None)
        };
        Ok(Self {
            name: name.clone(),
            project,
            package,
            project_meta,
            package_meta,
            head,
            upload,
            shard,
        })
    }

    fn project_id(&self) -> Option<i64> {
        self.project.as_ref().map(|row| row.id)
    }

    fn package_id(&self) -> Option<i64> {
        self.package.as_ref().map(|row| row.id)
    }

    fn head(&self) -> Option<Rev> {
        self.head.as_ref().map(|row| row.rev)
    }

    fn fingerprint(&self) -> Sha256 {
        hash(format_args!(
            "{:?}{:?}{:?}{:?}{:?}{:?}{}",
            self.name,
            self.project,
            self.package,
            self.project_meta,
            self.package_meta,
            (&self.head, &self.upload),
            self.shard
        ))
    }
}

struct Draft {
    source: SourcePackage,
    target: Destination,
    meta: Metadata,
    content: Lookup,
    requested: Option<Lookup>,
    baseline: Option<Lookup>,
    baseline_raw: Option<Lookup>,
    extra: Option<Lookup>,
    link: LinkChange,
}

#[derive(Default)]
struct Discovery {
    capture: bool,
    read: Vec<ReadObservation>,
    target: Option<MutationTarget>,
}

impl Discovery {
    fn target(&mut self, target: &Destination, source: &SourcePackage, meta: Option<&Metadata>) {
        if !self.capture {
            return;
        }
        let dependency = self.read.iter().find(|input| {
            input.project == source.project && input.package.as_ref() == Some(&source.package)
        });
        self.target = Some(MutationTarget {
            source: source.clone(),
            source_project_id: dependency.and_then(|row| row.project_id),
            source_package_id: dependency.and_then(|row| row.package_id),
            target: target.name.clone(),
            project_id: target.project_id(),
            package_id: target.package_id(),
            head: target.head(),
            upload: target.upload.clone(),
            update_project_meta: matches!(meta, Some(Metadata::Branch(plan)) if plan.project_meta.is_some()),
            new_project_noaccess: matches!(meta, Some(Metadata::Branch(plan)) if plan.creates_protected_project()),
            fingerprint: target.fingerprint(),
        });
    }

    async fn snapshot(
        &mut self,
        state: &SrcstoreState,
        name: &SourcePackage,
        selection: Selection,
        view: View,
        linkrev: Option<&str>,
    ) -> Result<Lookup, ApiError> {
        let mut guards = Guards::default();
        let snapshot = snapshot::read_guarded(
            state,
            &name.project,
            &name.package,
            selection,
            view,
            linkrev,
            &mut guards,
        )
        .await;
        if self.capture {
            guards.read_observations(&mut self.read);
        }
        Ok(Lookup {
            snapshot: snapshot?,
            guards,
        })
    }

    fn bind_source(&mut self, from: usize) {
        let Some(target) = &mut self.target else {
            return;
        };
        if let Some(input) = self.read[from..]
            .iter()
            .find(|input| input.package_id.is_some())
        {
            target.source.project.clone_from(&input.project);
            target
                .source
                .package
                .clone_from(input.package.as_ref().expect("identified package"));
            target.source_project_id = input.project_id;
            target.source_package_id = input.package_id;
        } else if let Some(input) = self.read[from..]
            .iter()
            .find(|input| input.project == target.source.project && input.package.is_none())
        {
            target.source_project_id = input.project_id;
        }
    }

    async fn observe_failed_copy_source(&mut self, conn: &mut PgConnection, name: &SourcePackage) {
        if !self.capture {
            return;
        }
        let mut guards = Guards::default();
        let _ = snapshot::lookup_package(conn, &name.project, &name.package, &mut guards).await;
        let from = self.read.len();
        guards.read_observations(&mut self.read);
        self.bind_source(from);
    }
}

enum LinkChange {
    None,
    Keep,
    Branch {
        missingok: bool,
        pin_expansion: bool,
        link_target: SourcePackage,
    },
}

impl Draft {
    async fn read(
        state: &SrcstoreState,
        request: &SourceMutation,
        discovery: &mut Discovery,
    ) -> Result<Self, ApiError> {
        let mut tx = state.db().pool().begin().await.map_err(database_error)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        let (target, meta, logical, source_hint, mut selection, linkrev, view, link, overlay) =
            match &request.operation {
                Mutation::Copy(opts) => {
                    writable(&opts.target)?;
                    let target = Destination::load(&mut tx, &opts.target).await?;
                    discovery.target(&target, &opts.source, None);
                    if target.project.is_none() {
                        discovery
                            .observe_failed_copy_source(&mut tx, &opts.source)
                            .await;
                        return Err(not_found(
                            "project_not_found",
                            "copy target project does not exist",
                        ));
                    }
                    if opts.source == opts.target
                        && opts.orev.is_none()
                        && !opts.expand
                        && !opts.keeplink
                    {
                        discovery
                            .observe_failed_copy_source(&mut tx, &opts.source)
                            .await;
                        return Err(bad(
                            "missing_revision",
                            "same-package copy requires a revision or link expansion",
                        ));
                    }
                    let view = if opts.expand || opts.keeplink {
                        View::Expanded
                    } else {
                        View::Raw
                    };
                    (
                        target,
                        None,
                        opts.source.clone(),
                        None,
                        selector(opts.orev.as_ref(), Selection::Latest)?,
                        opts.olinkrev.as_ref().map(|rev| rev.as_str()),
                        view,
                        if opts.keeplink {
                            LinkChange::Keep
                        } else {
                            LinkChange::None
                        },
                        None,
                    )
                }
                Mutation::Branch(opts) => {
                    let mut resolution = branch::Discovery::default();
                    let plan = if discovery.capture {
                        branch::select_observed(
                            &mut tx,
                            opts,
                            &request.user,
                            &mut discovery.read,
                            &mut resolution,
                        )
                        .await
                    } else {
                        branch::select(&mut tx, opts, &request.user).await
                    };
                    let plan = match plan {
                        Ok(plan) => plan,
                        Err(error) => {
                            if let Some(name) = &resolution.target {
                                let target = Destination::load(&mut tx, name).await?;
                                discovery.target(
                                    &target,
                                    resolution.source.as_ref().unwrap_or(&opts.source),
                                    None,
                                );
                            }
                            return Err(error);
                        }
                    };
                    let target = Destination::load(&mut tx, &plan.target).await?;
                    let link = LinkChange::Branch {
                        missingok: plan.missingok,
                        pin_expansion: opts.linkrev.is_some(),
                        link_target: plan.source.clone(),
                    };
                    let overlay = if opts.rev.is_none() {
                        plan.copy_source.clone()
                    } else {
                        None
                    };
                    let logical = plan.source.clone();
                    let source_hint = plan.real_source.clone();
                    let meta = Metadata::Branch(Box::new(plan));
                    discovery.target(
                        &target,
                        source_hint.as_ref().unwrap_or(&logical),
                        Some(&meta),
                    );
                    writable(&target.name)?;
                    (
                        target,
                        Some(meta),
                        logical,
                        source_hint,
                        selector(opts.rev.as_ref(), Selection::Latest)?,
                        opts.linkrev.as_ref().map(|rev| rev.as_str()),
                        View::Expanded,
                        link,
                        overlay,
                    )
                }
            };
        // Snapshot expansion and inter-shard I/O never run inside the mutation transaction.
        tx.rollback().await.map_err(database_error)?;
        let mut requested = None;
        if let Mutation::Branch(options) = &request.operation
            && options.rev.is_some()
        {
            let pinned = discovery
                .snapshot(state, &options.source, selection, View::Raw, None)
                .await?;
            let original = pinned.snapshot.as_ref().ok_or_else(source_missing)?;
            selection = Selection::Tree(original.srcmd5.clone());
            requested = Some(pinned);
        }
        let source_observations = discovery.read.len();
        let content = discovery
            .snapshot(state, &logical, selection, view, linkrev)
            .await;
        discovery.bind_source(source_observations);
        let content = content?;
        let source = content.snapshot.as_ref().map_or_else(
            || logical.clone(),
            |tree| SourcePackage {
                project: tree.project.clone(),
                package: tree.package.clone(),
            },
        );
        if source_hint.is_some_and(|hint| hint != source) {
            return Err(conflict());
        }
        if content.snapshot.is_none()
            && !matches!(
                link,
                LinkChange::Branch {
                    missingok: true,
                    ..
                }
            )
        {
            return Err(source_missing());
        }
        if let Mutation::Copy(opts) = &request.operation
            && opts.target == source
            && content.snapshot.as_ref().is_some_and(|tree| {
                let current = tree.rev == target.head();
                current && (matches!(link, LinkChange::Keep) || tree.xsrcmd5 == tree.srcmd5)
            })
        {
            return Err(bad(
                "missing_revision",
                "same-package copy requires an older revision or link expansion",
            ));
        }
        let mut baseline_raw = None;
        let baseline = if matches!(link, LinkChange::Keep)
            && let Some(head) = &target.head
        {
            let raw = discovery
                .snapshot(
                    state,
                    &target.name,
                    Selection::Tree(head.srcmd5.clone()),
                    View::Raw,
                    None,
                )
                .await?;
            if raw
                .snapshot
                .as_ref()
                .is_some_and(|tree| tree.entries.iter().any(is_link))
            {
                baseline_raw = Some(raw);
                Some(
                    discovery
                        .snapshot(
                            state,
                            &target.name,
                            Selection::Tree(head.srcmd5.clone()),
                            View::LinkTarget,
                            None,
                        )
                        .await?,
                )
            } else {
                Some(raw)
            }
        } else {
            None
        };
        let extra = if let Some(overlay) = overlay {
            let tree = discovery
                .snapshot(state, &overlay, Selection::Latest, View::Expanded, None)
                .await?;
            if tree.snapshot.is_none() {
                return Err(source_missing());
            }
            Some(tree)
        } else {
            None
        };
        let meta = if let Some(meta) = meta {
            meta
        } else {
            let mut tx = state.db().pool().begin().await.map_err(database_error)?;
            Metadata::load(&mut tx, request, &target, &source).await?
        };
        Ok(Self {
            source,
            target,
            meta,
            content,
            requested,
            baseline,
            baseline_raw,
            extra,
            link,
        })
    }

    fn guards(&self) -> impl Iterator<Item = &Guards> {
        std::iter::once(&self.content.guards)
            .chain(self.requested.iter().map(|lookup| &lookup.guards))
            .chain(self.baseline.iter().map(|lookup| &lookup.guards))
            .chain(self.baseline_raw.iter().map(|lookup| &lookup.guards))
            .chain(self.extra.iter().map(|lookup| &lookup.guards))
    }

    fn preview(&self, request: &SourceMutation) -> Result<MutationPreview, ApiError> {
        let guards = self
            .guards()
            .map(Guards::fingerprint)
            .collect::<Result<Vec<_>, _>>()?;
        let target = self.target.fingerprint();
        let metadata = self.meta.fingerprint();
        let project = self.content.guards.project_identity(&self.source.project);
        Ok(MutationPreview {
            fingerprint: hash(format_args!(
                "{target}{metadata}{guards:?}{:?}{request:?}",
                self.source
            )),
            metadata,
            target_shard: self.target.shard,
            source: self.source.clone(),
            source_project_id: project.map(|row| row.id),
            source_package_id: self.content.snapshot.as_ref().map(|tree| tree.package_id),
            source_shard: self
                .content
                .snapshot
                .as_ref()
                .map(|tree| tree.shard)
                .or_else(|| project.map(|row| row.src_shard_id)),
            target: self.target.name.clone(),
            project_id: self.target.project_id(),
            package_id: self.target.package_id(),
            head: self.target.head(),
            upload: self.target.upload.clone(),
            update_project_meta: matches!(&self.meta, Metadata::Branch(plan) if plan.project_meta.is_some()),
            new_project_noaccess: matches!(&self.meta, Metadata::Branch(plan) if plan.creates_protected_project()),
        })
    }

    async fn prepare(
        &self,
        state: &SrcstoreState,
        request: &SourceMutation,
        preview: &MutationPreview,
        read: &mut Vec<ReadObservation>,
    ) -> Result<(commit::CollaborationCommit, MutationAuthorization), ApiError> {
        if let Mutation::Branch(options) = &request.operation {
            if self.target.project.is_some() && options.noaccess {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "create_project_no_permission",
                    "The destination project already exists, so the api can't make it not readable",
                ));
            }
            if self.target.package.is_some() && !options.force {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "double_branch_package",
                    format!(
                        "branch target package already exists: {}/{}",
                        self.target.name.project, self.target.name.package
                    ),
                ));
            }
        }
        if self.target.upload.is_some() {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "upload_pending",
                "the target has uncommitted uploads",
            ));
        }
        if let Some(expected) = request.expected_rev
            && self.target.head().unwrap_or(Rev::new(0)) != expected
        {
            return Err(conflict());
        }
        let content = self
            .extra
            .as_ref()
            .unwrap_or(&self.content)
            .snapshot
            .as_ref();
        let mut entries = content.map_or_else(Vec::new, |tree| {
            tree.entries
                .iter()
                .filter(|entry| matches!(entry, TreeEntry::File { .. }))
                .cloned()
                .collect()
        });
        let mut link = match &self.link {
            LinkChange::None => None,
            LinkChange::Branch {
                missingok,
                pin_expansion,
                link_target,
            } => {
                let base = self
                    .content
                    .snapshot
                    .as_ref()
                    .map(|tree| tree.xsrcmd5.clone())
                    .unwrap_or_else(|| crate::manifest::tree_digest(&[]));
                let base = as_selector(&base)?;
                let rev = if *pin_expansion {
                    Some(base.clone())
                } else {
                    self.requested
                        .as_ref()
                        .and_then(|lookup| lookup.snapshot.as_ref())
                        .map(|tree| as_selector(&tree.srcmd5))
                        .transpose()?
                };
                Some(Link {
                    project: (link_target.project != self.target.name.project)
                        .then(|| link_target.project.clone()),
                    package: Some(
                        link_target
                            .package
                            .as_str()
                            .try_into()
                            .map_err(database_error)?,
                    ),
                    rev,
                    baserev: Some(base),
                    missingok: missingok.then_some(MissingOk::One),
                    patches: vec![LinkPatches {
                        operations: vec![LinkPatch::Branch],
                    }],
                    ..Link::default()
                })
            }
            LinkChange::Keep => self.keep_link(state, &mut entries).await?,
        };
        if link.is_some() {
            entries.retain(|entry| !is_link(entry));
        }
        let package = &self.target.name.package;
        if let Some(content) = content {
            content.stage_entries(state, package, &entries).await?;
        }
        if let Some(link) = link.take() {
            entries.push(write_link(state, package, &link).await?);
        }
        multibuild::validate_tree(state, package, &entries).await?;
        let project_meta = self.meta.final_project(&self.target)?;
        let (commit, candidate) =
            commit::prepare_collaboration(state, preview, project_meta, entries, read).await?;
        let project_meta = project_meta_digest(project_meta);
        // The verified blob identity binds the bytes; hash only the parsed policy facts here.
        let aggregate_facts = match &candidate {
            AggregateCandidate::Absent => None,
            AggregateCandidate::Present {
                blob,
                inputs,
                repositories,
                ..
            } => Some((blob, inputs, repositories)),
        };
        let fingerprint = hash(format_args!(
            "{}{request:?}{}{project_meta}{aggregate_facts:?}",
            preview.fingerprint,
            commit.fingerprint()?
        ));
        Ok((
            commit,
            MutationAuthorization {
                fingerprint,
                candidate,
                project_meta,
            },
        ))
    }

    async fn keep_link(
        &self,
        state: &SrcstoreState,
        desired: &mut Vec<TreeEntry>,
    ) -> Result<Option<Link>, ApiError> {
        let Some(base) = self
            .baseline
            .as_ref()
            .and_then(|lookup| lookup.snapshot.as_ref())
            .filter(|base| base.link_target.is_some())
        else {
            return Ok(None);
        };
        let raw = self
            .baseline_raw
            .as_ref()
            .and_then(|lookup| lookup.snapshot.as_ref())
            .ok_or_else(conflict)?;
        let entry = raw
            .entries
            .iter()
            .find(|entry| is_link(entry))
            .ok_or_else(conflict)?;
        let bytes = raw
            .read_blob(state, entry, crate::link::patch::MAX_BYTES)
            .await?
            .ok_or_else(|| bad("bad_link", "target link exceeds its size limit"))?;
        let mut link =
            crate::link::spec::parse(&bytes).map_err(|_| bad("bad_link", "invalid target link"))?;
        let preserve_branch = matches!(
            crate::link::spec::operations(&link)
                .collect::<Vec<_>>()
                .as_slice(),
            [LinkPatch::Branch]
        );
        link.baserev = Some(as_selector(&base.xsrcmd5)?);
        if base
            .link_target
            .as_ref()
            .is_some_and(|hop| hop.package_id.is_some())
        {
            link.missingok = None;
        }
        if !preserve_branch {
            let names: BTreeSet<_> = desired.iter().map(TreeEntry::name).collect();
            let mut removed = Vec::new();
            for entry in &base.entries {
                if let TreeEntry::File { name, .. } = entry
                    && !names.contains(name.as_str())
                {
                    removed.push(LinkPatch::Delete(NamedPatch { name: name.clone() }));
                }
            }
            desired.retain(|entry| !base.entries.contains(entry));
            link.patches = if removed.is_empty() {
                Vec::new()
            } else {
                vec![LinkPatches {
                    operations: removed,
                }]
            };
        }
        Ok(Some(link))
    }

    async fn register(
        self,
        tx: &mut PgTransaction<'_>,
        state: &SrcstoreState,
        request: &SourceMutation,
        commit: commit::CollaborationCommit,
        approved_meta: &Sha256,
        xml: RenderedMetadata,
    ) -> Result<MutationResult, ApiError> {
        let mut lock = LockInputs {
            exclusive_project: true,
            ..LockInputs::default()
        };
        let guards: Vec<_> = self.guards().chain([commit.expansion_guards()]).collect();
        for guards in &guards {
            lock.project_ids.extend(guards.project_ids());
            lock.package_ids.extend(guards.package_ids());
            lock.missing_projects
                .extend(guards.missing_projects().cloned());
        }
        if self.target.project.is_none() {
            lock.missing_projects
                .insert(self.target.name.project.clone());
        }
        self.meta.lock_inputs(&mut lock);
        let locked = Scan::lock_inputs(
            tx,
            self.target.project_id(),
            self.target.package_id(),
            lock,
            [commit.scan()],
        )
        .await
        .map_err(|error| {
            let (status, body) = error.into_parts();
            if status == StatusCode::NOT_FOUND {
                conflict()
            } else {
                ApiError::new(status, body.error, body.message)
            }
        })?;
        if !locked {
            return Err(conflict());
        }
        let target = Destination::load(tx, &self.target.name).await?;
        if target.fingerprint() != self.target.fingerprint() || !commit.is_current(tx).await? {
            return Err(conflict());
        }
        for guard in guards {
            if !guard.is_current(tx).await? {
                return Err(conflict());
            }
        }
        let meta = Metadata::load(tx, request, &target, &self.source)
            .await
            .map_err(|_| conflict())?;
        if meta.fingerprint() != xml.fingerprint
            || &project_meta_digest(meta.final_project(&target)?) != approved_meta
        {
            return Err(conflict());
        }
        let persisted = register_metadata(tx, request, &target, meta, xml).await?;
        let revision = commit::register_collaboration(
            state,
            tx,
            request,
            &target.name,
            persisted,
            target.head.as_ref(),
            commit,
        )
        .await?;
        Ok(MutationResult {
            source: self.source,
            target: target.name,
            rev: revision.rev,
            srcmd5: revision.srcmd5,
            vrev: revision.vrev,
            version: revision.version,
            time: revision.time.unix_timestamp(),
        })
    }
}

async fn register_metadata(
    tx: &mut PgTransaction<'_>,
    request: &SourceMutation,
    target: &Destination,
    metadata: Metadata,
    xml: RenderedMetadata,
) -> Result<i64, ApiError> {
    let project = if let Some(project) = &target.project {
        project.id
    } else {
        let row = PgProjects
            .create(tx, &target.name.project)
            .await
            .map_err(database_error)?;
        if row.src_shard_id != target.shard {
            return Err(conflict());
        }
        row.id
    };
    let audit = |bytes| NewMetaRevision {
        meta: bytes,
        user_login: &request.user,
        comment: request.comment.as_deref(),
        request_id: request.request_id,
    };
    let (project_meta, package_meta) = metadata.into_changes();
    match (project_meta, xml.project.as_deref()) {
        (Some(project_meta), Some(bytes)) => {
            PgProjects
                .replace_meta(tx, project, &project_meta)
                .await
                .map_err(database_error)?;
            PgMetaRevisions
                .commit(tx, MetaOwner::Project(project), audit(bytes.as_bytes()))
                .await
                .map_err(database_error)?;
            emit(
                tx,
                ProjectChangedV1::new(
                    target.name.project.clone(),
                    if target.project.is_some() {
                        ProjectChange::Meta
                    } else {
                        ProjectChange::Created
                    },
                ),
            )
            .await?;
        }
        (None, None) if target.project.is_some() => (),
        _ => {
            return Err(bad(
                "invalid_metadata",
                "missing or unexpected project metadata",
            ));
        }
    }
    match (target.package_id(), package_meta, xml.package.as_deref()) {
        (Some(id), None, None) => Ok(id),
        (None, Some(spec), Some(bytes)) => {
            let pkg = PgPackages
                .create(tx, project, &target.name.package)
                .await
                .map_err(database_error)?;
            PgPackages
                .replace_meta(tx, pkg.id, &spec)
                .await
                .map_err(database_error)?;
            PgMetaRevisions
                .commit(tx, MetaOwner::Package(pkg.id), audit(bytes.as_bytes()))
                .await
                .map_err(database_error)?;
            emit(
                tx,
                SourceChangedV1::new(
                    target.name.project.clone(),
                    target.name.package.clone(),
                    SourceChange::Meta,
                ),
            )
            .await?;
            Ok(pkg.id)
        }
        _ => Err(bad(
            "invalid_metadata",
            "missing or unexpected package metadata",
        )),
    }
}

async fn emit<T: EventPayload>(tx: &mut PgTransaction<'_>, event: T) -> Result<(), ApiError> {
    events::append(
        tx,
        &NewEvent {
            kind: T::TYPE,
            version: i16::try_from(T::VERSION).expect("event version fits i16"),
            payload: &serde_json::to_value(event).map_err(database_error)?,
        },
    )
    .await
    .map_err(database_error)?;
    Ok(())
}

async fn write_link(
    state: &SrcstoreState,
    package: &PackageName,
    link: &Link,
) -> Result<TreeEntry, ApiError> {
    let bytes = obsr_model::xml::to_string(link).map_err(database_error)?;
    let mut writer = state.volume().writer().await.map_err(routes::store_error)?;
    writer
        .write_bytes(bytes.into_bytes().into())
        .await
        .map_err(routes::store_error)?;
    let info = writer.info();
    let name = FileName::try_from("_link").expect("valid link filename");
    writer
        .commit_content_addressed(&routes::package_dir(package)?, name.as_str())
        .await
        .map_err(routes::store_error)?;
    Ok(TreeEntry::File {
        name,
        md5: routes::lower_hex(&info.md5)
            .try_into()
            .map_err(database_error)?,
        sha256: routes::lower_hex(&info.sha256)
            .try_into()
            .map_err(database_error)?,
        size: info.size,
    })
}

pub(super) fn selector(rev: Option<&RevSpec>, default: Selection) -> Result<Selection, ApiError> {
    let Some(rev) = rev else { return Ok(default) };
    match rev.as_str() {
        "latest" => Ok(Selection::Latest),
        "upload" => Ok(Selection::Upload),
        value => {
            if let Ok(number) = value.parse::<u64>() {
                Ok(Selection::Number(Rev::new(number)))
            } else {
                Ok(Selection::Tree(value.try_into().map_err(|_| {
                    bad("invalid_revision", "invalid source revision selector")
                })?))
            }
        }
    }
}

pub(super) fn hash(value: impl std::fmt::Display) -> Sha256 {
    use std::fmt::Write as _;
    struct HashWriter(sha2::Sha256);
    impl std::fmt::Write for HashWriter {
        fn write_str(&mut self, value: &str) -> std::fmt::Result {
            self.0.update(value.as_bytes());
            Ok(())
        }
    }
    let mut digest = HashWriter(sha2::Sha256::new());
    write!(digest, "{value}").expect("hash writer is infallible");
    routes::lower_hex(&digest.0.finalize())
        .try_into()
        .expect("SHA-256 hexadecimal")
}

fn as_selector(digest: &SrcMd5) -> Result<RevSpec, ApiError> {
    digest.as_str().try_into().map_err(database_error)
}

fn writable(name: &SourcePackage) -> Result<(), ApiError> {
    if matches!(name.package.as_str(), "_project" | "_pattern" | "_product") {
        return Err(bad(
            "invalid_package",
            "source collaboration requires an ordinary package",
        ));
    }
    Ok(())
}

pub(super) fn is_link(entry: &TreeEntry) -> bool {
    entry.name() == "_link"
}

fn source_missing() -> ApiError {
    not_found(
        "package_not_found",
        "source package or revision does not exist",
    )
}

pub(super) fn bad(code: &'static str, message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code, message)
}

pub(super) fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "stale_revision",
        "source collaboration inputs changed",
    )
}

pub(super) fn command_failure(error: ApiError) -> CommandFailure {
    let (status, body) = error.into_parts();
    CommandFailure {
        status: status.as_u16(),
        body,
    }
}
