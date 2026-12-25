use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::http::StatusCode;
use obsr_db::source::meta_revisions::{MetaOwner, MetaRevisionRepository, PgMetaRevisions};
use obsr_db::source::revisions::{RevisionSelector, TreeEntry};
use obsr_model::types::{Rev, SrcMd5};
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{
    DiffOptions, DiffPreview, DiffRequest, DiffResponse, ReadObservation, ReadSelection,
    SourcePackage,
};

use super::SrcstoreState;
use super::collaboration::{bad, command_failure, conflict, hash, is_link, selector};
use super::diff::{self, DiffEntry, DiffSide, DiffTree};
use super::snapshot::{self, DiffMode, Guards, Selection, View};
use super::state::{database_error, not_found};

pub(super) async fn command(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    request: Result<Json<DiffRequest>, JsonRejection>,
) -> Result<Json<DiffResponse>, ApiError> {
    command_with_mode(&state, request, DiffMode::Persist).await
}

pub(super) async fn command_pure(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    request: Result<Json<DiffRequest>, JsonRejection>,
) -> Result<Json<DiffResponse>, ApiError> {
    command_with_mode(&state, request, DiffMode::Pure).await
}

async fn command_with_mode(
    state: &SrcstoreState,
    request: Result<Json<DiffRequest>, JsonRejection>,
    mode: DiffMode,
) -> Result<Json<DiffResponse>, ApiError> {
    let Json(request) =
        request.map_err(|_| bad("invalid_command", "invalid source diff request"))?;
    run(state, request, mode).await.map(Json)
}

async fn run(
    state: &SrcstoreState,
    request: DiffRequest,
    mode: DiffMode,
) -> Result<DiffResponse, ApiError> {
    let mut trace = Trace {
        mode,
        capture_reads: request.approved.is_none(),
        ..Trace::default()
    };
    let selected = select(state, &request.options, &mut trace).await;
    if selected.is_err() && !trace.old_started {
        trace
            .observe_independent_old_side(state, &request.options)
            .await;
    }
    let selected = selected.map_err(command_failure);
    let guards = trace
        .source
        .iter()
        .map(Guards::fingerprint)
        .collect::<Result<Vec<_>, _>>()?;
    let outcome = selected
        .as_ref()
        .map(|(old, new)| (old.fingerprint(), new.fingerprint()));
    let fingerprint = hash(format_args!(
        "{guards:?}{:?}{outcome:?}{:?}",
        trace.metadata, request.options,
    ));
    let Some(approved) = request.approved else {
        return Ok(DiffResponse::Preview(DiffPreview {
            fingerprint,
            read: trace.read,
        }));
    };
    if approved != fingerprint {
        return Err(conflict());
    }
    trace.check_current(state).await?;
    let (old, new) = selected.map_err(|error| {
        ApiError::new(
            StatusCode::from_u16(error.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            error.body.error,
            error.body.message,
        )
    })?;
    let options = request.options;
    let body = diff::render(
        old.tree(),
        new.tree(),
        diff::DiffOptions {
            files: options.files,
            unified: options.unified,
            xml: options.xml && !options.unified,
            file_limit: options.file_limit.unwrap_or(200),
            tar_limit: options.tar_limit.unwrap_or(16_000),
            with_issues: options.with_issues,
            only_issues: options.only_issues,
        },
        &SourceBlobs {
            state,
            old: &old,
            new: &new,
        },
    )
    .await;
    trace.check_current(state).await?;
    Ok(DiffResponse::Rendered { body: body? })
}

#[derive(Default)]
struct Trace {
    mode: DiffMode,
    capture_reads: bool,
    source: Vec<Guards>,
    metadata: Vec<MetaSelection>,
    read: Vec<ReadObservation>,
    old_started: bool,
}

#[derive(Debug)]
struct MetaSelection {
    owner: MetaOwner,
    selection: Selection,
    revision_id: Option<i64>,
}

impl Trace {
    async fn check_current(&self, state: &SrcstoreState) -> Result<(), ApiError> {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        for guards in &self.source {
            if !guards.is_current(&mut conn).await? {
                return Err(conflict());
            }
        }
        for input in &self.metadata {
            let tree = PgMetaRevisions
                .get_tree(&mut conn, input.owner, metadata_selector(&input.selection))
                .await
                .map_err(|_| conflict())?;
            if tree.map(|tree| tree.revision.id) != input.revision_id {
                return Err(conflict());
            }
        }
        Ok(())
    }

    async fn observe_independent_old_side(&mut self, state: &SrcstoreState, options: &DiffOptions) {
        if options.link_diff
            || (options.old_project.is_none()
                && options.old_package.is_none()
                && options.orev.is_none())
        {
            return;
        }
        let old = old_name(options);
        let Ok(selection) = selector(options.orev.as_ref(), Selection::Latest) else {
            return;
        };
        // An explicitly selected old side can be authorized even when the new side fails.
        // Its result must not replace the error from the original selection order.
        if options.meta {
            let _ = meta_side(state, &old, &selection, options.missingok, self).await;
        } else {
            let view = if options.expand {
                View::Expanded
            } else {
                View::Raw
            };
            let linkrev = options
                .olinkrev
                .as_deref()
                .filter(|value| *value != "linkrev");
            let _ = side(
                state,
                &old,
                &selection,
                view,
                linkrev,
                options.missingok,
                self,
            )
            .await;
        }
    }
}

struct SourceBlobs<'a> {
    state: &'a SrcstoreState,
    old: &'a Side,
    new: &'a Side,
}

impl diff::BlobReader for SourceBlobs<'_> {
    async fn load(&self, side: DiffSide, name: &str, limit: usize) -> Result<Vec<u8>, ApiError> {
        let tree = match side {
            DiffSide::Old => self.old,
            DiffSide::New => self.new,
        };
        tree.load(self.state, name, limit).await
    }
}

/// Metadata content is loaded only after the read gate, from the pinned numeric revision.
#[derive(Debug)]
struct MetaFiles {
    owner: MetaOwner,
    rev: Rev,
    files: Vec<obsr_db::source::meta_revisions::MetaFileInfo>,
}

struct Side {
    name: SourcePackage,
    snapshot: Option<snapshot::ReadSnapshot>,
    meta: Option<MetaFiles>,
    rev: String,
    digest: SrcMd5,
}

impl Side {
    fn fingerprint(&self) -> obsr_model::types::Sha256 {
        let entries = self.snapshot.as_ref().map(|tree| &tree.entries);
        hash(format_args!(
            "{:?}{:?}{}{entries:?}{:?}",
            self.name, self.rev, self.digest, self.meta
        ))
    }

    fn tree(&self) -> DiffTree {
        let files = if let Some(meta) = &self.meta {
            meta.files
                .iter()
                .map(|file| {
                    (
                        file.name.as_str().to_owned(),
                        DiffEntry {
                            md5: file.md5.to_string(),
                            size: file.size,
                        },
                    )
                })
                .collect()
        } else {
            self.snapshot
                .iter()
                .flat_map(|tree| &tree.entries)
                .filter_map(|entry| match entry {
                    TreeEntry::File {
                        name, md5, size, ..
                    } => Some((
                        name.to_string(),
                        DiffEntry {
                            md5: md5.to_string(),
                            size: *size,
                        },
                    )),
                    _ => None,
                })
                .collect()
        };
        DiffTree {
            project: self.name.project.to_string(),
            package: self.name.package.to_string(),
            rev: self.rev.clone(),
            srcmd5: self.digest.to_string(),
            files,
        }
    }

    fn empty(name: &SourcePackage) -> Self {
        Self {
            name: name.clone(),
            snapshot: None,
            meta: None,
            rev: "0".to_owned(),
            digest: crate::manifest::tree_digest(&[]),
        }
    }

    fn loaded(
        name: &SourcePackage,
        snapshot: Option<snapshot::ReadSnapshot>,
        missing_ok: bool,
        link_target: bool,
    ) -> Result<Self, ApiError> {
        let Some(tree) = &snapshot else {
            return if missing_ok {
                Ok(Self::empty(name))
            } else {
                Err(missing())
            };
        };
        let (name, rev) = if link_target {
            let hop = tree
                .link_target
                .as_ref()
                .ok_or_else(|| bad("not_link", "source is not a package link"))?;
            (
                SourcePackage {
                    project: hop.project.clone(),
                    package: hop.package.clone(),
                },
                hop.rev,
            )
        } else {
            (
                SourcePackage {
                    project: tree.project.clone(),
                    package: tree.package.clone(),
                },
                tree.rev,
            )
        };
        let rev = if tree.is_upload && !link_target {
            "upload".to_owned()
        } else {
            rev.map_or_else(|| "0".to_owned(), |rev| rev.to_string())
        };
        Ok(Self {
            name,
            digest: tree.xsrcmd5.clone(),
            rev,
            snapshot,
            meta: None,
        })
    }

    async fn load(
        &self,
        state: &SrcstoreState,
        name: &str,
        max: usize,
    ) -> Result<Vec<u8>, ApiError> {
        if let Some(meta) = &self.meta {
            let info = meta
                .files
                .iter()
                .find(|file| file.name.as_str() == name)
                .ok_or_else(conflict)?;
            if info.size > max as u64 {
                return Err(too_large());
            }
            let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
            let file = PgMetaRevisions
                .read_file(
                    &mut conn,
                    meta.owner,
                    RevisionSelector::Number(meta.rev),
                    info.name,
                )
                .await
                .map_err(database_error)?
                .ok_or_else(conflict)?;
            if &file.info != info {
                return Err(conflict());
            }
            return Ok(file.content);
        }
        let tree = self.snapshot.as_ref().ok_or_else(conflict)?;
        let entry = tree
            .entries
            .iter()
            .find(|entry| entry.name() == name)
            .ok_or_else(conflict)?;
        tree.read_blob(state, entry, max)
            .await?
            .ok_or_else(too_large)
    }
}

fn old_name(options: &DiffOptions) -> SourcePackage {
    SourcePackage {
        project: options
            .old_project
            .as_ref()
            .unwrap_or(&options.new.project)
            .clone(),
        package: options
            .old_package
            .as_ref()
            .unwrap_or(&options.new.package)
            .clone(),
    }
}

async fn select(
    state: &SrcstoreState,
    options: &DiffOptions,
    trace: &mut Trace,
) -> Result<(Side, Side), ApiError> {
    let name = &options.new;
    let old_name = old_name(options);
    let implicit =
        options.old_project.is_none() && options.old_package.is_none() && options.orev.is_none();
    let new_selection = selector(
        options.rev.as_ref(),
        if options.meta {
            Selection::Latest
        } else {
            Selection::Upload
        },
    )?;
    let mut old_selection = selector(options.orev.as_ref(), Selection::Latest)?;
    if options.meta {
        if options.link_diff {
            return Err(bad(
                "invalid_meta_diff",
                "linkdiff does not compare metadata",
            ));
        }
        let new = meta_side(state, name, &new_selection, options.missingok, trace).await?;
        if implicit && !is_zero(&new_selection) {
            old_selection = previous(&new)?;
        }
        trace.old_started = true;
        let old = meta_side(state, &old_name, &old_selection, options.missingok, trace).await?;
        return Ok((old, new));
    }
    let new_linkrev = options.linkrev.as_ref().map(|rev| rev.as_str());
    let old_linkrev = options.olinkrev.as_deref();
    if options.link_diff {
        let mut expanded = side(
            state,
            name,
            &new_selection,
            View::Expanded,
            new_linkrev,
            false,
            trace,
        )
        .await?;
        let tree = expanded.snapshot.as_ref().ok_or_else(not_link)?;
        let hop = tree.link_target.as_ref().ok_or_else(not_link)?;
        let mut base = side(
            state,
            name,
            &Selection::Tree(tree.srcmd5.clone()),
            View::LinkTarget,
            Some(hop.srcmd5.as_str()),
            false,
            trace,
        )
        .await?;
        base.rev = base.digest.to_string();
        expanded.rev = expanded.digest.to_string();
        return Ok((base, expanded));
    }
    let view = if options.expand {
        View::Expanded
    } else {
        View::Raw
    };
    let mut new = side(
        state,
        name,
        &new_selection,
        view,
        new_linkrev,
        options.missingok,
        trace,
    )
    .await?;
    if implicit && !is_zero(&new_selection) {
        old_selection = previous(&new)?;
    }
    if let Some(selection) = old_link_base(options, &old_name, &new) {
        trace.old_started = true;
        let old = side(
            state,
            &old_name,
            &selection,
            View::Raw,
            None,
            options.missingok,
            trace,
        )
        .await?;
        return Ok((old, new));
    }
    trace.old_started = true;
    let mut old = side(
        state,
        &old_name,
        &old_selection,
        view,
        old_linkrev.filter(|value| *value != "linkrev"),
        options.missingok,
        trace,
    )
    .await?;
    if (matches!(old_linkrev, Some("linkrev")) || implicit && old_linkrev.is_none())
        && let Some(new_hop) = new
            .snapshot
            .as_ref()
            .and_then(|tree| tree.link_target.as_ref())
        && let Some(old_hop) = old
            .snapshot
            .as_ref()
            .and_then(|tree| tree.link_target.as_ref())
        && (new_hop.package_id, &new_hop.project, &new_hop.package)
            == (old_hop.package_id, &old_hop.project, &old_hop.package)
    {
        old = side(
            state,
            &old_name,
            &old_selection,
            view,
            Some(new_hop.srcmd5.as_str()),
            options.missingok,
            trace,
        )
        .await?;
    }
    if !options.expand && !is_zero(&old_selection) && !is_zero(&new_selection) {
        let linked = |side: &Side| {
            side.snapshot
                .as_ref()
                .is_some_and(|tree| tree.entries.iter().any(is_link))
        };
        match (linked(&old), linked(&new)) {
            (true, false) => {
                old = side(
                    state,
                    &old_name,
                    &old_selection,
                    View::Expanded,
                    old_linkrev.filter(|value| *value != "linkrev"),
                    options.missingok,
                    trace,
                )
                .await?
            }
            (false, true) => {
                new = side(
                    state,
                    name,
                    &new_selection,
                    View::Expanded,
                    new_linkrev,
                    options.missingok,
                    trace,
                )
                .await?;
                if let Some(selection) = old_link_base(options, &old_name, &new) {
                    old = side(
                        state,
                        &old_name,
                        &selection,
                        View::Raw,
                        None,
                        options.missingok,
                        trace,
                    )
                    .await?;
                }
            }
            _ => {}
        }
    }
    Ok((old, new))
}

fn old_link_base(options: &DiffOptions, old: &SourcePackage, new: &Side) -> Option<Selection> {
    // OBS compares against the exact /LINK input when linkrev is given and the
    // caller names that floating link's target without selecting a revision.
    if options.linkrev.is_none()
        || options.orev.is_some()
        || (options.old_project.is_none() && options.old_package.is_none())
    {
        return None;
    }
    let base = new.snapshot.as_ref()?.floating_link_base.as_ref()?;
    (base.project == old.project && base.package == old.package)
        .then(|| Selection::Tree(base.digest.clone()))
}

fn previous(side: &Side) -> Result<Selection, ApiError> {
    if let Some(tree) = &side.snapshot
        && tree.is_upload
    {
        return Ok(Selection::Number(tree.head.unwrap_or(Rev::new(0))));
    }
    let rev = side
        .rev
        .parse::<u64>()
        .map_err(|_| bad("invalid_revision", "revision is not a simple commit"))?;
    Ok(Selection::Number(Rev::new(rev.saturating_sub(1))))
}

async fn side(
    state: &SrcstoreState,
    name: &SourcePackage,
    selection: &Selection,
    view: View,
    linkrev: Option<&str>,
    missing_ok: bool,
    trace: &mut Trace,
) -> Result<Side, ApiError> {
    let mut guards = Guards::default();
    let zero = is_zero(selection);
    let snapshot = snapshot::read_snapshot(
        state,
        &name.project,
        &name.package,
        selection.clone(),
        if zero { View::Raw } else { view },
        if zero { None } else { linkrev },
        &mut guards,
        trace.mode,
    )
    .await;
    if trace.capture_reads {
        guards.read_observations(&mut trace.read);
    }
    trace.source.push(guards);
    let snapshot = snapshot?;
    if zero {
        return Ok(Side::empty(name));
    }
    let mut side = Side::loaded(name, snapshot, missing_ok, view == View::LinkTarget)?;
    if let Selection::Tree(digest) = selection
        && view != View::LinkTarget
    {
        side.rev = digest.to_string();
    }
    Ok(side)
}

async fn meta_side(
    state: &SrcstoreState,
    name: &SourcePackage,
    selection: &Selection,
    missing_ok: bool,
    trace: &mut Trace,
) -> Result<Side, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let mut guards = Guards::default();
    let owner = if name.package.as_str() == "_project" {
        snapshot::lookup_project(&mut conn, &name.project, &mut guards)
            .await
            .map(|row| row.map(|row| MetaOwner::Project(row.id)))
    } else {
        snapshot::lookup_package(&mut conn, &name.project, &name.package, &mut guards)
            .await
            .map(|rows| rows.map(|rows| MetaOwner::Package(rows.package.id)))
    };
    let mut read = Vec::new();
    if trace.capture_reads {
        guards.read_observations(&mut read);
    }
    trace.source.push(guards);
    let owner = match owner {
        Ok(owner) => owner,
        Err(error) => {
            trace.read.extend(read);
            return Err(error);
        }
    };
    if is_zero(selection) || (missing_ok && owner.is_none()) {
        trace.read.extend(read);
        return Ok(Side::empty(name));
    }
    let Some(owner) = owner else {
        trace.read.extend(read);
        return Err(missing());
    };
    let tree = PgMetaRevisions
        .get_tree(&mut conn, owner, metadata_selector(selection))
        .await
        .map_err(database_error);
    if let Ok(tree) = &tree {
        let selected = tree.as_ref().map(|tree| &tree.revision);
        if let Some(input) = read.iter_mut().find(|input| match owner {
            MetaOwner::Project(id) => input.project_id == Some(id) && input.package.is_none(),
            MetaOwner::Package(id) => input.package_id == Some(id),
        }) {
            input.selections.push(ReadSelection {
                selector: format!("metadata:{}", selection.label()),
                rev: selected.map(|row| row.rev),
                srcmd5: selected.map(|row| row.srcmd5.clone()),
                upload: None,
            });
        }
        trace.metadata.push(MetaSelection {
            owner,
            selection: selection.clone(),
            revision_id: selected.map(|row| row.id),
        });
    }
    trace.read.extend(read);
    let tree = tree?;
    let Some(tree) = tree else {
        return if matches!(selection, Selection::Latest | Selection::Upload) {
            Ok(Side::empty(name))
        } else {
            Err(not_found(
                "revision_not_found",
                "metadata revision not found",
            ))
        };
    };
    Ok(Side {
        name: name.clone(),
        snapshot: None,
        meta: Some(MetaFiles {
            owner,
            rev: tree.revision.rev,
            files: tree.files,
        }),
        rev: tree.revision.rev.to_string(),
        digest: tree.revision.srcmd5,
    })
}

fn metadata_selector(selection: &Selection) -> RevisionSelector<'_> {
    match selection {
        Selection::Latest | Selection::Upload => RevisionSelector::Latest,
        Selection::Number(rev) => RevisionSelector::Number(*rev),
        Selection::Tree(digest) => RevisionSelector::SrcMd5(digest),
    }
}

fn is_zero(selection: &Selection) -> bool {
    matches!(selection, Selection::Number(rev) if rev.get() == 0)
}

fn missing() -> ApiError {
    not_found("package_not_found", "source package does not exist")
}

fn not_link() -> ApiError {
    bad("not_link", "source is not a package link")
}

fn too_large() -> ApiError {
    ApiError::new(
        StatusCode::PAYLOAD_TOO_LARGE,
        "diff_limit",
        "source diff input exceeds its byte budget",
    )
}
