use std::collections::HashSet;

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
    DiffOptions, DiffPreview, DiffRequest, DiffResponse, SourcePackage,
};

use super::SrcstoreState;
use super::collaboration::{bad, conflict, hash, is_link, selector};
use super::diff::{self, DiffEntry, DiffSide, DiffTree};
use super::snapshot::{self, Guards, Lookup, Selection, View};
use super::state::{database_error, not_found};

pub(super) async fn command(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    request: Result<Json<DiffRequest>, JsonRejection>,
) -> Result<Json<DiffResponse>, ApiError> {
    let Json(request) =
        request.map_err(|_| bad("invalid_command", "invalid source diff request"))?;
    run(&state, request).await.map(Json)
}

async fn run(state: &SrcstoreState, request: DiffRequest) -> Result<DiffResponse, ApiError> {
    let (old, new) = select(state, &request.options).await.map_err(|error| {
        let (status, body) = error.into_parts();
        if request.approved.is_some()
            && matches!(status, StatusCode::NOT_FOUND | StatusCode::CONFLICT)
        {
            conflict()
        } else {
            ApiError::new(status, body.error, body.message)
        }
    })?;
    let mut targets: Vec<_> = old
        .guards
        .access
        .iter()
        .chain(&new.guards.access)
        .cloned()
        .collect();
    let mut seen = HashSet::new();
    targets.retain(|item| seen.insert((item.project.clone(), item.package.clone())));
    let old_tree = old.tree();
    let new_tree = new.tree();
    let fingerprint = hash(format_args!(
        "{}{}{old_tree:?}{new_tree:?}{:?}",
        old.guards.fingerprint()?,
        new.guards.fingerprint()?,
        request.options,
    ));
    let Some(approved) = request.approved else {
        return Ok(DiffResponse::Preview(DiffPreview {
            fingerprint,
            read: targets,
        }));
    };
    if approved != fingerprint {
        return Err(conflict());
    }
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    if !old.guards.is_current(&mut conn).await? || !new.guards.is_current(&mut conn).await? {
        return Err(conflict());
    }
    drop(conn);
    let options = request.options;
    let body = diff::render(
        old_tree,
        new_tree,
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
    .await?;
    Ok(DiffResponse::Rendered { body })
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
struct MetaFiles {
    owner: MetaOwner,
    rev: Rev,
    files: Vec<obsr_db::source::meta_revisions::MetaFileInfo>,
}

struct Side {
    name: SourcePackage,
    guards: Guards,
    snapshot: Option<snapshot::Snapshot>,
    meta: Option<MetaFiles>,
    rev: String,
    digest: SrcMd5,
}

impl Side {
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

    fn empty(name: &SourcePackage, guards: Guards) -> Self {
        Self {
            name: name.clone(),
            guards,
            snapshot: None,
            meta: None,
            rev: "0".to_owned(),
            digest: crate::manifest::tree_digest(&[]),
        }
    }

    fn loaded(
        name: &SourcePackage,
        lookup: Lookup,
        missing_ok: bool,
        link_target: bool,
    ) -> Result<Self, ApiError> {
        let Lookup { guards, snapshot } = lookup;
        let Some(tree) = &snapshot else {
            return if missing_ok {
                Ok(Self::empty(name, guards))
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
            guards,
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

async fn select(state: &SrcstoreState, options: &DiffOptions) -> Result<(Side, Side), ApiError> {
    let name = &options.new;
    let old_name = SourcePackage {
        project: options
            .old_project
            .as_ref()
            .unwrap_or(&name.project)
            .clone(),
        package: options
            .old_package
            .as_ref()
            .unwrap_or(&name.package)
            .clone(),
    };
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
        let new = meta_side(state, name, &new_selection, options.missingok).await?;
        if implicit && !is_zero(&new_selection) {
            old_selection = previous(&new)?;
        }
        let old = meta_side(state, &old_name, &old_selection, options.missingok).await?;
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
    )
    .await?;
    if implicit && !is_zero(&new_selection) {
        old_selection = previous(&new)?;
    }
    if let Some(selection) = old_link_base(options, &old_name, &new) {
        let old = side(
            state,
            &old_name,
            &selection,
            View::Raw,
            None,
            options.missingok,
        )
        .await?;
        return Ok((old, new));
    }
    let mut old = side(
        state,
        &old_name,
        &old_selection,
        view,
        old_linkrev.filter(|value| *value != "linkrev"),
        options.missingok,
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
) -> Result<Side, ApiError> {
    if is_zero(selection) {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let mut guards = Guards::default();
        snapshot::lookup_package(&mut conn, &name.project, &name.package, &mut guards).await?;
        return Ok(Side::empty(name, guards));
    }
    let lookup = snapshot::read(
        state,
        &name.project,
        &name.package,
        selection.clone(),
        view,
        linkrev,
    )
    .await?;
    let mut side = Side::loaded(name, lookup, missing_ok, view == View::LinkTarget)?;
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
) -> Result<Side, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let mut guards = Guards::default();
    let owner = if name.package.as_str() == "_project" {
        snapshot::lookup_project(&mut conn, &name.project, &mut guards)
            .await?
            .map(|row| MetaOwner::Project(row.id))
    } else {
        snapshot::lookup_package(&mut conn, &name.project, &name.package, &mut guards)
            .await?
            .map(|rows| MetaOwner::Package(rows.package.id))
    };
    if is_zero(selection) || (missing_ok && owner.is_none()) {
        return Ok(Side::empty(name, guards));
    }
    let owner = owner.ok_or_else(missing)?;
    let selector = match selection {
        Selection::Latest | Selection::Upload => RevisionSelector::Latest,
        Selection::Number(rev) => RevisionSelector::Number(*rev),
        Selection::Tree(digest) => RevisionSelector::SrcMd5(digest),
    };
    let tree = PgMetaRevisions
        .get_tree(&mut conn, owner, selector)
        .await
        .map_err(database_error)?;
    let Some(tree) = tree else {
        return if matches!(selection, Selection::Latest | Selection::Upload) {
            Ok(Side::empty(name, guards))
        } else {
            Err(not_found(
                "revision_not_found",
                "metadata revision not found",
            ))
        };
    };
    Ok(Side {
        name: name.clone(),
        guards,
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
