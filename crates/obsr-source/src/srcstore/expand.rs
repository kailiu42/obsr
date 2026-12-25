use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use obsr_db::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use obsr_model::types::{FileName, Md5, PackageName, ProjectName, SrcMd5};
use obsr_model::xml::Link;
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::MutationPreview;
use obsr_storage_client::v1::{
    CommitLink, ExpandRequest, ExpandResponse, ExpansionEntry, ExpansionPin, LinkHop,
    PureExpandRequest, PureExpandResponse,
};

use super::SrcstoreState;
use super::routes::invalid_path;
use super::snapshot::Guards;
use crate::manifest::{link_digest, verify_digest};

pub(super) mod blob;
mod ephemeral;
mod files;
pub(super) mod resolve;

pub(super) use ephemeral::EphemeralCache;

#[derive(Clone)]
pub(super) enum Origin {
    Stored {
        project: ProjectName,
        package: PackageName,
        shard: i64,
    },
    Generated(Bytes),
}

impl Origin {
    fn stored(node: &resolve::Node) -> Self {
        Self::Stored {
            project: node.project.clone(),
            package: node.package.clone(),
            shard: node.shard,
        }
    }
}

pub(super) type Origins = BTreeMap<FileName, Origin>;
type PureTree = (Vec<TreeEntry>, Origins);
type PureExpanded = Result<PureTree, String>;

type ExpandPath = Result<Path<(ProjectName, PackageName)>, PathRejection>;
type Expanded = Result<Vec<TreeEntry>, String>;
type FlightKey = (i64, SrcMd5);
type Gate = tokio::sync::Mutex<()>;
static FLIGHTS: LazyLock<Mutex<HashMap<FlightKey, Weak<Gate>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct Flight<'a> {
    key: &'a FlightKey,
    gate: Arc<Gate>,
}

impl<'a> Flight<'a> {
    fn join(key: &'a FlightKey) -> Self {
        let mut flights = FLIGHTS.lock().expect("source link flight map poisoned");
        let gate = flights.get(key).and_then(Weak::upgrade).unwrap_or_else(|| {
            let gate = Arc::new(Gate::new(()));
            flights.insert(key.clone(), Arc::downgrade(&gate));
            gate
        });
        Self { key, gate }
    }
}

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        let mut flights = FLIGHTS.lock().expect("source link flight map poisoned");
        if Arc::strong_count(&self.gate) == 1 {
            flights.remove(self.key);
        }
    }
}

pub(super) async fn expand(
    _caller: ServiceCaller,
    State(state): State<SrcstoreState>,
    route: ExpandPath,
    Json(request): Json<ExpandRequest>,
) -> Result<Json<ExpandResponse>, ApiError> {
    let Path((project, package)) = route.map_err(invalid_path)?;
    expand_tree(&state, &project, &package, request)
        .await
        .map(Json)
}

pub(super) async fn expand_tree(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    request: ExpandRequest,
) -> Result<ExpandResponse, ApiError> {
    let resolved = resolve::chain(state, project, package, &request).await?;
    finish(state, request.srcmd5, resolved)
        .await
        .map(|(response, _)| response)
}

pub(super) async fn expand_pure_tree(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    request: &PureExpandRequest,
) -> Result<(PureExpandResponse, Origins), ApiError> {
    resolve::validate_linkrev(request.linkrev.as_deref())?;
    let mut guards = Guards::default();
    let requested_pin = request.pin.as_ref();
    let node = resolve::root_pure(
        state,
        project,
        package,
        &request.srcmd5,
        requested_pin,
        &mut guards,
    )
    .await?;
    let package_id = node
        .id
        .ok_or_else(|| corrupt_tree("published tree has no package"))?;
    let resolve::Resolution {
        outcome,
        hops,
        service,
        source,
        pins,
    } = resolve::snapshot_chain_pure(
        state,
        node,
        request.linkrev.as_deref(),
        requested_pin.map(|pin| pin.hops.as_slice()),
        &mut guards,
    )
    .await?;
    let authorization = guards.expansion_authorization();
    if requested_pin.is_some_and(|pin| pin.authorization != authorization) {
        return Err(expansion_changed());
    }
    let mut expansion = ExpandResponse {
        xsrcmd5: request.srcmd5.clone(),
        vrev: None,
        verifymd5: None,
        hops,
        service,
        error: None,
    };
    let (entries, origins, pin) = match outcome {
        resolve::Outcome::Ready(chain) => {
            expansion.vrev = chain.vrev.clone();
            let (xsrcmd5, _, expanded) = materialize_pure(state, chain).await?;
            if requested_pin.is_some_and(|pin| pin.xsrcmd5 != xsrcmd5) {
                return Err(expansion_changed());
            }
            expansion.xsrcmd5 = xsrcmd5.clone();
            match expanded {
                Ok((entries, origins)) => {
                    expansion.verifymd5 = Some(verify_digest(&entries));
                    let (_, srcmd5) =
                        source.ok_or_else(|| corrupt_tree("resolved tree has no source"))?;
                    if requested_pin.is_some_and(|pin| pin.srcmd5 != srcmd5) {
                        return Err(expansion_changed());
                    }
                    let pin = ExpansionPin {
                        srcmd5,
                        package_id,
                        xsrcmd5,
                        authorization,
                        hops: pins,
                    };
                    let entries = entries.into_iter().filter_map(expansion_entry).collect();
                    (entries, origins, Some(pin))
                }
                Err(error) => {
                    if requested_pin.is_some() {
                        return Err(expansion_changed());
                    }
                    expansion.error = Some(error);
                    (Vec::new(), Origins::new(), None)
                }
            }
        }
        resolve::Outcome::LinkError(error) => {
            expansion.error = Some(error);
            (Vec::new(), Origins::new(), None)
        }
        resolve::Outcome::ServiceBlocked(service) => {
            expansion.service = Some(service);
            (Vec::new(), Origins::new(), None)
        }
    };
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    if !guards.is_current(&mut conn).await? {
        return Err(expansion_changed());
    }
    let mut read = Vec::new();
    guards.read_observations(&mut read);
    Ok((
        PureExpandResponse {
            expansion,
            entries,
            read,
            pin,
        },
        origins,
    ))
}

fn expansion_entry(entry: TreeEntry) -> Option<ExpansionEntry> {
    match entry {
        TreeEntry::File {
            name,
            md5,
            sha256,
            size,
        } => Some(ExpansionEntry::File {
            name,
            md5,
            sha256,
            size,
        }),
        TreeEntry::Pseudo {
            kind: PseudoEntry::Link,
            md5,
        } => Some(ExpansionEntry::Link { md5: md5.into() }),
        TreeEntry::Pseudo {
            kind: PseudoEntry::Local,
            md5,
        } => Some(ExpansionEntry::Local { md5: md5.into() }),
        _ => None,
    }
}

pub(super) fn expansion_changed() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "expansion_changed",
        "source expansion no longer matches the requested snapshot",
    )
}

pub(super) async fn expand_observed(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    digest: &SrcMd5,
    guards: &mut Guards,
) -> Result<(ExpandResponse, Vec<TreeEntry>), ApiError> {
    let node = resolve::root(state, project, package, digest).await?;
    let mut resolved = resolve::snapshot_chain(state, node, None, guards).await?;
    disable_draft_cache(&mut resolved);
    finish(state, digest.clone(), resolved).await
}

pub(super) struct ObservedDraft {
    pub(super) hops: Vec<LinkHop>,
    pub(super) expansion: Option<PendingDraftExpansion>,
}

pub(super) enum DraftView {
    Observe,
    Receipt,
    ServiceInput,
}

pub(super) struct DraftExpansion {
    pub(super) link: CommitLink,
    pub(super) files: Vec<TreeEntry>,
    pub(super) replayable: bool,
}

pub(super) struct PendingDraftExpansion {
    chain: resolve::Chain,
    replayable: bool,
}

impl PendingDraftExpansion {
    pub(super) async fn materialize(
        self,
        state: &SrcstoreState,
    ) -> Result<Option<DraftExpansion>, ApiError> {
        // Keep existing target link caches for a replayable pin; the outer
        // draft has no package ID and is registered in the commit transaction.
        let (xsrcmd5, _, files) = materialize(state, self.chain).await?;
        Ok(files.ok().map(|files| DraftExpansion {
            link: CommitLink {
                srcmd5: digest_marker(&files, PseudoEntry::Link)
                    .expect("a materialized draft link has a /LINK marker"),
                xsrcmd5,
            },
            files,
            replayable: self.replayable,
        }))
    }
}

pub(super) async fn observe_draft(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    entries: &[TreeEntry],
    guards: &mut Guards,
    view: DraftView,
) -> Result<ObservedDraft, ApiError> {
    let digest = crate::manifest::tree_digest(entries);
    let mut resolved =
        resolve::draft_chain(state, project, package, None, &digest, entries, guards).await?;
    let replayable = resolved.service.is_none();
    let materialize = match view {
        DraftView::Observe => false,
        DraftView::Receipt => replayable,
        DraftView::ServiceInput => true,
    };
    if materialize && !replayable {
        // Unlike a receipt, a service input may use an unpublished target.
        // Do not publish intermediate expansions of such an input.
        disable_draft_cache(&mut resolved);
    }
    let expansion = match resolved.outcome {
        resolve::Outcome::Ready(chain) if materialize => {
            Some(PendingDraftExpansion { chain, replayable })
        }
        _ => None,
    };
    Ok(ObservedDraft {
        hops: resolved.hops,
        expansion,
    })
}

fn disable_draft_cache(resolved: &mut resolve::Resolution) {
    if let resolve::Outcome::Ready(chain) = &mut resolved.outcome {
        for link in &mut chain.links {
            link.local.id = None;
        }
    }
}

/// Computes the exact pre-service linked tree before the draft revision is inserted.
pub(super) async fn expand_service_draft(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    package_id: i64,
    srcmd5: &SrcMd5,
    entries: &[TreeEntry],
) -> Result<ExpandResponse, ApiError> {
    let resolved = resolve::draft_chain(
        state,
        project,
        package,
        Some(package_id),
        srcmd5,
        entries,
        &mut Guards::default(),
    )
    .await?;
    finish(state, srcmd5.clone(), resolved)
        .await
        .map(|(response, _)| response)
}

/// Expands the destination tree without treating a predecessor as the prospective package.
pub(super) async fn expand_unregistered_draft(
    state: &SrcstoreState,
    preview: &MutationPreview,
    srcmd5: &SrcMd5,
    entries: &[TreeEntry],
    guards: &mut Guards,
) -> Result<(ExpandResponse, Vec<TreeEntry>), ApiError> {
    let resolved = resolve::collaboration_chain(state, preview, srcmd5, entries, guards).await?;
    finish(state, srcmd5.clone(), resolved).await
}

/// Reads a bounded service or link definition and verifies its stored content.
pub(super) async fn read_plan_blob(
    state: &SrcstoreState,
    package: &PackageName,
    entry: &TreeEntry,
    limit: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    files::read_blob(state, blob::Location::local(state, package), entry, limit).await
}

async fn finish(
    state: &SrcstoreState,
    requested: SrcMd5,
    resolved: resolve::Resolution,
) -> Result<(ExpandResponse, Vec<TreeEntry>), ApiError> {
    let resolve::Resolution {
        outcome,
        hops,
        service,
        ..
    } = resolved;
    let chain = match outcome {
        resolve::Outcome::Ready(chain) => chain,
        resolve::Outcome::LinkError(error) => {
            return Ok((
                ExpandResponse {
                    xsrcmd5: requested,
                    vrev: None,
                    verifymd5: None,
                    hops,
                    service,
                    error: Some(error),
                },
                Vec::new(),
            ));
        }
        resolve::Outcome::ServiceBlocked(service) => {
            return Ok((
                ExpandResponse {
                    xsrcmd5: requested,
                    vrev: None,
                    verifymd5: None,
                    hops,
                    service: Some(service),
                    error: None,
                },
                Vec::new(),
            ));
        }
    };
    let vrev = chain.vrev.clone();
    let (digest, _, expanded) = materialize(state, chain).await?;
    let (verifymd5, error, entries) = match expanded {
        Ok(entries) => (Some(verify_digest(&entries)), None, entries),
        Err(error) => (None, Some(error), Vec::new()),
    };
    Ok((
        ExpandResponse {
            xsrcmd5: digest,
            vrev,
            verifymd5,
            hops,
            service,
            error,
        },
        entries,
    ))
}

pub(super) async fn materialize(
    state: &SrcstoreState,
    chain: resolve::Chain,
) -> Result<(SrcMd5, resolve::Node, Expanded), ApiError> {
    let (digest, mut leaf, mut steps) = steps(chain);
    let cached = match steps.last() {
        Some(root) => cached_result(state, root).await?,
        None => None,
    };
    if let Some(cached) = cached {
        let root = steps.pop().expect("matched the last expansion step");
        return Ok((digest, root.local, cached));
    }
    let mut expanded = Ok(std::mem::take(&mut leaf.entries));
    let mut target = leaf;
    for step in steps {
        expanded =
            expanded.map_err(|error| format!("{}/{}: {error}", target.project, target.package));
        expanded = expand_step(state, &step, &target, expanded).await?;
        target = step.local;
    }
    Ok((digest, target, expanded))
}

pub(super) async fn materialize_pure(
    state: &SrcstoreState,
    chain: resolve::Chain,
) -> Result<(SrcMd5, resolve::Node, PureExpanded), ApiError> {
    let (digest, mut target, mut steps) = steps(chain);
    let cache = state.ephemeral_expansions();
    let sources: Arc<[_]> = if steps.is_empty() {
        Arc::from([])
    } else {
        std::iter::once(&target)
            .chain(steps.iter().map(|step| &step.local))
            .map(ephemeral::PhysicalSource::from)
            .collect()
    };
    let key = |step: &Step| {
        step.local.id.map(|package_id| ephemeral::Key {
            package_id,
            digest: step.xsrcmd5.clone(),
            sources: sources.clone(),
        })
    };
    // A cached outer step makes the inner materialization unnecessary. All
    // targets were already resolved and checked before entering this function.
    let mut hit = None;
    for (index, step) in steps.iter().enumerate().rev() {
        if let Some(cached) = cached_result(state, step).await? {
            hit = Some((
                index,
                Arc::new(cached.map(|entries| with_origins(entries, &step.local))),
            ));
            break;
        }
        if let Some(key) = key(step)
            && let Some(cached) = cache.get(&key).await
        {
            hit = Some((index, cached));
            break;
        }
    }
    let mut expanded = if let Some((index, result)) = hit {
        steps.drain(..index);
        target = steps.remove(0).local;
        result
    } else {
        Arc::new(Ok(with_origins(
            std::mem::take(&mut target.entries),
            &target,
        )))
    };
    for step in steps {
        let compute = async {
            let result = match expanded.as_ref() {
                Ok(tree) => files::apply_pure(state, &step, &target, tree).await?,
                Err(error) => Err(format!("{}/{}: {error}", target.project, target.package)),
            };
            Ok(result
                .map(|(mut entries, origins)| {
                    add_markers(&step, &mut entries);
                    (entries, origins)
                })
                .map_err(|error| {
                    if step.local.id.is_some() {
                        last_error_line(&error)
                    } else {
                        error
                    }
                }))
        };
        expanded = match key(&step) {
            Some(key) => cache.get_or_compute(key, compute).await?,
            None => Arc::new(compute.await?),
        };
        target = step.local;
    }
    Ok((digest, target, Arc::unwrap_or_clone(expanded)))
}

fn with_origins(entries: Vec<TreeEntry>, node: &resolve::Node) -> PureTree {
    let origins = entries
        .iter()
        .filter_map(|entry| match entry {
            TreeEntry::File { name, .. } => Some((name.clone(), Origin::stored(node))),
            _ => None,
        })
        .collect();
    (entries, origins)
}

fn steps(chain: resolve::Chain) -> (SrcMd5, resolve::Node, Vec<Step>) {
    let resolve::Chain { links, leaf, .. } = chain;
    let mut digest = leaf.srcmd5.clone();
    let mut steps = Vec::with_capacity(links.len());
    for resolve::ResolvedLink {
        local,
        spec,
        branch_base,
    } in links.into_iter().rev()
    {
        let xsrcmd5 = link_digest(&digest, &local.srcmd5);
        steps.push(Step {
            local,
            spec,
            branch_base,
            inner: digest,
            xsrcmd5: xsrcmd5.clone(),
        });
        digest = xsrcmd5;
    }
    (digest, leaf, steps)
}

struct Step {
    local: resolve::Node,
    spec: Link,
    branch_base: Option<Vec<TreeEntry>>,
    inner: SrcMd5,
    xsrcmd5: SrcMd5,
}

fn add_markers(step: &Step, entries: &mut Vec<TreeEntry>) {
    entries.push(pseudo(PseudoEntry::Link, &step.inner));
    entries.push(pseudo(PseudoEntry::Local, &step.local.srcmd5));
}

async fn expand_step(
    state: &SrcstoreState,
    step: &Step,
    target: &resolve::Node,
    inner: Expanded,
) -> Result<Expanded, ApiError> {
    let Some(id) = step.local.id else {
        return match inner {
            Ok(entries) => {
                Ok(files::apply(state, step, target, entries)
                    .await?
                    .map(|mut entries| {
                        add_markers(step, &mut entries);
                        entries
                    }))
            }
            Err(error) => Ok(Err(error)),
        };
    };
    let key = (id, step.xsrcmd5.clone());
    let flight = Flight::join(&key);
    let _gate = flight.gate.lock().await;
    if let Some(cached) = cached_result(state, step).await? {
        return Ok(cached);
    }
    let result = match inner {
        Ok(entries) => files::apply(state, step, target, entries).await?,
        Err(error) => Err(error),
    };

    let (entries, error) = match result {
        Ok(mut entries) => {
            add_markers(step, &mut entries);
            (entries, None)
        }
        Err(error) => {
            let summary = last_error_line(&error);
            let entry = files::write_blob(
                state,
                &step.local,
                "_linkerror"
                    .parse()
                    .expect("_linkerror is a valid filename"),
                format!(
                    "{LINK_ERROR_HEADER}{} {}\n{error}\n",
                    step.inner, step.local.srcmd5
                )
                .into_bytes(),
            )
            .await?;
            (vec![entry], Some(summary))
        }
    };
    let mut tx = state.db().pool().begin().await.map_err(database_error)?;
    PgSources
        .put_tree(&mut tx, id, &step.xsrcmd5, &entries)
        .await
        .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    Ok(match error {
        Some(error) => Err(error),
        None => Ok(entries),
    })
}

async fn cached_result(state: &SrcstoreState, step: &Step) -> Result<Option<Expanded>, ApiError> {
    let Some(id) = step.local.id else {
        return Ok(None);
    };
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let Some(entries) = PgSources
        .get_tree(&mut conn, id, &step.xsrcmd5)
        .await
        .map_err(database_error)?
    else {
        return Ok(None);
    };
    drop(conn);
    if digest_marker(&entries, PseudoEntry::Link).as_ref() == Some(&step.inner)
        && digest_marker(&entries, PseudoEntry::Local).as_ref() == Some(&step.local.srcmd5)
    {
        return Ok(Some(Ok(entries)));
    }
    if let [entry @ TreeEntry::File { name, .. }] = entries.as_slice()
        && name.as_str() == "_linkerror"
    {
        let text = read_link_error(state, step.local.location(), entry).await?;
        return Ok(Some(Err(last_error_line(&text))));
    }
    Err(corrupt_tree("expanded tree disagrees with link digests"))
}

fn last_error_line(error: &str) -> String {
    error
        .lines()
        .next_back()
        .filter(|line| !line.is_empty())
        .unwrap_or("unknown error")
        .to_owned()
}

// Error trees have no pseudo entries. Keep their provenance in the diagnostic
// so an explicit request for the expanded digest can still recheck target access.
const LINK_ERROR_HEADER: &str = "link tree: ";

async fn read_link_error(
    state: &SrcstoreState,
    location: blob::Location<'_>,
    entry: &TreeEntry,
) -> Result<String, ApiError> {
    let bytes = files::read_blob(state, location, entry, files::MAX_TEXT_BYTES)
        .await?
        .ok_or_else(|| corrupt_tree("cached link error exceeds its size limit"))?;
    String::from_utf8(bytes)
        .map_err(|error| corrupt_tree(format_args!("invalid cached link error: {error}")))
}

async fn expanded_error_markers(
    state: &SrcstoreState,
    location: blob::Location<'_>,
    entry: &TreeEntry,
) -> Result<(SrcMd5, SrcMd5), ApiError> {
    let text = read_link_error(state, location, entry).await?;
    let markers = text
        .lines()
        .next()
        .and_then(|line| line.strip_prefix(LINK_ERROR_HEADER))
        .and_then(|line| line.split_once(' '))
        .and_then(|(link, local)| Some((link.parse().ok()?, local.parse().ok()?)));
    markers.ok_or_else(|| corrupt_tree("cached link error lacks link tree provenance"))
}

fn pseudo(kind: PseudoEntry, digest: &SrcMd5) -> TreeEntry {
    let md5 = Md5::try_from(digest.as_str()).expect("links use 32-digit MD5 checksums");
    TreeEntry::Pseudo { kind, md5 }
}

fn digest_marker(entries: &[TreeEntry], kind: PseudoEntry) -> Option<SrcMd5> {
    entries.iter().find_map(|entry| match entry {
        TreeEntry::Pseudo { kind: found, md5 } if *found == kind => Some(md5.clone().into()),
        _ => None,
    })
}

fn database_error(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "source link database operation failed");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "database_error",
        "source metadata lookup failed",
    )
}

pub(super) fn corrupt_tree(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "invalid stored source link tree");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "invalid_source_tree",
        "stored source tree is inconsistent",
    )
}
