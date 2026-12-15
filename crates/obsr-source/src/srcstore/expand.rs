use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, Weak};

use axum::Json;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use obsr_db::source::revisions::{PgSources, PseudoEntry, SourceRepository, TreeEntry};
use obsr_model::types::{Md5, PackageName, ProjectName, SrcMd5};
use obsr_model::xml::Link;
use obsr_storage_client::server::auth::ServiceCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{ExpandRequest, ExpandResponse};

use super::SrcstoreState;
use super::routes::invalid_path;
use crate::manifest::{link_digest, verify_digest};

mod files;
mod resolve;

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
    finish(state, request.srcmd5, resolved).await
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
    let resolved =
        resolve::draft_chain(state, project, package, package_id, srcmd5, entries).await?;
    finish(state, srcmd5.clone(), resolved).await
}

/// Reads a bounded service or link definition and verifies its stored content.
pub(super) async fn read_plan_blob(
    state: &SrcstoreState,
    package: &PackageName,
    entry: &TreeEntry,
    limit: u64,
) -> Result<Option<Vec<u8>>, ApiError> {
    let workspace = files::Workspace::acquire().await;
    files::read_blob(state, package, entry, limit, &workspace).await
}

async fn finish(
    state: &SrcstoreState,
    requested: SrcMd5,
    resolved: resolve::Resolution,
) -> Result<ExpandResponse, ApiError> {
    let resolve::Resolution {
        outcome,
        hops,
        service,
    } = resolved;
    let chain = match outcome {
        resolve::Outcome::Ready(chain) => chain,
        resolve::Outcome::LinkError(error) => {
            return Ok(ExpandResponse {
                xsrcmd5: requested,
                vrev: None,
                verifymd5: None,
                hops,
                service,
                error: Some(error),
            });
        }
        resolve::Outcome::ServiceBlocked(service) => {
            return Ok(ExpandResponse {
                xsrcmd5: requested,
                vrev: None,
                verifymd5: None,
                hops,
                service: Some(service),
                error: None,
            });
        }
    };
    let resolve::Chain { links, leaf, vrev } = chain;
    let mut digest = leaf.srcmd5;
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

    let expanded = if let Some(root) = steps.last()
        && let Some(cached) = cached_result(state, root).await?
    {
        cached
    } else {
        let mut target_project = &leaf.project;
        let mut target_package = &leaf.package;
        let mut expanded = Ok(leaf.entries);
        for step in &steps {
            expanded =
                expanded.map_err(|error| format!("{target_project}/{target_package}: {error}"));
            expanded = expand_step(state, step, target_package, expanded).await?;
            target_project = &step.local.project;
            target_package = &step.local.package;
        }
        expanded
    };
    let (verifymd5, error) = match expanded {
        Ok(entries) => (Some(verify_digest(&entries)), None),
        Err(error) => (None, Some(error)),
    };
    Ok(ExpandResponse {
        xsrcmd5: digest,
        vrev,
        verifymd5,
        hops,
        service,
        error,
    })
}

struct Step {
    local: resolve::Node,
    spec: Link,
    branch_base: Option<Vec<TreeEntry>>,
    inner: SrcMd5,
    xsrcmd5: SrcMd5,
}

impl Step {
    fn id(&self) -> i64 {
        self.local
            .id
            .expect("only persisted trees can contain _link")
    }
}

async fn expand_step(
    state: &SrcstoreState,
    step: &Step,
    target_package: &PackageName,
    inner: Expanded,
) -> Result<Expanded, ApiError> {
    let key = (step.id(), step.xsrcmd5.clone());
    let flight = Flight::join(&key);
    let _gate = flight.gate.lock().await;
    if let Some(cached) = cached_result(state, step).await? {
        return Ok(cached);
    }
    let result = match inner {
        Ok(entries) => files::apply(state, step, target_package, entries).await?,
        Err(error) => Err(error),
    };

    let (entries, error) = match result {
        Ok(mut entries) => {
            entries.push(pseudo(PseudoEntry::Link, &step.inner));
            entries.push(pseudo(PseudoEntry::Local, &step.local.srcmd5));
            (entries, None)
        }
        Err(error) => {
            let summary = last_error_line(&error);
            let entry = files::write_blob(
                state,
                &step.local.package,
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
        .put_tree(&mut tx, step.id(), &step.xsrcmd5, &entries)
        .await
        .map_err(database_error)?;
    tx.commit().await.map_err(database_error)?;
    Ok(match error {
        Some(error) => Err(error),
        None => Ok(entries),
    })
}

async fn cached_result(state: &SrcstoreState, step: &Step) -> Result<Option<Expanded>, ApiError> {
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let Some(entries) = PgSources
        .get_tree(&mut conn, step.id(), &step.xsrcmd5)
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
        let text = read_link_error(state, &step.local.package, entry).await?;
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
    package: &PackageName,
    entry: &TreeEntry,
) -> Result<String, ApiError> {
    let workspace = files::Workspace::acquire().await;
    let bytes = files::read_blob(state, package, entry, files::MAX_TEXT_BYTES, &workspace)
        .await?
        .ok_or_else(|| corrupt_tree("cached link error exceeds its size limit"))?;
    String::from_utf8(bytes)
        .map_err(|error| corrupt_tree(format_args!("invalid cached link error: {error}")))
}

async fn expanded_error_markers(
    state: &SrcstoreState,
    package: &PackageName,
    entry: &TreeEntry,
) -> Result<(SrcMd5, SrcMd5), ApiError> {
    let text = read_link_error(state, package, entry).await?;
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

fn corrupt_tree(error: impl std::fmt::Display) -> ApiError {
    tracing::error!(%error, "invalid stored source link tree");
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "invalid_source_tree",
        "stored source tree is inconsistent",
    )
}
