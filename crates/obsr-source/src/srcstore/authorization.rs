//! Authorization facts for prospective package source trees.

use axum::http::StatusCode;
use obsr_db::source::revisions::TreeEntry;
use obsr_model::types::{MultibuildName, PackageName, ProjectName, RepoName};
use obsr_storage_client::BlobInfo;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::{CommitCandidate, CommitCandidateKind, CommitRepositoryMap, LinkHop};
use serde::Deserialize;

use super::SrcstoreState;
use super::expand::read_plan_blob;
use super::snapshot::{self, Guards, Selection};
use super::state::database_error;

const MAX_AGGREGATE_BYTES: u64 = 64 * 1024;
const MAX_AGGREGATE_INPUTS: usize = 1024;

// These are the aggregate selectors used to resolve protected objects. Format
// and build-policy validation itself belongs to the candidate's consumer.
#[derive(Deserialize)]
#[serde(rename = "aggregatelist")]
struct AggregateList {
    #[serde(default)]
    aggregate: Vec<Aggregate>,
}

#[derive(Deserialize)]
struct Aggregate {
    #[serde(rename = "@project")]
    project: Option<ProjectName>,
    #[serde(rename = "package", default)]
    packages: Vec<MultibuildName>,
    #[serde(rename = "repository", default)]
    repositories: Vec<RepositoryMap>,
}

#[derive(Deserialize)]
struct RepositoryMap {
    #[serde(rename = "@source")]
    source: Option<RepoName>,
    #[serde(rename = "@target")]
    target: Option<RepoName>,
}

fn invalid_aggregate() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "validation_failed",
        "could not resolve the aggregate source definition",
    )
}

pub(super) async fn candidate(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    kind: CommitCandidateKind,
    tree: &[TreeEntry],
    links: Vec<LinkHop>,
    guards: &mut Guards,
) -> Result<CommitCandidate, ApiError> {
    let mut link = None;
    let mut aggregate = None;
    let mut multibuild = None;
    let mut repositories = Vec::new();
    for entry in tree {
        let TreeEntry::File {
            name,
            md5,
            sha256,
            size,
        } = entry
        else {
            continue;
        };
        let slot = match name.as_str() {
            "_link" => &mut link,
            "_aggregate" => {
                repositories = aggregate_inputs(state, project, package, entry, guards).await?;
                &mut aggregate
            }
            "_multibuild" => &mut multibuild,
            _ => continue,
        };
        *slot = Some(BlobInfo {
            md5: md5.clone(),
            sha256: sha256.clone(),
            size: *size,
        });
    }
    Ok(CommitCandidate {
        kind,
        link,
        aggregate,
        multibuild,
        links,
        repositories,
    })
}

async fn aggregate_inputs(
    state: &SrcstoreState,
    project: &ProjectName,
    package: &PackageName,
    entry: &TreeEntry,
    guards: &mut Guards,
) -> Result<Vec<CommitRepositoryMap>, ApiError> {
    let bytes = read_plan_blob(state, package, entry, MAX_AGGREGATE_BYTES)
        .await?
        .ok_or_else(invalid_aggregate)?;
    let manifest: AggregateList =
        obsr_model::xml::from_str(str::from_utf8(&bytes).map_err(|_| invalid_aggregate())?)
            .map_err(|_| invalid_aggregate())?;
    if manifest
        .aggregate
        .iter()
        .map(|entry| 1 + entry.packages.len() + entry.repositories.len())
        .sum::<usize>()
        > MAX_AGGREGATE_INPUTS
    {
        return Err(invalid_aggregate());
    }
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let mut mappings = Vec::new();
    for entry in manifest.aggregate {
        let source = entry.project.as_ref().unwrap_or(project);
        snapshot::lookup_project(&mut conn, source, guards).await?;
        for name in entry.packages {
            let base = name.as_str().split(':').next().expect("at least one part");
            let base = PackageName::try_from(base).map_err(|_| invalid_aggregate())?;
            if let Some(id) =
                snapshot::lookup_package_exact(&mut conn, source, &base, guards).await?
            {
                let input = snapshot::read_revision(&mut conn, id, &Selection::Latest).await?;
                guards.revision(id, &Selection::Latest, &input);
            }
        }
        let to = guards.project_meta(project);
        let from = guards.project_meta(source);
        let known = |meta: Option<&obsr_db::source::projects::ProjectMetaSpec>, repo: &RepoName| {
            meta.is_some_and(|meta| meta.children.repositories.iter().any(|r| &r.name == repo))
        };
        for repo in to.into_iter().flat_map(|meta| &meta.children.repositories) {
            if !entry.repositories.iter().any(|map| {
                map.target
                    .as_ref()
                    .is_none_or(|target| target == &repo.name)
            }) {
                if mappings.len() == MAX_AGGREGATE_INPUTS {
                    return Err(invalid_aggregate());
                }
                mappings.push(CommitRepositoryMap {
                    project: source.clone(),
                    source: Some(repo.name.clone()),
                    target: Some(repo.name.clone()),
                    source_exists: Some(known(from, &repo.name)),
                    target_exists: Some(true),
                });
            }
        }
        if mappings.len() + entry.repositories.len() > MAX_AGGREGATE_INPUTS {
            return Err(invalid_aggregate());
        }
        mappings.extend(
            entry
                .repositories
                .into_iter()
                .map(|map| CommitRepositoryMap {
                    project: source.clone(),
                    source_exists: map.source.as_ref().map(|name| known(from, name)),
                    target_exists: map.target.as_ref().map(|name| known(to, name)),
                    source: map.source,
                    target: map.target,
                }),
        );
    }
    Ok(mappings)
}
