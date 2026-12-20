//! Authorization facts for prospective package source trees.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PageLimit, ProjectMetaSpec};
use obsr_db::source::revisions::TreeEntry;
use obsr_model::types::{MultibuildName, PackageName, ProjectName, RepoName, Sha256};
use obsr_storage_client::BlobInfo;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::collaboration::{
    AggregateCandidate, AggregateInput, MAX_AGGREGATE_BYTES, SourcePackage,
};
use obsr_storage_client::v1::{CommitCandidate, CommitCandidateKind, CommitRepositoryMap, LinkHop};
use serde::Deserialize;
use sqlx::PgConnection;

use super::SrcstoreState;
use super::collaboration::{conflict, hash};
use super::expand::read_plan_blob;
use super::snapshot::{self, Guards, Selection};
use super::state::database_error;

const MAX_AGGREGATE_INPUTS: usize = 1024;
// Bound the expansion of repository-wide producer selectors.
const MAX_COLLABORATION_PACKAGES: usize = 4096;

// These are the aggregate selectors used to resolve protected objects. Format
// and build-policy validation itself belongs to the candidate's consumer.
#[derive(Deserialize)]
enum AggregateDocument {
    #[serde(rename = "aggregatelist")]
    List(AggregateList),
}

#[derive(Deserialize)]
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
                let bytes = read_aggregate(state, package, entry).await?;
                repositories = aggregate_inputs(state, project, &bytes, None, guards).await?;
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

/// Package membership is fenced separately from per-package and project observations.
#[derive(Debug, Default)]
pub(super) struct AggregateMembership(BTreeMap<i64, Sha256>);

impl AggregateMembership {
    pub(super) async fn is_current(&self, conn: &mut PgConnection) -> Result<bool, ApiError> {
        for (&project, previous) in &self.0 {
            let Some(names) = live_package_names(conn, project).await? else {
                return Ok(false);
            };
            if &package_names_digest(&names) != previous {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

struct CollaborationInputs<'a> {
    project_meta: &'a ProjectMetaSpec,
    inputs: Vec<AggregateInput>,
    membership: AggregateMembership,
}

pub(super) async fn collaboration_candidate(
    state: &SrcstoreState,
    target: &SourcePackage,
    project_meta: &ProjectMetaSpec,
    tree: &[TreeEntry],
    guards: &mut Guards,
) -> Result<(AggregateCandidate, AggregateMembership), ApiError> {
    let Some(
        entry @ TreeEntry::File {
            md5, sha256, size, ..
        },
    ) = tree.iter().find(|entry| entry.name() == "_aggregate")
    else {
        return Ok((AggregateCandidate::Absent, AggregateMembership::default()));
    };
    let bytes = read_aggregate(state, &target.package, entry).await?;
    let mut reads = CollaborationInputs {
        project_meta,
        inputs: Vec::new(),
        membership: AggregateMembership::default(),
    };
    let repositories =
        aggregate_inputs(state, &target.project, &bytes, Some(&mut reads), guards).await?;
    Ok((
        AggregateCandidate::Present {
            blob: BlobInfo {
                md5: md5.clone(),
                sha256: sha256.clone(),
                size: *size,
            },
            bytes,
            inputs: reads.inputs,
            repositories,
        },
        reads.membership,
    ))
}

async fn read_aggregate(
    state: &SrcstoreState,
    package: &PackageName,
    entry: &TreeEntry,
) -> Result<Vec<u8>, ApiError> {
    read_plan_blob(state, package, entry, MAX_AGGREGATE_BYTES)
        .await?
        .ok_or_else(invalid_aggregate)
}

async fn aggregate_inputs(
    state: &SrcstoreState,
    project: &ProjectName,
    bytes: &[u8],
    mut collaboration: Option<&mut CollaborationInputs<'_>>,
    guards: &mut Guards,
) -> Result<Vec<CommitRepositoryMap>, ApiError> {
    let AggregateDocument::List(manifest) =
        obsr_model::xml::from_str(str::from_utf8(bytes).map_err(|_| invalid_aggregate())?)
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
        let source_row = snapshot::lookup_project(&mut conn, source, guards).await?;
        if entry.packages.is_empty()
            && let Some(reads) = collaboration.as_deref_mut()
            && let Some(row) = source_row
        {
            let names = live_package_names(&mut conn, row.id)
                .await?
                .ok_or_else(invalid_aggregate)?;
            let digest = package_names_digest(&names);
            match reads.membership.0.entry(row.id) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(digest);
                }
                std::collections::btree_map::Entry::Occupied(slot) if slot.get() != &digest => {
                    return Err(conflict());
                }
                std::collections::btree_map::Entry::Occupied(_) => {}
            }
            if reads.inputs.len() + names.len() > MAX_COLLABORATION_PACKAGES {
                return Err(invalid_aggregate());
            }
            for package in names {
                observe_package(&mut conn, source, &package, guards).await?;
                reads.inputs.push(AggregateInput {
                    project: source.clone(),
                    package: String::from(package)
                        .try_into()
                        .map_err(|_| invalid_aggregate())?,
                });
            }
        }
        for name in entry.packages {
            let producer = name.as_str();
            let base = if producer.starts_with("_product:") || producer.starts_with("_patchinfo:") {
                producer
            } else {
                producer.rsplit_once(':').map_or(producer, |(base, _)| base)
            };
            let base = PackageName::try_from(base).map_err(|_| invalid_aggregate())?;
            observe_package(&mut conn, source, &base, guards).await?;
            if let Some(reads) = collaboration.as_deref_mut() {
                if reads.inputs.len() == MAX_COLLABORATION_PACKAGES {
                    return Err(invalid_aggregate());
                }
                reads.inputs.push(AggregateInput {
                    project: source.clone(),
                    package: name,
                });
            }
        }
        let to = collaboration
            .as_deref()
            .map(|reads| reads.project_meta)
            .or_else(|| guards.project_meta(project));
        let from = if source == project {
            to
        } else {
            guards.project_meta(source)
        };
        let known = |meta: Option<&ProjectMetaSpec>, repo: &RepoName| {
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

async fn observe_package(
    conn: &mut PgConnection,
    project: &ProjectName,
    package: &PackageName,
    guards: &mut Guards,
) -> Result<(), ApiError> {
    if let Some(id) = snapshot::lookup_package_exact(conn, project, package, guards).await? {
        let input = snapshot::read_revision(conn, id, &Selection::Latest).await?;
        guards.revision(id, &Selection::Latest, &input);
    }
    Ok(())
}

async fn live_package_names(
    conn: &mut PgConnection,
    project: i64,
) -> Result<Option<Vec<PackageName>>, ApiError> {
    let mut names = Vec::new();
    loop {
        let remaining = MAX_COLLABORATION_PACKAGES - names.len();
        if remaining == 0 {
            return Ok(None);
        }
        let limit = remaining.min(usize::from(PageLimit::MAX));
        let page = PgPackages
            .list_live_names_page(
                conn,
                project,
                names.last(),
                PageLimit::new(limit as u16).expect("bounded nonempty page"),
            )
            .await
            .map_err(database_error)?;
        names.extend(page.items);
        if page.next_after.is_none() {
            return Ok(Some(names));
        }
    }
}

fn package_names_digest(names: &[PackageName]) -> Sha256 {
    hash(format_args!("{names:?}"))
}
