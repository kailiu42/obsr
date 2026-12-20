//! Controls on package source writes, including immutable commit candidates.

use std::collections::HashSet;

use obsr_backend::source::{
    CommitCandidate, CommitControl, SourceErrorKind, SourceServiceError, UploadFile, UploadTarget,
};
use obsr_db::source::{
    meta::RepositorySpec,
    packages::{PackageRepository, PgPackages},
    projects::{PageLimit, PgProjects, ProjectError, ProjectRepository},
};
use obsr_model::types::{Arch, FileName, MultibuildName, PackageName, ProjectName, RepoName};
use serde::{Deserialize, Serialize};

use crate::{
    app::AppState,
    authz::{Denial, ModifyPackage, PackageScope, Subject},
    error::ApiError,
    source::services,
};

use super::links::{self, TargetAccess};

// Match G's aggregate manifest and resolution limits.
pub(crate) const MAX_AGGREGATE_BYTES: usize = 64 * 1024;
const MAX_AGGREGATE_ITEMS: usize = 1024;
const MAX_RESOLVED_INPUTS: usize = 4096;

#[derive(Deserialize, Serialize)]
#[serde(rename = "aggregatelist")]
struct AggregateList {
    #[serde(rename = "@resign", skip_serializing_if = "Option::is_none")]
    resign: Option<String>,
    #[serde(default)]
    aggregate: Vec<Aggregate>,
}

#[derive(Deserialize, Serialize)]
struct Aggregate {
    #[serde(rename = "@project", skip_serializing_if = "Option::is_none")]
    project: Option<ProjectName>,
    #[serde(rename = "@arch", skip_serializing_if = "Option::is_none")]
    arch: Option<Arch>,
    #[serde(rename = "@sourcearch", skip_serializing_if = "Option::is_none")]
    source_arch: Option<Arch>,
    #[serde(default, rename = "package")]
    packages: Vec<MultibuildName>,
    #[serde(default, rename = "repository")]
    repositories: Vec<RepositoryMap>,
    #[serde(default, rename = "binary")]
    binaries: Vec<FileName>,
    #[serde(default, rename = "binaryarch")]
    binary_arches: Vec<Arch>,
    #[serde(rename = "nosources", skip_serializing_if = "Option::is_none")]
    no_sources: Option<String>,
    #[serde(rename = "noupdateinfo", skip_serializing_if = "Option::is_none")]
    no_updateinfo: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct RepositoryMap {
    #[serde(rename = "@source", skip_serializing_if = "Option::is_none")]
    source: Option<RepoName>,
    #[serde(rename = "@target", skip_serializing_if = "Option::is_none")]
    target: Option<RepoName>,
}

impl AggregateList {
    fn parse(bytes: &[u8]) -> Result<Self, SourceServiceError> {
        if bytes.len() > MAX_AGGREGATE_BYTES {
            return Err(invalid_aggregate("Aggregate definition is too large"));
        }
        let text = str::from_utf8(bytes)
            .map_err(|_| invalid_aggregate("Aggregate definition must be UTF-8"))?;
        let manifest: Self = obsr_model::xml::from_str_strict(text)
            .map_err(|_| invalid_aggregate("Invalid aggregate XML"))?;
        if manifest.aggregate.is_empty() {
            return Err(invalid_aggregate("Aggregate definition has no entries"));
        }
        if !matches!(
            manifest.resign.as_deref(),
            None | Some("true" | "false" | "1" | "0")
        ) {
            return Err(invalid_aggregate("Aggregate resign must be a boolean"));
        }
        let mut total = 0;
        for entry in &manifest.aggregate {
            total += 1
                + entry.packages.len()
                + entry.repositories.len()
                + entry.binaries.len()
                + entry.binary_arches.len();
            if total > MAX_AGGREGATE_ITEMS {
                return Err(invalid_aggregate("Aggregate contains too many entries"));
            }
            if entry
                .packages
                .iter()
                .any(|name| name.as_str() == "_repository")
            {
                return Err(invalid_aggregate(
                    "Aggregate cannot use volatile repository uploads",
                ));
            }
        }
        Ok(manifest)
    }
}

pub(super) async fn preflight(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
    upload: &UploadFile<'_>,
    bytes: &[u8],
) -> Result<(), ApiError> {
    let raw = upload.target == UploadTarget::Repository;
    if upload.name.as_str() == "_link" {
        let link = links::parse_link(bytes)?;
        if raw {
            // A missing local package can come from a project link. A blob
            // upload does not resolve that tree; the candidate check will.
            links::declared_access(
                state,
                &subject.uncached(),
                (&target.project, &target.package),
                &link,
            )
            .await?;
        }
    } else {
        let manifest = AggregateList::parse(bytes)?;
        if raw {
            authorize_aggregate(
                state,
                &subject.uncached(),
                &target.project,
                target.project_id,
                &manifest,
            )
            .await?;
        }
    }
    Ok(())
}

pub(crate) async fn validate_candidate(
    state: &AppState,
    subject: &Subject,
    target: &ModifyPackage,
    candidate: &CommitCandidate<'_>,
) -> Result<(), SourceServiceError> {
    let control = CommitControl::Link;
    if let Some(info) = candidate.control(control) {
        if info.size > state.max_body_size as u64 {
            return Err(links::invalid_link("Source link is too large"));
        }
        let bytes = candidate.read_control(control, info.sha256).await?;
        let link = links::parse_link(&bytes)?;
        let mut has_hop = false;
        for hop in candidate.links() {
            has_hop = true;
            if let Some(id) = hop.package_id {
                let scope = services::read_package(state, subject, hop.project, hop.package)
                    .await
                    .map_err(services::dependency_error)?;
                if scope.id() != id {
                    return Err(services::stale_candidate());
                }
            }
        }
        // Missing-revision diagnostics can leave no successful hop. Existing
        // names are still checked by the preview observations, not used as a
        // substitute for the physical package when resolution succeeded.
        if !has_hop
            && let TargetAccess::Absent(denial) = links::declared_access(
                state,
                subject,
                (candidate.project(), candidate.package()),
                &link,
            )
            .await
            .map_err(services::dependency_error)?
            && link.missingok.is_none()
        {
            return Err(services::dependency_error(denial));
        }
    }
    let control = CommitControl::Aggregate;
    if let Some(info) = candidate.control(control) {
        if info.size > MAX_AGGREGATE_BYTES as u64 {
            return Err(invalid_aggregate("Aggregate definition is too large"));
        }
        let bytes = candidate.read_control(control, info.sha256).await?;
        let manifest = AggregateList::parse(&bytes)?;
        authorize_aggregate(
            state,
            subject,
            candidate.project(),
            target.project_id,
            &manifest,
        )
        .await?;
    }
    // Storage validates the exact base _multibuild of every candidate, and
    // also validates standalone repository uploads of that filename.
    Ok(())
}

async fn authorize_aggregate(
    state: &AppState,
    subject: &Subject,
    destination: &ProjectName,
    destination_id: i64,
    manifest: &AggregateList,
) -> Result<(), SourceServiceError> {
    let target_repos = repositories(state, destination_id).await?;
    let mut budget = MAX_RESOLVED_INPUTS;
    for entry in &manifest.aggregate {
        let name = entry.project.as_ref().unwrap_or(destination);
        let scope = state
            .authz
            .project(subject, name)
            .await
            .map_err(binary_denial)?;
        if name == destination && scope.id() != destination_id {
            return Err(services::stale_candidate());
        }
        let source_repos;
        let source_repos = if name == destination {
            &target_repos
        } else {
            source_repos = repositories(state, scope.id()).await?;
            &source_repos
        };
        let inputs = entry.binary_inputs(source_repos, &target_repos)?;
        for &(repo, arch) in &inputs {
            scope
                .download_binaries(Some(repo), Some(arch))
                .map_err(binary_denial)?;
        }
        if entry.packages.is_empty() {
            let mut cursor = None;
            loop {
                let page = {
                    let mut connection = state.pool.acquire().await?;
                    PgPackages
                        .list_live_names_page(
                            &mut connection,
                            scope.id(),
                            cursor.as_ref(),
                            PageLimit::new(100).expect("valid aggregate page size"),
                        )
                        .await?
                };
                for package in &page.items {
                    authorize_producer(
                        state,
                        subject,
                        name,
                        scope.id(),
                        package,
                        &inputs,
                        &mut budget,
                    )
                    .await?;
                }
                cursor = page.next_after;
                if cursor.is_none() {
                    break;
                }
            }
        } else {
            let mut seen = HashSet::new();
            for name_with_flavor in &entry.packages {
                let producer = producer_base(name_with_flavor);
                if seen.insert(producer) {
                    let package = producer
                        .parse()
                        .map_err(|_| invalid_aggregate("Invalid aggregate producer"))?;
                    authorize_producer(
                        state,
                        subject,
                        name,
                        scope.id(),
                        &package,
                        &inputs,
                        &mut budget,
                    )
                    .await?;
                }
            }
        }
    }
    Ok(())
}

fn producer_base(producer: &MultibuildName) -> &str {
    // G uses the last colon as the flavor separator, except when the name
    // consists solely of a generated product or patchinfo's source identifier.
    let name = producer.as_str();
    match name.rsplit_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

async fn repositories(
    state: &AppState,
    project_id: i64,
) -> Result<Vec<RepositorySpec>, SourceServiceError> {
    let mut connection = state.pool.acquire().await?;
    let meta = PgProjects
        .load_meta(&mut connection, project_id)
        .await
        .map_err(|error| match error {
            ProjectError::NotFound => services::stale_candidate(),
            _ => error.into(),
        })?;
    Ok(meta.children.repositories)
}

impl Aggregate {
    fn binary_inputs<'a>(
        &'a self,
        sources: &'a [RepositorySpec],
        targets: &'a [RepositorySpec],
    ) -> Result<HashSet<(&'a RepoName, &'a Arch)>, SourceServiceError> {
        let mut inputs = HashSet::new();
        for map in &self.repositories {
            if map
                .source
                .as_ref()
                .is_some_and(|name| !sources.iter().any(|repo| &repo.name == name))
                || map
                    .target
                    .as_ref()
                    .is_some_and(|name| !targets.iter().any(|repo| &repo.name == name))
            {
                return Err(invalid_aggregate(
                    "Aggregate repository mapping does not exist",
                ));
            }
        }
        for target in targets {
            let mut maps = self
                .repositories
                .iter()
                .filter(|map| map.target.as_ref().is_none_or(|name| name == &target.name))
                .peekable();
            let fallback = maps.peek().is_none().then_some(&target.name);
            for name in maps.filter_map(|map| map.source.as_ref()).chain(fallback) {
                let Some(source) = sources.iter().find(|repo| &repo.name == name) else {
                    continue;
                };
                for arch in &target.architectures {
                    if self.arch.as_ref().is_some_and(|selected| selected != arch) {
                        continue;
                    }
                    let arch = self.source_arch.as_ref().unwrap_or(arch);
                    if source.architectures.contains(arch) {
                        inputs.insert((&source.name, arch));
                        if inputs.len() > MAX_RESOLVED_INPUTS {
                            return Err(invalid_aggregate("Aggregate resolves to too many inputs"));
                        }
                    }
                }
            }
        }
        if inputs.is_empty() {
            return Err(invalid_aggregate(
                "Aggregate has no matching source repository",
            ));
        }
        Ok(inputs)
    }
}

async fn authorize_producer(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    project_id: i64,
    package: &PackageName,
    inputs: &HashSet<(&RepoName, &Arch)>,
    budget: &mut usize,
) -> Result<(), SourceServiceError> {
    *budget = budget
        .checked_sub(inputs.len())
        .ok_or_else(|| invalid_aggregate("Aggregate resolves to too many inputs"))?;
    let scope: PackageScope<'_> = state
        .authz
        .package(subject, project, package)
        .await
        .map_err(binary_denial)?;
    if scope.project().id() != project_id {
        return Err(services::stale_candidate());
    }
    scope.source_access().map_err(services::dependency_error)?;
    for &(repo, arch) in inputs {
        scope
            .download_binaries(Some(repo), Some(arch))
            .map_err(binary_denial)?;
    }
    Ok(())
}

fn invalid_aggregate(summary: &'static str) -> SourceServiceError {
    SourceServiceError::new(SourceErrorKind::BadRequest, "validation_failed", summary)
}

fn binary_denial(denial: Denial) -> SourceServiceError {
    if matches!(denial, Denial::Unavailable) {
        return services::dependency_error(denial);
    }
    SourceServiceError::new(
        SourceErrorKind::Forbidden,
        "download_binary_no_permission",
        "No permission to download aggregate inputs",
    )
}
