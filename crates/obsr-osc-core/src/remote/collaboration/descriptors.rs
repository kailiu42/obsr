//! Create source link and aggregate descriptors through the ordinary source API.

use std::{fmt, io};

use bytes::Bytes;
use obsr_model::types::{MultibuildName, PackageName, ProjectName, RepoName, RevSpec, VRev};
use obsr_model::xml::directory::{DirectoryItem, DirectoryRevision};
use obsr_model::xml::link::{CheckInCount, LinkPatches, MissingOk};
use obsr_model::xml::package::PackageChild;
use obsr_model::xml::project::{FlagRule, FlagScope, FlagSet, ProjectChild};
use obsr_model::xml::{self, Directory, Link, PackageMeta, ProjectMeta};
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::api::{ApiClient, ApiError, RequestBody};
use crate::remote::Remote;
use crate::remote::source::{FilesQuery, MetaRead, MetaTarget, MetaWrite, base_package};

/// A project and base package addressed by a source API endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageRef<'a> {
    pub(super) project: &'a ProjectName,
    pub(super) name: &'a PackageName,
}

impl<'a> PackageRef<'a> {
    /// Bind a package name to its project.
    pub fn new(project: &'a ProjectName, name: &'a PackageName) -> Self {
        Self { project, name }
    }

    pub(super) fn metadata(self) -> MetaTarget<'a> {
        MetaTarget::Package(self.project.as_str(), self.name.as_str())
    }
}

impl fmt::Display for PackageRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.project, self.name)
    }
}

/// How to select the revision recorded by `_link`.
#[derive(Debug, Clone, Copy, Default)]
pub enum LinkRevision<'a> {
    /// Keep the link unpinned.
    #[default]
    Floating,
    /// Pin an explicitly specified revision.
    Explicit(&'a RevSpec),
    /// Pin the latest expanded source, optionally using the link's base.
    Current { link_control: bool },
}

/// Options for creating a package link.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct LinkOptions<'a> {
    /// Revision to record in the descriptor.
    pub revision: LinkRevision<'a>,
    /// Check-in counter policy.
    pub cicount: CheckInCount,
    /// Allow replacing an existing `_link` in the physical target package.
    pub overwrite: bool,
    /// Allow a link to a package that does not exist yet.
    pub allow_missing: bool,
    /// Disable builds in the linked package.
    pub disable_build: bool,
    /// Disable publication for the linked package.
    pub disable_publish: bool,
}

impl Default for LinkOptions<'_> {
    fn default() -> Self {
        Self {
            revision: LinkRevision::Floating,
            cicount: CheckInCount::Copy,
            overwrite: false,
            allow_missing: false,
            disable_build: false,
            disable_publish: false,
        }
    }
}

/// Options for aggregating a package's build results.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct AggregateOptions<'a> {
    /// Explicit repository mappings, in the supplied order.
    pub repositories: &'a [RepositoryMapping],
    /// Do not copy source RPMs.
    pub nosources: bool,
    /// Disable publication for the aggregating package.
    pub disable_publish: bool,
}

/// One explicit source-to-target repository mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepositoryMapping {
    /// Repository in the source project.
    #[serde(rename = "@source")]
    pub source: RepoName,
    /// Repository in the target project.
    #[serde(rename = "@target")]
    pub target: RepoName,
}

/// Result of writing a descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorWrite {
    /// No previous descriptor was observed.
    Created,
    /// Replaced a descriptor with the caller's explicit permission.
    Replaced,
}

/// A failure preparing or writing a source descriptor.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DescriptorError {
    /// An OBS request or XML operation failed at the named stage.
    #[error("{stage}")]
    Api {
        /// Stage of the operation.
        stage: &'static str,
        /// Transport, HTTP or XML error.
        #[source]
        source: ApiError,
    },
    /// The operation failed a precondition.
    #[error("{0}")]
    Precondition(String),
}

fn at(stage: &'static str) -> impl FnOnce(ApiError) -> DescriptorError {
    move |source| DescriptorError::Api { stage, source }
}

fn precondition(message: impl Into<String>) -> DescriptorError {
    DescriptorError::Precondition(message.into())
}

/// Copy a package's descriptive metadata under its new identity.
///
/// The target inherits its own project's permissions and operational settings;
/// no roles, SCM bindings, or flag overrides are imported from the source.
///
/// # Errors
///
/// Returns an error for invalid metadata XML or an invalid target identity.
pub fn copy_package_meta(
    xml: &[u8],
    target_project: &str,
    target_package: &str,
) -> Result<Vec<u8>, ApiError> {
    let target_project = target_project.parse().map_err(invalid_data)?;
    let target_package = target_package.parse().map_err(invalid_data)?;
    let source = parse_package_meta(xml)?;
    encode(&new_package(
        Some(source),
        PackageRef::new(&target_project, &target_package),
    ))
}

impl Remote<'_> {
    /// Create a source link using package metadata and an ordinary `_link` PUT.
    ///
    /// # Errors
    ///
    /// Returns errors from preflight reads, revision selection, or either write stage.
    pub async fn link_package(
        &self,
        source: PackageRef<'_>,
        target: PackageRef<'_>,
        options: LinkOptions<'_>,
    ) -> Result<DescriptorWrite, DescriptorError> {
        check_endpoints(source, target)?;
        let source_meta = self
            .descriptor_package_meta(source)
            .await
            .map_err(at("read source package metadata"))?
            .map(|(_, metadata)| metadata);
        if source_meta.is_none() && !options.allow_missing {
            return Err(precondition(format!(
                "source package {source} does not exist"
            )));
        }
        let (rev, vrev) = self.link_revision(source, options).await?;
        let link = Link {
            project: (source.project != target.project).then(|| source.project.clone()),
            package: Some(
                source
                    .name
                    .as_str()
                    .parse()
                    .map_err(|error| at("encode _link")(invalid_data(error)))?,
            ),
            rev,
            vrev,
            cicount: Some(options.cicount),
            missingok: options.allow_missing.then_some(MissingOk::True),
            patches: vec![LinkPatches::default()],
            ..Link::default()
        };
        let body = encode(&link).map_err(at("encode _link"))?;
        self.write_descriptor(
            target,
            source_meta,
            Descriptor::Link {
                overwrite: options.overwrite,
                disable_build: options.disable_build,
            },
            options.disable_publish,
            body,
        )
        .await
    }

    /// Create an aggregate for one exact build producer, not all flavors of a package.
    ///
    /// # Errors
    ///
    /// Returns errors for invalid endpoints or repositories, unreadable metadata, an existing
    /// descriptor, or either write stage.
    pub async fn aggregate_package(
        &self,
        source_project: &ProjectName,
        producer: &MultibuildName,
        target: PackageRef<'_>,
        options: AggregateOptions<'_>,
    ) -> Result<(), DescriptorError> {
        let base = base_package(producer.as_str())
            .parse()
            .map_err(|error| at("select source")(invalid_data(error)))?;
        let source = PackageRef::new(source_project, &base);
        check_endpoints(source, target)?;
        let (_, source_meta) = self
            .descriptor_package_meta(source)
            .await
            .map_err(at("read source package metadata"))?
            .ok_or_else(|| precondition(format!("source package {source} does not exist")))?;

        self.check_aggregate_repositories(source_project, target.project, options.repositories)
            .await?;
        let body = encode(&AggregateList {
            aggregate: Aggregate {
                project: source_project,
                package: producer,
                nosources: options.nosources.then_some(""),
                repositories: options.repositories,
            },
        })
        .map_err(at("encode _aggregate"))?;
        self.write_descriptor(
            target,
            Some(source_meta),
            Descriptor::Aggregate,
            options.disable_publish,
            body,
        )
        .await?;
        Ok(())
    }

    async fn link_revision(
        &self,
        source: PackageRef<'_>,
        options: LinkOptions<'_>,
    ) -> Result<(Option<RevSpec>, Option<VRev>), DescriptorError> {
        match options.revision {
            LinkRevision::Current { link_control } if !options.allow_missing => {
                let directory = self
                    .descriptor_directory(
                        source,
                        FilesQuery {
                            expand: true,
                            link_revision: link_control.then_some("base"),
                            ..FilesQuery::default()
                        },
                    )
                    .await
                    .map_err(at("read expanded source revision"))?;
                if let Some(error) = directory.items.iter().find_map(|item| match item {
                    DirectoryItem::LinkInfo(info) => info.error.as_deref(),
                    _ => None,
                }) {
                    return Err(precondition(format!("cannot expand {source}: {error}")));
                }
                let Some(DirectoryRevision::Revision(rev)) = directory.rev else {
                    return Err(precondition(format!("no current revision for {source}")));
                };
                let pin = rev.as_str();
                let is_digest = matches!(pin.len(), 32 | 40);
                if !(is_digest || positive_revision(pin)) {
                    return Err(precondition(format!("no current revision for {source}")));
                }
                let vrev = directory
                    .vrev
                    .filter(|vrev| is_digest && !vrev.as_str().is_empty());
                Ok((Some(rev), vrev))
            }
            LinkRevision::Explicit(rev) => {
                if !matches!(rev.as_str().len(), 32 | 40) {
                    if !positive_revision(rev.as_str()) {
                        return Err(precondition("source revision must be positive"));
                    }
                    self.descriptor_directory(
                        source,
                        FilesQuery {
                            revision: Some(rev.as_str()),
                            ..FilesQuery::default()
                        },
                    )
                    .await
                    .map_err(at("check specified source revision"))?;
                }
                Ok((Some(rev.clone()), None))
            }
            _ => Ok((None, None)),
        }
    }

    async fn check_aggregate_repositories(
        &self,
        source_project: &ProjectName,
        target_project: &ProjectName,
        mappings: &[RepositoryMapping],
    ) -> Result<(), DescriptorError> {
        let source = self
            .descriptor_repositories(source_project)
            .await
            .map_err(at("read source project repositories"))?;
        let other;
        let target = if source_project == target_project {
            &source
        } else {
            other = self
                .descriptor_repositories(target_project)
                .await
                .map_err(at("read target project repositories"))?;
            &other
        };
        if mappings.is_empty() {
            if !repository_names(&source).any(|repo| has_repo(target, repo)) {
                return Err(precondition(
                    "the source and target projects have no repository names in common; use --map-repo",
                ));
            }
        } else {
            let mut missing = Vec::new();
            for mapping in mappings {
                if !has_repo(&source, &mapping.source) {
                    missing.push(format!("source repository '{}'", mapping.source));
                }
                if !has_repo(target, &mapping.target) {
                    missing.push(format!("target repository '{}'", mapping.target));
                }
            }
            if !missing.is_empty() {
                return Err(precondition(format!(
                    "repository mapping does not exist: {}",
                    missing.join(", ")
                )));
            }
        }
        Ok(())
    }

    async fn write_descriptor(
        &self,
        target: PackageRef<'_>,
        source_meta: Option<PackageMeta>,
        kind: Descriptor,
        disable_publish: bool,
        body: Vec<u8>,
    ) -> Result<DescriptorWrite, DescriptorError> {
        let initial = self
            .descriptor_package_meta(target)
            .await
            .map_err(at("read target package metadata"))?;
        let local = initial.as_ref().filter(|(_, metadata)| {
            metadata
                .project
                .as_ref()
                .is_none_or(|name| name == target.project)
        });
        let needs_metadata =
            local.is_none_or(|(_, metadata)| kind.edits_meta(metadata) || disable_publish);
        let mut updated_metadata = false;
        if needs_metadata {
            // A virtual package may expose its origin's descriptor. It is not a file
            // in the package this command will materialize.
            if local.is_some() {
                self.check_descriptor(target, kind, false).await?;
            }
            let mut metadata = match local {
                Some((bytes, _)) => {
                    let text = xml_text(bytes).map_err(at("decode target metadata"))?;
                    xml::from_str_strict(text)
                        .map_err(|error| at("decode target metadata")(error.into()))?
                }
                None => new_package(source_meta, target),
            };
            kind.update_meta(&mut metadata, disable_publish);
            let metadata = encode(&metadata).map_err(at("encode target package metadata"))?;
            let observed = self
                .descriptor_package_meta_bytes(target)
                .await
                .map_err(at("recheck target package metadata before writing"))?;
            if initial.as_ref().map(|(bytes, _)| bytes) != observed.as_ref() {
                return Err(precondition(format!(
                    "target package metadata changed while preparing {target}; retry the command"
                )));
            }
            self.meta_put(
                target.metadata(),
                MetaWrite::default(),
                RequestBody::bytes(metadata),
            )
            .await
            .map_err(at("write target package metadata"))?;
            updated_metadata = true;
        }

        // The source PUT does not implement HTTP preconditions. Check the raw
        // target listing as close to the write as possible, without expanding it.
        let found = self
            .check_descriptor(target, kind, updated_metadata)
            .await?;
        self.send(
            Method::PUT,
            &[
                "source",
                target.project.as_str(),
                target.name.as_str(),
                kind.filename(),
            ],
            &[],
            RequestBody::bytes(body),
        )
        .await
        .map_err(at(if updated_metadata {
            "write descriptor after updating target package metadata"
        } else {
            "write descriptor"
        }))?;
        Ok(found)
    }

    async fn check_descriptor(
        &self,
        target: PackageRef<'_>,
        kind: Descriptor,
        metadata_written: bool,
    ) -> Result<DescriptorWrite, DescriptorError> {
        let directory = self
            .descriptor_directory(target, FilesQuery::default())
            .await
            .map_err(at(if metadata_written {
                "read target source directory after updating target package metadata"
            } else {
                "read target source directory"
            }))?;
        let filename = kind.filename();
        if directory.items.iter().any(|item| {
            matches!(item, DirectoryItem::Entry(entry) if entry.name.as_deref() == Some(filename))
        }) {
            if matches!(kind, Descriptor::Link { overwrite: true, .. }) {
                Ok(DescriptorWrite::Replaced)
            } else {
                let stage = if metadata_written {
                    "; target package metadata was already updated"
                } else {
                    ""
                };
                Err(precondition(format!("{filename} already exists in {target}{stage}")))
            }
        } else {
            Ok(DescriptorWrite::Created)
        }
    }

    pub(super) async fn descriptor_package_meta(
        &self,
        package: PackageRef<'_>,
    ) -> Result<Option<(Bytes, PackageMeta)>, ApiError> {
        let Some(bytes) = self.descriptor_package_meta_bytes(package).await? else {
            return Ok(None);
        };
        let metadata = parse_package_meta(&bytes)?;
        if metadata
            .name
            .as_ref()
            .is_some_and(|name| name != package.name)
        {
            return Err(invalid_data(format!(
                "unexpected package name in metadata for {package}"
            )));
        }
        Ok(Some((bytes, metadata)))
    }

    pub(super) async fn descriptor_package_meta_bytes(
        &self,
        package: PackageRef<'_>,
    ) -> Result<Option<Bytes>, ApiError> {
        match self.meta_get(package.metadata(), MetaRead::default()).await {
            Ok(response) => Ok(Some(response.bytes().await?)),
            Err(ApiError::Http {
                code: StatusCode::NOT_FOUND,
                ..
            }) => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn descriptor_directory(
        &self,
        package: PackageRef<'_>,
        query: FilesQuery<'_>,
    ) -> Result<Directory, ApiError> {
        let response = self
            .files_meta_raw(package.project.as_str(), package.name.as_str(), query)
            .await?;
        let DirectoryDocument::Directory(directory) = ApiClient::decode_xml(response).await?;
        if let Some(error) = &directory.error {
            return Err(invalid_data(format!(
                "source directory for {package}: {error}"
            )));
        }
        Ok(directory)
    }

    async fn descriptor_repositories(
        &self,
        project: &ProjectName,
    ) -> Result<ProjectMeta, ApiError> {
        let response = self
            .meta_get(MetaTarget::Project(project.as_str()), MetaRead::default())
            .await?;
        let ProjectDocument::Project(metadata) = ApiClient::decode_xml(response).await?;
        if metadata.name.as_ref().is_some_and(|name| name != project) {
            return Err(invalid_data(format!(
                "unexpected project name in metadata for {project}"
            )));
        }
        Ok(metadata)
    }
}

fn check_endpoints(source: PackageRef<'_>, target: PackageRef<'_>) -> Result<(), DescriptorError> {
    if source.name.as_str().starts_with('_') || target.name.as_str().starts_with('_') {
        return Err(precondition(
            "a descriptor requires ordinary source and target packages",
        ));
    }
    if source == target {
        return Err(precondition("source and target packages are the same"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Descriptor {
    Link {
        overwrite: bool,
        disable_build: bool,
    },
    Aggregate,
}

impl Descriptor {
    fn filename(self) -> &'static str {
        match self {
            Self::Link { .. } => "_link",
            Self::Aggregate => "_aggregate",
        }
    }

    fn edits_meta(self, meta: &PackageMeta) -> bool {
        matches!(
            self,
            Self::Link {
                disable_build: true,
                ..
            }
        ) || matches!(self, Self::Link { .. })
            && meta
                .children
                .iter()
                .any(|child| matches!(child, PackageChild::ScmSync(_)))
    }

    fn update_meta(self, meta: &mut PackageMeta, disable_publish: bool) {
        let link = matches!(self, Self::Link { .. });
        let disable_build = matches!(
            self,
            Self::Link {
                disable_build: true,
                ..
            }
        );
        meta.children.retain(|child| match child {
            PackageChild::ScmSync(_) => !link,
            PackageChild::Build(_) => !disable_build,
            PackageChild::Publish(_) => !disable_publish,
            _ => true,
        });
        let disable = || FlagSet {
            rules: vec![FlagRule::Disable(FlagScope::default())],
        };
        if disable_build {
            meta.children.push(PackageChild::Build(disable()));
        }
        if disable_publish {
            meta.children.push(PackageChild::Publish(disable()));
        }
    }
}

#[derive(Deserialize)]
enum PackageDocument {
    #[serde(rename = "package")]
    Package(PackageMeta),
}

#[derive(Deserialize)]
enum DirectoryDocument {
    #[serde(rename = "directory")]
    Directory(Directory),
}

#[derive(Deserialize)]
enum ProjectDocument {
    #[serde(rename = "project")]
    Project(ProjectMeta),
}

fn repository_names(meta: &ProjectMeta) -> impl Iterator<Item = &RepoName> {
    meta.children.iter().filter_map(|child| match child {
        ProjectChild::Repository(repo) => Some(&repo.name),
        _ => None,
    })
}

fn has_repo(meta: &ProjectMeta, name: &RepoName) -> bool {
    repository_names(meta).any(|repo| repo == name)
}

fn positive_revision(revision: &str) -> bool {
    revision.bytes().all(|byte| byte.is_ascii_digit()) && revision.bytes().any(|byte| byte != b'0')
}

#[derive(Serialize)]
#[serde(rename = "aggregatelist")]
struct AggregateList<'a> {
    aggregate: Aggregate<'a>,
}

#[derive(Serialize)]
struct Aggregate<'a> {
    #[serde(rename = "@project")]
    project: &'a ProjectName,
    package: &'a MultibuildName,
    #[serde(skip_serializing_if = "Option::is_none")]
    nosources: Option<&'static str>,
    #[serde(rename = "repository")]
    repositories: &'a [RepositoryMapping],
}

fn parse_package_meta(bytes: &[u8]) -> Result<PackageMeta, ApiError> {
    let PackageDocument::Package(metadata) = xml::from_str(xml_text(bytes)?)?;
    Ok(metadata)
}

fn new_package(source: Option<PackageMeta>, target: PackageRef<'_>) -> PackageMeta {
    let mut children = source.map_or_else(Vec::new, |metadata| metadata.children);
    children.retain(|child| {
        matches!(
            child,
            PackageChild::Title(_) | PackageChild::Description(_) | PackageChild::Url(_)
        )
    });
    PackageMeta {
        name: Some(target.name.clone()),
        project: Some(target.project.clone()),
        children,
    }
}

fn xml_text(bytes: &[u8]) -> Result<&str, ApiError> {
    str::from_utf8(bytes).map_err(invalid_data)
}

fn encode<T: Serialize>(document: &T) -> Result<Vec<u8>, ApiError> {
    Ok(xml::to_string(document)?.into_bytes())
}

fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> ApiError {
    io::Error::new(io::ErrorKind::InvalidData, error).into()
}
