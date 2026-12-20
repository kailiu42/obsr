//! Transfers package sources on one OBS server or between separately configured instances.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Write as _};

use bytes::Bytes;
use md5::{Digest as _, Md5};
use obsr_model::types::{LinkRev, Md5 as Checksum, Rev, RevSpec, SrcMd5};
use obsr_model::xml::directory::{DirectoryItem, DirectoryRevision, DirectorySource};
use obsr_model::xml::{self, PackageMeta};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use thiserror::Error;
use url::Url;

use super::descriptors::{PackageRef, copy_package_meta};
use super::target;
use crate::api::{ApiClient, ApiError, QueryValue, RequestBody};
use crate::remote::Remote;
use crate::remote::commit::{self, DirectoryDocument, FileList, FileListError, UploadRounds};
use crate::remote::source::{FileQuery, FilesQuery, MetaRead, MetaWrite};

/// Source selection and target commit options for package copy.
#[derive(Debug, Clone, Copy, Default)]
pub struct CopyOptions<'a> {
    /// Source revision selector.
    pub revision: Option<&'a RevSpec>,
    /// Resume argument emitted by a failed client-side copy.
    pub resume: Option<&'a str>,
    /// Source link target revision selector.
    pub link_revision: Option<&'a LinkRev>,
    /// Copy expanded sources rather than their source link.
    pub expand: bool,
    /// Keep an existing target link while copying expanded sources.
    pub keep_link: bool,
    /// Transfer files through the client even when using the same API.
    pub client_side: bool,
    /// Commit comment, or a default identifying the source.
    pub message: Option<&'a str>,
    /// Informational login for `commitfilelist`, obtained from the target identity.
    pub target_user: Option<&'a str>,
}

/// An error identifying the failed copy stage and, when known, the pinned source revision.
#[derive(Debug, Error)]
#[error("{stage}: {cause}{detail}", detail = self.pin_detail())]
pub struct CopyError {
    stage: Cow<'static, str>,
    #[source]
    cause: Box<Failure>,
    pin: Option<SrcMd5>,
    resume: Option<String>,
}

impl CopyError {
    fn at(stage: impl Into<Cow<'static, str>>, cause: impl Into<Failure>) -> Self {
        Self {
            stage: stage.into(),
            cause: Box::new(cause.into()),
            pin: None,
            resume: None,
        }
    }

    fn pin_detail(&self) -> String {
        match (&self.pin, &self.resume) {
            (Some(pin), Some(resume)) => format!(
                " (source revision {pin})\nResume with the same operands and options (replace --revision if present): --resume '{resume}'"
            ),
            (Some(pin), None) => format!(" (source revision {pin})"),
            _ => String::new(),
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Resume {
    source: Url,
    target: Url,
    pin: SrcMd5,
    target_rev: Option<DirectoryRevision>,
    target_digest: SrcMd5,
    expand: bool,
    keep_link: bool,
}

fn package_url(remote: &Remote<'_>, package: PackageRef<'_>) -> Result<Url, ApiError> {
    remote.base.join(
        &["source", package.project.as_str(), package.name.as_str()],
        &[],
    )
}

#[derive(Debug, Error)]
enum Failure {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    FileList(#[from] FileListError),
    #[error("{0}")]
    Invalid(String),
}

impl From<FileListError> for CopyError {
    fn from(cause: FileListError) -> Self {
        Self::at("negotiating target file list", cause)
    }
}

/// Receipt from a successfully copied package.
#[derive(Debug)]
pub enum CopyReceipt {
    /// The server-side operation's response body.
    Server(Bytes),
    /// The client-side manifest has been accepted by the target.
    Client,
}

#[derive(Deserialize)]
enum ServerCopyDocument {
    #[serde(rename = "revision")]
    Revision {
        #[serde(rename = "@rev")]
        _rev: Rev,
    },
}

/// Copy a source tree using a single server request or a two-phase client transfer.
///
/// Pass a separately authenticated remote as `other_instance` only when the target
/// has a different API base. In that case the source is always expanded.
///
/// # Errors
///
/// Returns the failing stage for invalid selections, HTTP failures, or rejected files.
pub async fn copy_package(
    source_remote: &Remote<'_>,
    other_instance: Option<&Remote<'_>>,
    source: PackageRef<'_>,
    target: PackageRef<'_>,
    options: CopyOptions<'_>,
) -> Result<CopyReceipt, CopyError> {
    let expand = options.expand || options.keep_link || other_instance.is_some();
    let target_remote = other_instance.unwrap_or(source_remote);
    let stage = "validating copy resume";
    let invalid_resume = |message: &str| CopyError::at(stage, Failure::Invalid(message.into()));
    let resume: Option<Resume> = options
        .resume
        .map(|value| {
            serde_json::from_str(value).map_err(|_| invalid_resume("invalid --resume value"))
        })
        .transpose()?;
    if let Some(resume) = &resume {
        if options.revision.is_some() {
            return Err(invalid_resume("--resume replaces --revision"));
        }
        if resume.source
            != package_url(source_remote, source).map_err(|e| CopyError::at(stage, e))?
            || resume.target
                != package_url(target_remote, target).map_err(|e| CopyError::at(stage, e))?
        {
            return Err(invalid_resume(
                "source or target does not match the interrupted copy",
            ));
        }
        if resume.expand != expand || resume.keep_link != options.keep_link {
            return Err(invalid_resume(
                "link options do not match the interrupted copy",
            ));
        }
    }
    let revision = resume
        .as_ref()
        .map(|resume| resume.pin.as_str())
        .or_else(|| options.revision.map(RevSpec::as_str));
    let link_revision = options.link_revision.map(LinkRev::as_str);
    if other_instance.is_none()
        && source == target
        && !expand
        && !revision.is_some_and(|rev| !matches!(rev, "latest" | "build" | "upload" | "repository"))
    {
        return Err(CopyError::at(
            "copying package",
            Failure::Invalid(
                "source and target are the same; select an old revision or expand the link".into(),
            ),
        ));
    }

    let client_side = options.client_side || other_instance.is_some() || resume.is_some();
    let message = options.message.filter(|text| !text.is_empty()).map_or_else(
        || {
            let mut message = format!(
                "osc copypac from project:{} package:{} revision:{}",
                source.project,
                source.name,
                revision.unwrap_or("latest")
            );
            if options.keep_link {
                message.push_str(", using keep-link");
            }
            if expand {
                message.push_str(", using expand");
            }
            if client_side {
                message.push_str(", using client side copy");
            }
            Cow::Owned(message)
        },
        Cow::Borrowed,
    );

    if !client_side {
        return copy_on_server(
            source_remote,
            source,
            target,
            FilesQuery {
                revision,
                link_revision,
                expand,
                ..FilesQuery::default()
            },
            options.keep_link,
            &message,
        )
        .await
        .map(CopyReceipt::Server);
    }

    if target.name.as_str() == "_project" {
        return Err(CopyError::at(
            "copying package",
            Failure::Invalid(
                "client-side copy needs a package, not the project source namespace".into(),
            ),
        ));
    }

    let stage = "reading source file list";
    let response = source_remote
        .files_meta_raw(
            source.project.as_str(),
            source.name.as_str(),
            FilesQuery {
                revision,
                // The pinned tree already reflects the original expansion and link selection.
                link_revision: link_revision.filter(|_| resume.is_none()),
                expand: expand && resume.is_none(),
                ..FilesQuery::default()
            },
        )
        .await
        .map_err(|error| CopyError::at(stage, error))?;
    let DirectoryDocument::Directory(listing) = ApiClient::decode_xml(response)
        .await
        .map_err(|error| CopyError::at(stage, error))?;
    let Some(DirectorySource::Digest(pin)) = listing.srcmd5.as_ref() else {
        return Err(CopyError::at(
            stage,
            Failure::Invalid("source tree lacks an immutable srcmd5".into()),
        ));
    };
    let stage = "validating source file list";
    if resume.as_ref().is_some_and(|resume| resume.pin != *pin) {
        return Err(CopyError::at(
            stage,
            Failure::Invalid("server did not return the pinned source revision".into()),
        ));
    }
    if let Some(error) = listing.error.as_deref().or_else(|| {
        listing.items.iter().find_map(|item| match item {
            DirectoryItem::LinkInfo(info) if expand => info.error.as_deref(),
            _ => None,
        })
    }) {
        return Err(CopyError::at(stage, Failure::Invalid(error.into())));
    }

    let mut files = BTreeMap::new();
    for entry in commit::entries(&listing) {
        if entry
            .name
            .as_deref()
            .is_some_and(|name| name.starts_with("_service:"))
        {
            continue;
        }
        let name = commit::entry_name(entry).map_err(|error| CopyError::at(stage, error))?;
        if name == "_meta" {
            return Err(CopyError::at(
                stage,
                Failure::Invalid("_meta is not a source blob".into()),
            ));
        }
        if expand && name == "_link" {
            return Err(CopyError::at(
                stage,
                Failure::Invalid("expanded source unexpectedly contains _link".into()),
            ));
        }
        let checksum = entry.md5.as_ref().ok_or_else(|| {
            CopyError::at(stage, Failure::Invalid(format!("file '{name}' has no md5")))
        })?;
        if files.insert(name, checksum).is_some() {
            return Err(CopyError::at(
                stage,
                Failure::Invalid(format!("file '{name}' is listed more than once")),
            ));
        }
    }

    let filelist = FileList {
        remote: target_remote,
        project: target.project.as_str(),
        package: target.name.as_str(),
        user: options.target_user,
        comment: &message,
        keep_link: options.keep_link,
        link_revision: None,
        repair_link: false,
    };
    let result = async {
        ensure_target_metadata(
            source_remote,
            target_remote,
            source,
            target,
            resume.as_ref(),
        )
        .await?;
        let manifest =
            commit::manifest(files.iter().map(|(&name, md5)| (name, md5.as_str(), None)));
        let stage = "checking target sources before submitting file list";
        let target_head = target_remote
            .unstaged_target(target)
            .await
            .map_err(|error| CopyError::at(stage, error))?;
        let Some(DirectorySource::Digest(target_digest)) = &target_head.srcmd5 else {
            return Err(CopyError::at(
                stage,
                Failure::Invalid("target HEAD lacks a source digest".into()),
            ));
        };
        if resume.as_ref().is_some_and(|resume| {
            resume.target_rev != target_head.rev || resume.target_digest != *target_digest
        }) {
            return Err(CopyError::at(
                stage,
                Failure::Invalid(
                    "target HEAD changed since the interrupted copy; no file list submitted".into(),
                ),
            ));
        }
        let transfer = async {
            let reply = filelist
                .submit(&manifest, false)
                .await
                .map_err(|error| CopyError::at("submitting target file list", error))?;
            filelist
                .complete(
                    reply,
                    &manifest,
                    &files,
                    UploadRounds::Copy,
                    async |name, checksum| {
                        let blob = download(source_remote, source, pin, name, checksum).await?;
                        filelist
                            .upload(name, blob.path().to_owned())
                            .await
                            .map_err(|error| {
                                CopyError::at(format!("uploading '{name}' to target"), error)
                            })
                    },
                    async || {
                        let stage = "rechecking target sources before finalizing file list";
                        let observed = target_remote
                            .unstaged_target(target)
                            .await
                            .map_err(|error| CopyError::at(stage, error))?;
                        if !target::same_revision(&target_head, &observed) {
                            return Err(CopyError::at(
                                stage,
                                Failure::Invalid(
                                    "target HEAD changed; review the target before retrying".into(),
                                ),
                            ));
                        }
                        Ok(())
                    },
                )
                .await?;
            Ok(CopyReceipt::Client)
        };
        transfer.await.map_err(|mut error: CopyError| {
            error.resume = (|| {
                let record = Resume {
                    source: package_url(source_remote, source).ok()?,
                    target: package_url(target_remote, target).ok()?,
                    pin: pin.clone(),
                    target_rev: target_head.rev,
                    target_digest: target_digest.clone(),
                    expand,
                    keep_link: options.keep_link,
                };
                serde_json::to_string(&record).ok()
            })();
            error
        })
    }
    .await;
    result.map_err(|mut error: CopyError| {
        error.pin = Some(pin.clone());
        error
    })
}

async fn copy_on_server(
    remote: &Remote<'_>,
    source: PackageRef<'_>,
    target: PackageRef<'_>,
    selection: FilesQuery<'_>,
    keep_link: bool,
    comment: &str,
) -> Result<Bytes, CopyError> {
    let mut query = Vec::with_capacity(8);
    query.extend([
        ("cmd", QueryValue::Text("copy")),
        ("oproject", QueryValue::Text(source.project.as_str())),
        ("opackage", QueryValue::Text(source.name.as_str())),
    ]);
    if let Some(rev) = selection.revision {
        query.push(("orev", QueryValue::Text(rev)));
    }
    if let Some(rev) = selection.link_revision {
        query.push(("olinkrev", QueryValue::Text(rev)));
    }
    if selection.expand {
        query.push(("expand", QueryValue::Bool(true)));
    }
    if keep_link {
        query.push(("keeplink", QueryValue::Bool(true)));
    }
    query.push(("comment", QueryValue::Text(comment)));
    let stage = "reading server-side copy receipt";
    let receipt = remote
        .send(
            Method::POST,
            &["source", target.project.as_str(), target.name.as_str()],
            &query,
            RequestBody::Empty,
        )
        .await
        .map_err(|error| CopyError::at("requesting server-side copy", error))?
        .bytes()
        .await
        .map_err(|error| CopyError::at(stage, ApiError::from(error)))?;
    let text = str::from_utf8(&receipt).map_err(|error| {
        CopyError::at(
            stage,
            ApiError::from(io::Error::new(io::ErrorKind::InvalidData, error)),
        )
    })?;
    let ServerCopyDocument::Revision { .. } =
        xml::from_str(text).map_err(|error| CopyError::at(stage, ApiError::from(error)))?;
    Ok(receipt)
}

async fn ensure_target_metadata(
    source_remote: &Remote<'_>,
    target_remote: &Remote<'_>,
    source: PackageRef<'_>,
    target: PackageRef<'_>,
    resume: Option<&Resume>,
) -> Result<(), CopyError> {
    let local = |(_, metadata): &(Bytes, PackageMeta)| {
        metadata
            .project
            .as_ref()
            .is_none_or(|project| project == target.project)
    };
    let existing = target_remote
        .descriptor_package_meta(target)
        .await
        .map_err(|error| CopyError::at("checking target package metadata", error))?;
    if existing.as_ref().is_some_and(local) {
        return Ok(());
    }
    if resume.is_some() {
        return Err(CopyError::at(
            "checking target package metadata",
            Failure::Invalid("target package no longer exists locally; cannot resume copy".into()),
        ));
    }
    let stage = "reading source package metadata";
    let source_xml = source_remote
        .meta_get(source.metadata(), MetaRead::default())
        .await
        .map_err(|error| CopyError::at(stage, error))?
        .bytes()
        .await
        .map_err(|error| CopyError::at(stage, ApiError::from(error)))?;
    let target_xml = copy_package_meta(&source_xml, target.project.as_str(), target.name.as_str())
        .map_err(|error| CopyError::at("preparing target package metadata", error))?;
    // A newly physical target has its own metadata and must not be clobbered.
    let stage = "rechecking target package metadata before creation";
    let observed = target_remote
        .descriptor_package_meta(target)
        .await
        .map_err(|error| CopyError::at(stage, error))?;
    if existing.as_ref().map(|(bytes, _)| bytes) != observed.as_ref().map(|(bytes, _)| bytes) {
        return Err(CopyError::at(
            stage,
            Failure::Invalid("target metadata changed; review the target before retrying".into()),
        ));
    }
    target_remote
        .meta_put(
            target.metadata(),
            MetaWrite::default(),
            RequestBody::bytes(target_xml),
        )
        .await
        .map_err(|error| CopyError::at("creating target package metadata", error))
}

async fn download(
    remote: &Remote<'_>,
    source: PackageRef<'_>,
    pin: &SrcMd5,
    name: &str,
    checksum: &Checksum,
) -> Result<NamedTempFile, CopyError> {
    let fetch = async {
        let mut response = remote
            .get_file(
                source.project.as_str(),
                source.name.as_str(),
                name,
                FileQuery {
                    revision: Some(pin.as_str()),
                    ..FileQuery::default()
                },
            )
            .await?;
        let mut file = NamedTempFile::new()?;
        let mut digest = Md5::new();
        while let Some(chunk) = response.chunk().await? {
            file.write_all(&chunk)?;
            digest.update(&chunk);
        }
        Ok::<_, ApiError>((file, digest.finalize()))
    };
    let (file, digest) = fetch
        .await
        .map_err(|error| CopyError::at(format!("downloading '{name}' from source"), error))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let matches = digest
        .iter()
        .zip(checksum.as_str().as_bytes().as_chunks::<2>().0)
        .all(|(&byte, pair)| {
            pair.eq_ignore_ascii_case(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0xf)]])
        });
    if !matches {
        return Err(CopyError::at(
            format!("verifying source file '{name}'"),
            Failure::Invalid("MD5 mismatch".into()),
        ));
    }
    Ok(file)
}
