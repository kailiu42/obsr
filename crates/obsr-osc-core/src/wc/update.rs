//! Package and project update, including recovery of Python osc transactions.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

use md5::{Digest as _, Md5 as ManifestHash};
use obsr_model::service::ServiceSelection;
use obsr_model::types::Md5;
use obsr_model::xml::directory::{
    DirectoryEntry, DirectoryItem, DirectoryRevision, DirectorySource, LinkInfo, ServiceInfo,
};
use obsr_model::xml::{self, Directory};
use reqwest::{Method, StatusCode};
use serde::Deserialize;
use url::Url;

use super::checkout::{self, CheckoutOptions};
use super::download;
use super::files_xml::{self, entries, file_name, package_name, set_packages, xml_text};
use super::merge::{self, Outcome};
use super::service;
use super::state::PackageState;
use super::{FileState, PackageWc, ProjectWc, WcError};
use crate::api::{ApiError, QueryValue, RequestBody};
use crate::config::GeneralOptions;
use crate::remote::Remote;
use crate::remote::source::{FileQuery, FilesQuery, MetaRead, MetaTarget};
use crate::store::{ProjectPackages, Store, StoreKind};
use crate::util::fnmatch;

const JOURNAL: &str = "_in_update";
const MANIFEST: &str = "_in_update/_files";
// Keep Rust's completion record outside the journal parsed by Python osc.
const MERGE_MARKER: &str = "_in_update_merge";
const SERVICE_MARKER: &str = "_in_update_services";
const BACKUP_TEMP_PREFIX: &str = ".in_update-";
// `_files` is also a valid source name, so its backup cannot use the ordinary slot.
const FILES_BACKUP: &str = ".files-update.copy";

/// The source link representation requested for a working copy.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    /// Preserve its current representation.
    #[default]
    Preserve,
    /// Request expanded sources.
    Expand,
    /// Request the unexpanded `_link` and its patches.
    Unexpand,
}

/// Options for updating an existing working copy.
#[derive(Debug, Default, Clone)]
pub struct UpdateOptions {
    /// Revision to update to; absent means the current upstream revision.
    pub revision: Option<String>,
    /// Target revision used for source link expansion.
    pub linkrev: Option<String>,
    /// Per-update override of the size limit recorded in a package.
    pub size_limit: Option<u64>,
    /// Include server-generated sources, without adding them to the pristine cache.
    pub service_files: bool,
    /// Run local source services once the package update succeeds.
    pub run_local_services: bool,
    /// Change or preserve link expansion.
    pub link: LinkMode,
}

#[derive(Clone, Copy)]
pub(super) struct Source<'a> {
    pub(super) remote: &'a Remote<'a>,
    pub(super) project: &'a str,
    pub(super) package: &'a str,
}

pub(super) struct ServiceListing {
    pub(super) raw: bytes::Bytes,
    pub(super) directory: Directory,
}

impl Source<'_> {
    async fn list(&self, options: FilesQuery<'_>) -> Result<bytes::Bytes, WcError> {
        Ok(self
            .remote
            .files_meta_raw(self.project, self.package, options)
            .await?
            .bytes()
            .await
            .map_err(ApiError::from)?)
    }

    pub(super) async fn directory(&self, options: FilesQuery<'_>) -> Result<Directory, WcError> {
        Ok(self
            .remote
            .files_meta(self.project, self.package, options)
            .await?)
    }

    pub(super) async fn metadata(&self) -> Result<bytes::Bytes, WcError> {
        Ok(self
            .remote
            .meta_get(
                MetaTarget::Package(self.project, self.package),
                MetaRead::default(),
            )
            .await?
            .bytes()
            .await
            .map_err(ApiError::from)?)
    }

    pub(super) async fn check_revision(
        &self,
        revision: &str,
        linkrev: Option<&str>,
    ) -> Result<bool, WcError> {
        if revision.len() == 32 {
            return Ok(true);
        }
        let upstream = self
            .directory(FilesQuery {
                link_revision: linkrev,
                ..FilesQuery::default()
            })
            .await?;
        Ok(revision
            .parse::<u64>()
            .ok()
            .zip(revision_text(&upstream).and_then(|rev| rev.parse::<u64>().ok()))
            .is_some_and(|(wanted, latest)| wanted > 0 && wanted <= latest))
    }

    pub(super) async fn expanded(
        &self,
        options: FilesQuery<'_>,
    ) -> Result<Option<String>, WcError> {
        let directory = self.directory(options).await?;
        link(&directory)
            .map(|info| {
                if let Some(error) = info.error.as_deref().filter(|error| !error.is_empty()) {
                    return Err(self.link_expand_error(error));
                }
                Ok(info.xsrcmd5.as_ref().map(ToString::to_string))
            })
            .transpose()
            .map(Option::flatten)
    }

    async fn service_view(&self, query: FilesQuery<'_>) -> Result<ServiceListing, WcError> {
        let raw = self.list(query).await?;
        let directory = files_xml::pending(&raw)?;
        Ok(ServiceListing { raw, directory })
    }

    pub(super) async fn service_listing(
        &self,
        query: FilesQuery<'_>,
        mode: LinkMode,
    ) -> Result<ServiceListing, WcError> {
        let mut raw = self.service_view(query).await?;
        if mode == LinkMode::Unexpand
            && let Some(origin) = link(&raw.directory)
                .filter(|info| is_expanded(info))
                .and_then(|info| info.lsrcmd5.as_ref())
        {
            raw = self
                .service_view(FilesQuery {
                    revision: Some(origin.as_str()),
                    ..query
                })
                .await?;
        }
        let link = link(&raw.directory).filter(|info| is_link(info));
        let is_unexpanded_link = || {
            link.is_some_and(|info| !is_expanded(info))
                || entries(&raw.directory).any(|entry| entry.name.as_deref() == Some("_link"))
        };
        let info = service_info(&raw.directory);
        if let Some(info) = info.filter(|info| service_blocked(info)) {
            // The raw tree is usable for an ordinary package, but selecting it
            // here would unexpand a link and remove its expanded working files.
            if mode == LinkMode::Expand && is_unexpanded_link() {
                let reason = info
                    .error
                    .as_deref()
                    .filter(|reason| !reason.is_empty())
                    .or(info
                        .error_attribute
                        .as_deref()
                        .filter(|reason| !reason.is_empty()))
                    .or(info.code.as_deref())
                    .unwrap_or("no successful result");
                return Err(self.link_expand_error(&format!("source service: {reason}")));
            }
            return Ok(raw);
        }
        let mark = info
            .filter(|info| info.code.as_deref() == Some("succeeded"))
            .and_then(|info| info.xsrcmd5.as_ref());
        let linked_result =
            if mode == LinkMode::Expand || (mode == LinkMode::Preserve && mark.is_some()) {
                link.filter(|info| !is_expanded(info))
            } else {
                None
            };
        let linked_mark = if let Some(link) = linked_result {
            if let Some(error) = link.error.as_deref().filter(|error| !error.is_empty()) {
                // OBSR also reports a blocked target service as linkinfo
                // error. Do not silently retry an older expanded target.
                return Err(self.link_expand_error(error));
            }
            link.xsrcmd5.as_ref()
        } else {
            None
        };
        let Some(expected) = linked_mark.or(mark) else {
            if mode == LinkMode::Expand && is_unexpanded_link() {
                return Err(self.link_expand_error("the selected link has no expanded revision"));
            }
            return Ok(raw);
        };
        // `expand=1` also expands links. For an explicitly unexpanded link,
        // the package's own service mark selects its result without following it.
        let expand = mode != LinkMode::Unexpand || link.is_none();
        let revision = if expand {
            query
                .revision
                .filter(|revision| !matches!(*revision, "" | "latest"))
                .or_else(|| revision_text(&raw.directory))
                .map_or_else(|| pinned_source(&raw.directory), Ok)?
        } else {
            expected.as_str()
        };
        let listed = self
            .service_view(FilesQuery {
                revision: Some(revision),
                expand,
                ..query
            })
            .await?;
        if pinned_source(&listed.directory)? != expected.as_str()
            || !service_results_allowed(&listed.directory)
        {
            return Err(WcError::Invalid(format!(
                "source directory did not match successful service result {expected}"
            )));
        }
        if mark.is_some()
            && let Some(DirectorySource::Digest(origin)) = &raw.directory.srcmd5
            && service_info(&listed.directory).and_then(|info| info.lsrcmd5.as_ref())
                != Some(origin)
        {
            return Err(WcError::Invalid(format!(
                "source service result {expected} did not originate from {origin}"
            )));
        }
        Ok(listed)
    }

    fn link_expand_error(&self, reason: &str) -> WcError {
        WcError::Invalid(format!(
            "LinkExpandError: {}/{}: {reason}",
            self.project, self.package
        ))
    }

    pub(super) async fn download(
        &self,
        entry: &DirectoryEntry,
        revision: Option<&str>,
        meta: bool,
        into: &Path,
    ) -> Result<(), WcError> {
        let name = entry.name.as_deref().unwrap_or_default();
        let response = self
            .remote
            .get_file(
                self.project,
                self.package,
                name,
                FileQuery {
                    revision,
                    meta,
                    ..FileQuery::default()
                },
            )
            .await?;
        download::fetch(response, into, entry.md5.as_ref(), entry.mtime).await
    }
}

pub(super) fn link(directory: &Directory) -> Option<&LinkInfo> {
    directory.items.iter().find_map(|item| match item {
        DirectoryItem::LinkInfo(info) => Some(info),
        _ => None,
    })
}

fn service_info(directory: &Directory) -> Option<&ServiceInfo> {
    directory.items.iter().find_map(|item| match item {
        DirectoryItem::ServiceInfo(info) => Some(info),
        _ => None,
    })
}

fn service_blocked(info: &ServiceInfo) -> bool {
    info.error.as_deref().is_some_and(|error| !error.is_empty())
        || info
            .error_attribute
            .as_deref()
            .is_some_and(|error| !error.is_empty())
        || match info.code.as_deref() {
            Some(code) => code != "succeeded",
            None => info.xsrcmd5.is_some(),
        }
}

pub(super) fn service_results_allowed(directory: &Directory) -> bool {
    service_info(directory).is_none_or(|info| !service_blocked(info))
}

pub(super) fn pinned_source(directory: &Directory) -> Result<&str, WcError> {
    match &directory.srcmd5 {
        Some(DirectorySource::Digest(digest)) => Ok(digest.as_str()),
        _ => Err(WcError::Invalid(
            "missing source checksum in directory".into(),
        )),
    }
}

fn is_link(info: &LinkInfo) -> bool {
    info.xsrcmd5.is_some() || info.lsrcmd5.is_some() || info.error.is_some()
}

fn is_expanded(info: &LinkInfo) -> bool {
    info.lsrcmd5.is_some() && info.xsrcmd5.is_none()
}

fn link_base(info: Option<&LinkInfo>) -> Option<&str> {
    source_text(info?.srcmd5.as_ref()?)
}

pub(super) fn source_text(source: &DirectorySource) -> Option<&str> {
    match source {
        DirectorySource::Digest(value) => Some(value.as_str()),
        DirectorySource::Pattern => Some("pattern"),
        DirectorySource::Upload => Some("upload"),
        _ => None,
    }
}

fn revision_text(listing: &Directory) -> Option<&str> {
    match listing.rev.as_ref()? {
        DirectoryRevision::Revision(revision) => Some(revision.as_str()),
        DirectoryRevision::Pattern => Some("pattern"),
        _ => None,
    }
}

pub(super) fn mark_frozen(
    store: &Store,
    package: &str,
    output: &mut impl FnMut(&str),
) -> Result<(), WcError> {
    store.mark_frozen_link()?;
    output(&format!(
        "\nThe link in this package (\"{package}\") is currently broken. Checking\nout the last working version instead; please use 'osc pull'\nto merge the conflicts.\n\n"
    ));
    Ok(())
}

/// Validate the requested revision against upstream before a single-package update.
///
/// # Errors
///
/// Returns an error if the working copy or upstream listing cannot be read.
pub async fn check_revision(
    remote: &Remote<'_>,
    wc: &PackageWc,
    revision: &str,
    general: &GeneralOptions,
) -> Result<bool, WcError> {
    let (project, package) = identifiers(&wc.store)?;
    Source {
        remote,
        project: &project,
        package: &package,
    }
    .check_revision(revision, default_linkrev(general))
    .await
}

fn identifiers(store: &Store) -> Result<(String, String), WcError> {
    let project = store
        .project()?
        .ok_or_else(|| WcError::Invalid("missing project".into()))?;
    let package = store
        .package()?
        .ok_or_else(|| WcError::Invalid("missing package".into()))?;
    Ok((project, package))
}

pub(super) fn default_linkrev(general: &GeneralOptions) -> Option<&'static str> {
    general.linkcontrol.then_some("base")
}

/// Update a package, restoring any interrupted update before fetching the next manifest.
///
/// The output callback receives progress text including its trailing newline.
///
/// # Errors
///
/// Returns an error for invalid manifests, a file collision, or unsuccessful I/O.
pub async fn update_package(
    remote: &Remote<'_>,
    wc: &PackageWc,
    display_path: &Path,
    options: &UpdateOptions,
    general: &GeneralOptions,
    output: impl FnMut(&str),
) -> Result<(), WcError> {
    update_package_from_listing(remote, wc, display_path, options, general, None, output).await
}

pub(super) async fn update_package_from_listing(
    remote: &Remote<'_>,
    wc: &PackageWc,
    display_path: &Path,
    options: &UpdateOptions,
    general: &GeneralOptions,
    listing: Option<bytes::Bytes>,
    mut output: impl FnMut(&str),
) -> Result<(), WcError> {
    let (project, package) = identifiers(&wc.store)?;
    let source = Source {
        remote,
        project: &project,
        package: &package,
    };
    let meta = wc.store.meta_mode()?;
    let service_files = options.service_files && !meta;
    let limit = match options.size_limit {
        Some(limit) => Some(limit),
        None => wc.store.size_limit()?,
    };
    let mut current = wc.store.files()?;
    let mut update = PackageUpdate {
        wc,
        source,
        display_path,
        general,
        meta,
        output: &mut output,
    };

    update.clean_backup_temps()?;
    if let Some(pending) = wc.store.read_file(MANIFEST)?.filter(|raw| !raw.is_empty()) {
        (update.output)("resuming broken update...\n");
        let target = files_xml::pending(&pending)?;
        files_xml::validate_entries(&target)?;
        let replay_services = wc
            .store
            .read_file(SERVICE_MARKER)?
            .is_some_and(|saved| saved.as_slice() == &ManifestHash::digest(&pending)[..]);
        let active = update.restore_backup(&current)?;
        update
            .apply(
                &current,
                &target,
                &pending,
                replay_services || service_files && pinned_source(&target).is_ok(),
                Pass::Resume {
                    active: active.as_deref(),
                },
            )
            .await?;
        if let Some(active) = active {
            download::unlink(&update.backup_path(&active)?)?;
        }
        update.clean_transaction()?;
        current = target;
    } else {
        wc.store.write_file(MERGE_MARKER, None)?;
        wc.store.write_file(SERVICE_MARKER, None)?;
    }

    let raw = if let Some(raw) = listing {
        raw
    } else if service_files {
        update.select_service_listing(&current, options).await?.raw
    } else {
        let revision = update.select_revision(&current, options).await?;
        source
            .list(FilesQuery {
                revision: revision.as_deref(),
                link_revision: options.linkrev.as_deref().or(default_linkrev(general)),
                meta,
                ..FilesQuery::default()
            })
            .await?
    };
    let raw = files_xml::annotate(&raw, general, limit)?;
    let target = files_xml::pending(&raw)?;
    files_xml::validate_entries(&target)?;
    if service_files {
        pinned_revision(&target)?;
        // Bind the optional Rust journal record to this exact manifest,
        // leaving the transaction layout readable by Python osc.
        wc.store
            .write_file(SERVICE_MARKER, Some(&ManifestHash::digest(&raw)[..]))?;
    }
    wc.store.write_file(MANIFEST, Some(&raw))?;
    update
        .apply(&current, &target, &raw, service_files, Pass::New)
        .await?;
    update.clean_transaction()?;
    if options.link == LinkMode::Unexpand {
        wc.store.unmark_frozen_link()?;
    }
    if options.run_local_services && !meta {
        output("Running local source services\n");
        run_local_services(remote, wc, service_files, output).await?;
    }
    Ok(())
}

pub(super) async fn run_local_services(
    remote: &Remote<'_>,
    wc: &PackageWc,
    with_server_results: bool,
    output: impl FnMut(&str),
) -> Result<(), WcError> {
    if with_server_results && service_results_allowed(&wc.store.files()?) {
        service::run_local_with_server_results(remote, wc, output).await
    } else {
        service::run_local(remote, wc, ServiceSelection::Local, None, output).await
    }
}

fn pinned_revision(listing: &Directory) -> Result<Option<&str>, WcError> {
    if entries(listing).next().is_none() {
        Ok(None)
    } else {
        pinned_source(listing).map(Some)
    }
}

struct PackageUpdate<'a, F> {
    wc: &'a PackageWc,
    source: Source<'a>,
    display_path: &'a Path,
    general: &'a GeneralOptions,
    meta: bool,
    output: &'a mut F,
}

enum Pass<'a> {
    New,
    Resume { active: Option<&'a str> },
}

struct MergePaths {
    working: PathBuf,
    mine: PathBuf,
    theirs: PathBuf,
    pristine: PathBuf,
}

impl<F: FnMut(&str)> PackageUpdate<'_, F> {
    async fn select_service_listing(
        &mut self,
        local: &Directory,
        options: &UpdateOptions,
    ) -> Result<ServiceListing, WcError> {
        let link = link(local).filter(|info| is_link(info));
        let expanded = link.is_some_and(is_expanded);
        let mode = match options.link {
            LinkMode::Preserve if expanded => LinkMode::Expand,
            mode => mode,
        };
        let mut query = FilesQuery {
            revision: options.revision.as_deref(),
            link_revision: options.linkrev.as_deref().or(default_linkrev(self.general)),
            empty_link: mode == LinkMode::Expand && self.wc.store.exists("_linkrepair")?,
            ..FilesQuery::default()
        };
        if mode == LinkMode::Expand && self.retain_link_base(link, query)? {
            query.link_revision = link_base(link).or(query.link_revision);
        }
        let listing = self.source.service_listing(query, mode).await?;
        if options.revision.is_none() {
            if options.link == LinkMode::Expand && link.is_some() && !expanded {
                let revision = listing.directory.srcmd5.as_ref().and_then(source_text);
                (self.output)(&format!(
                    "Expanding to rev {}\n",
                    revision.unwrap_or("None")
                ));
            } else if options.link == LinkMode::Unexpand && expanded {
                let revision = revision_text(&listing.directory);
                (self.output)(&format!(
                    "Unexpanding to rev {}\n",
                    revision.unwrap_or("None")
                ));
            }
        }
        Ok(listing)
    }

    async fn select_revision(
        &mut self,
        local: &Directory,
        options: &UpdateOptions,
    ) -> Result<Option<String>, WcError> {
        let revision = options.revision.as_deref();
        let linkrev = options.linkrev.as_deref().or(default_linkrev(self.general));
        let meta = self.meta;
        let source = self.source;
        let link_mode = options.link;
        if revision.is_some() {
            if link_mode == LinkMode::Preserve {
                return Ok(options.revision.clone());
            }
            let upstream = source
                .directory(FilesQuery {
                    revision,
                    link_revision: linkrev,
                    ..FilesQuery::default()
                })
                .await?;
            let info = link(&upstream);
            if let (LinkMode::Expand, Some(error)) = (
                link_mode,
                info.and_then(|info| info.error.as_deref())
                    .filter(|error| !error.is_empty()),
            ) {
                return Err(WcError::Invalid(format!(
                    "LinkExpandError: {}/{}: {error}",
                    source.project, source.package
                )));
            }
            let expanded = match (link_mode, info) {
                (LinkMode::Expand, Some(info)) => info.xsrcmd5.as_ref(),
                (LinkMode::Unexpand, Some(info)) => info.lsrcmd5.as_ref(),
                _ => None,
            }
            .map(|hash| hash.as_str());
            return Ok(expanded
                .or_else(|| upstream.srcmd5.as_ref().and_then(source_text))
                .or(revision)
                .map(str::to_owned));
        }

        let link = link(local).filter(|info| is_link(info));
        if link_mode == LinkMode::Unexpand && link.is_some_and(is_expanded) {
            let upstream = source
                .directory(FilesQuery {
                    link_revision: linkrev,
                    meta,
                    ..FilesQuery::default()
                })
                .await?;
            let rev = revision_text(&upstream);
            (self.output)(&format!("Unexpanding to rev {}\n", rev.unwrap_or("None")));
            return Ok(rev.map(str::to_owned));
        }
        if link_mode == LinkMode::Expand
            || (link_mode != LinkMode::Unexpand && link.is_some_and(is_expanded))
        {
            let mut query = FilesQuery {
                link_revision: linkrev,
                meta,
                ..FilesQuery::default()
            };
            query.empty_link = self.wc.store.exists("_linkrepair")?;
            let previous = link_base(link);
            let rev = if self.retain_link_base(link, query)? {
                query.link_revision = previous.or(linkrev);
                source.expanded(query).await?
            } else {
                match source.expanded(query).await {
                    Err(error) if link.is_some() && !self.wc.store.exists("_linkrepair")? => {
                        if let Some(previous) = previous {
                            if let Ok(rev) = source
                                .expanded(FilesQuery {
                                    link_revision: Some(previous),
                                    ..query
                                })
                                .await
                            {
                                return Ok(self.report_expand(rev, link_mode, link));
                            }
                        } else if linkrev == Some("base") {
                            return Err(error);
                        }
                        let rev = source
                            .expanded(FilesQuery {
                                link_revision: Some("base"),
                                ..query
                            })
                            .await?;
                        mark_frozen(&self.wc.store, source.package, self.output)?;
                        rev
                    }
                    result => result?,
                }
            };
            return Ok(self.report_expand(rev, link_mode, link));
        }
        Ok(None)
    }

    fn retain_link_base(
        &self,
        link: Option<&LinkInfo>,
        query: FilesQuery<'_>,
    ) -> Result<bool, WcError> {
        let store = &self.wc.store;
        Ok(link.is_some()
            && query.revision.is_none()
            && !query.empty_link
            && (store.frozen_link()? || store.exists("_pulled")?))
    }

    fn report_expand(
        &mut self,
        rev: Option<String>,
        mode: LinkMode,
        link: Option<&LinkInfo>,
    ) -> Option<String> {
        if mode == LinkMode::Expand && link.is_some_and(|info| !is_expanded(info)) {
            (self.output)(&format!(
                "Expanding to rev {}\n",
                rev.as_deref().unwrap_or("None")
            ));
        }
        rev
    }

    fn restore_backup(&mut self, local: &Directory) -> Result<Option<String>, WcError> {
        let journal = self.wc.store.path(JOURNAL)?;
        let mut backups = fs::read_dir(&journal)?.filter_map(|entry| match entry {
            Ok(entry) if entry.file_name() == "_files" => None,
            entry => Some(entry),
        });
        let Some(entry) = backups.next().transpose()? else {
            return Ok(None);
        };
        if backups.next().transpose()?.is_some() {
            return Err(
                self.package_error("PackageInternalError", "too many files in '_in_update' dir")
            );
        }
        let filename = entry
            .file_name()
            .into_string()
            .map_err(|_| WcError::Invalid("invalid update backup name".into()))?;
        let backup = entry.path();
        let tracked = |name| entries(local).any(|entry| entry.name.as_deref() == Some(name));
        let name = if filename == FILES_BACKUP {
            "_files"
        } else {
            filename.as_str()
        };
        if !tracked(name) {
            if name.strip_suffix(".copy").is_some_and(tracked) {
                download::unlink(&backup)?;
                return Ok(None);
            }
            return Err(self.package_error(
                "PackageInternalError",
                &format!("'{filename}' is not known by meta but exists in '_in_update' dir"),
            ));
        }
        file_name(name)?;
        // A file already in conflict never creates a backup. Clear any entry written
        // by the interrupted merge so that we replay it against the old pristine.
        self.remove_tracking("_in_conflict", name)?;
        let working = self.wc.store.root().join(name);
        if working.is_file() {
            if download::same_contents(&working, &backup)? {
                return Ok(Some(name.to_owned()));
            }
            let saved = tempfile::Builder::new()
                .prefix(&format!("{name}."))
                .tempfile_in(self.wc.store.root())?;
            let (_, saved) = saved.keep().map_err(|error| error.error)?;
            fs::rename(&working, &saved)?;
            self.copy_backup(&backup, &working)?;
            (self.output)(&format!(
                "warning: it seems you modified '{}' after the broken update. Restored original file and saved modified version to '{}'.\n",
                working.display(),
                saved.display()
            ));
        } else {
            self.copy_backup(&backup, &working)?;
        }
        // Keep the backup until replay commits; another interruption must still
        // distinguish the restored original from a completed merge.
        Ok(Some(name.to_owned()))
    }

    async fn apply(
        &mut self,
        local: &Directory,
        target: &Directory,
        raw: &[u8],
        service_files: bool,
        pass: Pass<'_>,
    ) -> Result<(), WcError> {
        let prior: HashMap<_, _> = entries(local)
            .filter_map(|entry| Some((entry.name.as_deref()?, entry)))
            .collect();
        let store = &self.wc.store;
        let general = self.general;
        let state = PackageState::load(store)?;
        let committed = match pass {
            Pass::Resume { active: None } => store.read_file(MERGE_MARKER)?,
            Pass::Resume { active: Some(_) } => {
                store.write_file(MERGE_MARKER, None)?;
                None
            }
            Pass::New => None,
        };
        let committed = committed
            .as_deref()
            .and_then(|marker| marker.strip_prefix(&ManifestHash::digest(raw)[..]));
        let states = state.index();
        let status = |name: &str| {
            states
                .get(name)
                .copied()
                .unwrap_or_default()
                .status(store, name, general)
        };
        let mut changes = Changes::new(local, target, &prior);
        let revision = if service_files {
            pinned_revision(target)?
        } else {
            revision_text(target)
        };
        if let Some(index) = changes
            .kept
            .iter()
            .position(|(name, _)| committed == Some(name.as_bytes()))
        {
            // Finish the committed merge before another file can replace its marker.
            let (name, entry) = changes.kept.remove(index);
            let paths = self.merge_paths(name)?;
            if !self.cache_matches(name, entry.md5.as_ref())? {
                if let Some(md5) = &entry.md5
                    && download::matches_file(&paths.theirs, md5)?
                {
                    download::copy(&paths.theirs, &paths.pristine, entry.mtime)?;
                } else {
                    self.source
                        .download(entry, revision, self.meta, &paths.pristine)
                        .await?;
                }
            }
            let outcome = if state.conflicts.iter().any(|item| item == name) {
                Outcome::Conflict
            } else {
                Outcome::Clean
            };
            let status = self.finish_merge(name, &paths, outcome)?;
            self.stat(status, name);
        }
        if let Pass::Resume { active } = pass {
            let mut complete = Vec::new();
            for (index, (name, entry)) in changes.added.iter().enumerate() {
                if active != Some(*name)
                    && store.root().join(name).is_file()
                    && self.cache_matches(name, entry.md5.as_ref())?
                {
                    complete.push(index);
                }
            }
            for index in complete.into_iter().rev() {
                changes.added.remove(index);
            }
        }
        for (name, _) in &changes.added {
            let path = self.wc.store.root().join(name);
            if !prior.contains_key(name)
                && !self
                    .general
                    .exclude_glob
                    .iter()
                    .any(|pattern| fnmatch(pattern, name))
                && path.symlink_metadata().is_ok()
            {
                return Err(self.package_error(
                    "PackageFileConflict",
                    &format!(
                        "failed to add file '{name}' file/dir with the same name already exists"
                    ),
                ));
            }
        }

        for (name, entry) in changes.added {
            self.replace_file(name, entry, revision).await?;
            self.stat('A', name);
        }
        for (name, _) in changes.deleted {
            if self.wc.store.sources_is_file(name)?
                && !matches!(status(name)?, FileState::Modified | FileState::Conflict)
            {
                download::unlink(&self.wc.store.root().join(name))?;
            }
            self.wc.store.sources_delete_file(name)?;
            self.stat('D', name);
            if !self.remove_tracking("_to_be_deleted", name)? {
                self.remove_tracking("_in_conflict", name)?;
            }
        }
        for (name, entry) in changes.kept {
            let changed = prior
                .get(name)
                .is_some_and(|before| before.md5 != entry.md5);
            if let Pass::Resume { active } = pass
                && active != Some(name)
                && store.root().join(name).is_file()
                && self.cache_matches(name, entry.md5.as_ref())?
            {
                continue;
            }
            let state = status(name)?;
            match state {
                FileState::Modified if changed => {
                    let status = self.merge_file(name, entry, revision, raw).await?;
                    self.stat(status, name);
                }
                FileState::Missing => {
                    self.replace_file(name, entry, revision).await?;
                    (self.output)(&format!(
                        "Restored '{}'\n",
                        self.display_path.join(name).display()
                    ));
                }
                FileState::Conflict => {
                    let pristine = self.wc.store.sources_get_path(name)?;
                    self.source
                        .download(entry, revision, self.meta, &pristine)
                        .await?;
                    (self.output)(&format!("skipping '{name}' (this is due to conflicts)\n"));
                }
                FileState::Deleted if changed && self.wc.store.root().join(name).exists() => {
                    let status = self.merge_file(name, entry, revision, raw).await?;
                    self.stat(status, name);
                }
                FileState::Unchanged | FileState::Deleted if changed => {
                    self.replace_file(name, entry, revision).await?;
                    self.stat('U', name);
                }
                _ => {}
            }
        }
        if service_files && service_results_allowed(target) {
            for (name, entry) in changes.services {
                let path = self.wc.store.root().join(name);
                if path
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_file())
                    && let Some(md5) = &entry.md5
                    && download::matches_file(&path, md5)?
                {
                    continue;
                }
                self.source
                    .download(entry, revision, self.meta, &path)
                    .await?;
                self.stat('A', name);
            }
        }
        self.wc.store.set_files_raw(raw)?;
        if !self.meta {
            let raw = self.source.metadata().await?;
            if !raw.is_empty() {
                let mut stored = raw.to_vec();
                stored.push(b'\n');
                self.wc.store.write_file("_meta", Some(&stored))?;
            }
        }
        (self.output)(&format!(
            "At revision {}.\n",
            revision_text(target).unwrap_or("None")
        ));
        Ok(())
    }

    fn package_error(&self, class: &str, message: &str) -> WcError {
        WcError::Invalid(format!(
            "{class}: {}/{}: {message}",
            self.source.project, self.source.package
        ))
    }

    fn stat(&mut self, status: char, name: &str) {
        (self.output)(&format!(
            "{status}    {}\n",
            self.display_path.join(name).display()
        ));
    }

    fn cache_matches(&self, name: &str, md5: Option<&Md5>) -> Result<bool, WcError> {
        let Some(md5) = md5 else {
            return Ok(false);
        };
        let path = self.wc.store.sources_get_path(name)?;
        Ok(download::matches_file(&path, md5)?)
    }

    fn remove_tracking(&self, list: &str, name: &str) -> Result<bool, WcError> {
        let mut names = self.wc.store.read_list(list)?.unwrap_or_default();
        let before = names.len();
        names.retain(|entry| entry != name);
        if before == names.len() {
            return Ok(false);
        }
        self.wc
            .store
            .write_list(list, (!names.is_empty()).then_some(&names))?;
        Ok(true)
    }

    fn clean_backup_temps(&self) -> Result<(), WcError> {
        for entry in fs::read_dir(self.wc.store.root().join(".osc"))? {
            let entry = entry?;
            if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(BACKUP_TEMP_PREFIX.as_bytes())
            {
                download::unlink(&entry.path())?;
            }
        }
        Ok(())
    }

    fn backup_path(&self, name: &str) -> Result<PathBuf, WcError> {
        let name = if name == "_files" { FILES_BACKUP } else { name };
        Ok(self.wc.store.path(Path::new(JOURNAL).join(name))?)
    }

    fn copy_backup(&self, source: &Path, target: &Path) -> Result<(), WcError> {
        let mut staged = tempfile::Builder::new()
            .prefix(BACKUP_TEMP_PREFIX)
            .tempfile_in(self.wc.store.root().join(".osc"))?;
        io::copy(&mut File::open(source)?, &mut staged)?;
        download::publish(staged, target, None, source)
    }

    fn backup(&self, name: &str, source: &Path) -> Result<Option<PathBuf>, WcError> {
        if !source.is_file() {
            return Ok(None);
        }
        let backup = self.backup_path(name)?;
        if !backup.try_exists()? {
            self.copy_backup(source, &backup)?;
        }
        Ok(Some(backup))
    }

    async fn replace_file(
        &self,
        name: &str,
        entry: &DirectoryEntry,
        revision: Option<&str>,
    ) -> Result<(), WcError> {
        let working = self.wc.store.root().join(name);
        let pristine = self.wc.store.sources_get_path(name)?;
        let backup = self.backup(name, &working)?;
        if !self.cache_matches(name, entry.md5.as_ref())? {
            self.source
                .download(entry, revision, self.meta, &pristine)
                .await?;
        }
        download::copy(&pristine, &working, entry.mtime)?;
        if let Some(backup) = backup {
            download::unlink(&backup)?;
        }
        Ok(())
    }

    async fn merge_file(
        &self,
        name: &str,
        entry: &DirectoryEntry,
        revision: Option<&str>,
        manifest: &[u8],
    ) -> Result<char, WcError> {
        let paths = self.merge_paths(name)?;
        let backup = self.backup(name, &paths.working)?;
        fs::rename(&paths.working, &paths.mine)?;
        self.source
            .download(entry, revision, self.meta, &paths.theirs)
            .await?;
        let display = if self.display_path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            self.display_path
        };
        let outcome = merge::merge(
            &paths.working,
            &paths.mine,
            &paths.pristine,
            &paths.theirs,
            display,
        )?;
        if let Outcome::Conflict = outcome {
            let mut conflicts = self.wc.store.in_conflict()?;
            if !conflicts.iter().any(|item| item == name) {
                conflicts.push(name.to_owned());
                self.wc.store.set_in_conflict(Some(&conflicts))?;
            }
        }
        // Dropping the backup commits the working result. Until then replay
        // needs the old pristine as the merge base. The matching marker proves
        // that the sibling files belong to this update, not to the user.
        let marker = [&ManifestHash::digest(manifest)[..], name.as_bytes()].concat();
        self.wc.store.write_file(MERGE_MARKER, Some(&marker))?;
        if let Some(backup) = backup {
            download::unlink(&backup)?;
        }
        download::copy(&paths.theirs, &paths.pristine, entry.mtime)?;
        self.finish_merge(name, &paths, outcome)
    }

    fn merge_paths(&self, name: &str) -> Result<MergePaths, WcError> {
        let root = self.wc.store.root();
        Ok(MergePaths {
            working: root.join(name),
            mine: root.join(format!("{name}.mine")),
            theirs: root.join(format!("{name}.new")),
            pristine: self.wc.store.sources_get_path(name)?,
        })
    }

    fn finish_merge(
        &self,
        name: &str,
        paths: &MergePaths,
        outcome: Outcome,
    ) -> Result<char, WcError> {
        let status = match outcome {
            Outcome::Clean => {
                download::unlink(&paths.mine)?;
                download::unlink(&paths.theirs)?;
                'G'
            }
            Outcome::Conflict => {
                self.remove_tracking("_to_be_deleted", name)?;
                'C'
            }
        };
        self.wc.store.write_file(MERGE_MARKER, None)?;
        Ok(status)
    }

    fn clean_transaction(&self) -> Result<(), WcError> {
        self.wc.store.write_file(MERGE_MARKER, None)?;
        download::unlink(&self.wc.store.path(MANIFEST)?)?;
        self.wc.store.write_file(SERVICE_MARKER, None)?;
        match fs::remove_dir(self.wc.store.path(JOURNAL)?) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

type NamedEntry<'a> = (&'a str, &'a DirectoryEntry);

#[derive(Default)]
struct Changes<'a> {
    added: Vec<NamedEntry<'a>>,
    deleted: Vec<NamedEntry<'a>>,
    kept: Vec<NamedEntry<'a>>,
    services: Vec<NamedEntry<'a>>,
}

impl<'a> Changes<'a> {
    fn new(
        local: &'a Directory,
        target: &'a Directory,
        prior: &HashMap<&str, &DirectoryEntry>,
    ) -> Self {
        let mut changes = Self::default();
        let mut names = HashSet::new();
        for entry in entries(target) {
            let name = entry.name.as_deref().unwrap_or_default();
            names.insert(name);
            if entry.skipped.is_some() {
                if files_xml::is_service_file(name) {
                    changes.services.push((name, entry));
                } else {
                    changes.deleted.push((name, entry));
                }
            } else if prior.get(name).is_some_and(|entry| entry.skipped.is_none()) {
                changes.kept.push((name, entry));
            } else {
                changes.added.push((name, entry));
            }
        }
        for entry in entries(local)
            .filter(|entry| !names.contains(entry.name.as_deref().unwrap_or_default()))
        {
            changes
                .deleted
                .push((entry.name.as_deref().unwrap_or_default(), entry));
        }
        changes
    }
}

/// Update existing checkouts, remove packages deleted upstream, and fetch newly available packages.
///
/// # Errors
///
/// Returns an error if a package collides with local files, or if a request or update fails.
pub async fn update_project(
    remote: &Remote<'_>,
    apiurl: &Url,
    wc: &ProjectWc,
    path: &Path,
    options: &UpdateOptions,
    general: &GeneralOptions,
    mut output: impl FnMut(&str),
) -> Result<(), WcError> {
    let project = wc
        .store
        .project()?
        .ok_or_else(|| WcError::Invalid("missing project".into()))?;
    checkout::validate_project(&project)?;
    let available = checkout::list_packages(remote, &project).await?;
    let mut tracker = if general.do_package_tracking {
        checkout::load_tracker(wc, &project, &available)?
    } else {
        let mut packages = Vec::new();
        for name in &available {
            let local = Store::open_unchecked(&wc.store.root().join(name))?;
            if local
                .root()
                .symlink_metadata()
                .is_ok_and(|metadata| metadata.is_dir())
                && local.kind()? == Some(StoreKind::Package)
            {
                packages.push(crate::store::TrackedPackage {
                    name: name.clone(),
                    state: " ".into(),
                });
            }
        }
        ProjectPackages {
            name: project,
            packages,
        }
    };
    let result = update_project_packages(
        remote,
        apiurl,
        wc,
        path,
        &available,
        &mut tracker,
        options,
        general,
        &mut output,
    )
    .await;
    if general.do_package_tracking {
        let written = set_packages(&wc.store, &tracker);
        result.and(written)
    } else {
        result
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the project transaction operates on a borrowed tracker and checkout context"
)]
async fn update_project_packages(
    remote: &Remote<'_>,
    apiurl: &Url,
    wc: &ProjectWc,
    path: &Path,
    available: &[String],
    tracker: &mut ProjectPackages,
    options: &UpdateOptions,
    general: &GeneralOptions,
    output: &mut impl FnMut(&str),
) -> Result<(), WcError> {
    let root = wc.store.root();
    let missing: Vec<_> = available
        .iter()
        .filter(|name| !tracker.packages.iter().any(|entry| &entry.name == *name))
        .map(String::as_str)
        .collect();
    let names: Vec<_> = tracker
        .packages
        .iter()
        .filter(|entry| {
            matches!(entry.state.as_str(), " " | "D") && root.join(&entry.name).is_dir()
        })
        .map(|entry| entry.name.as_str())
        .chain(missing.iter().copied())
        .collect();
    let info = source_info(remote, &tracker.name, &names).await?;
    let available: HashSet<_> = available.iter().map(String::as_str).collect();
    let mut index = 0;
    while index < tracker.packages.len() {
        let entry = &tracker.packages[index];
        let name = entry.name.as_str();
        if !available.contains(name) && entry.state != "A" {
            let display = path.join(name);
            let actual = root.join(name);
            if git_checkout(&actual)? {
                output(&format!("Skipping git managed package  {name}\n"));
            } else if actual.is_dir() {
                delete_package(&actual, &display, general, output)?;
            }
            tracker.packages.remove(index);
        } else {
            index += 1;
        }
    }
    let project = tracker.name.clone();
    let checkout_options = CheckoutOptions {
        link: options.link,
        linkrev: options.linkrev.clone(),
        size_limit: options.size_limit,
        service_files: options.service_files,
        run_local_services: options.run_local_services,
        ..CheckoutOptions::default()
    };
    for index in 0..tracker.packages.len() {
        let entry = &tracker.packages[index];
        let actual = root.join(&entry.name);
        let display = path.join(&entry.name);
        let name = entry.name.as_str();
        if entry.state == "A" {
            if available.contains(name) {
                return Err(package_exists(&project, name));
            }
            continue;
        }
        if !actual.is_dir() {
            let source = Source {
                remote,
                project: &project,
                package: name,
            };
            let prepared = checkout::prepare(source, &checkout_options, general).await?;
            checkout::write_package(
                source,
                apiurl,
                &display,
                None,
                prepared,
                &checkout_options,
                general,
                output,
            )
            .await?;
            if entry.state == "D" {
                tracker.packages[index].state = " ".into();
            }
            continue;
        }
        if actual.symlink_metadata()?.is_symlink() {
            return Err(WcError::Invalid(format!(
                "cannot update symbolic link '{}'",
                display.display()
            )));
        }
        if git_checkout(&actual)? {
            output(&format!("Skipping git managed package  {name}\n"));
            continue;
        }
        let package = PackageWc::open(&display)?;
        let local = package.store.files()?;
        let link = link(&local);
        let source = Source {
            remote,
            project: &project,
            package: name,
        };
        let mut update = UpdateOptions {
            linkrev: options.linkrev.clone(),
            size_limit: options.size_limit,
            service_files: options.service_files,
            run_local_services: options.run_local_services,
            link: if options.service_files {
                options.link
            } else {
                LinkMode::Preserve
            },
            ..UpdateOptions::default()
        };
        if entry.state == " " {
            if !options.service_files
                && options.link == LinkMode::Expand
                && link.is_some_and(|info| is_link(info) && !is_expanded(info))
            {
                let link = link.filter(|info| is_link(info));
                let rev = if let Some(info) =
                    link.filter(|info| info.error.as_deref().is_none_or(str::is_empty))
                {
                    info.xsrcmd5.as_ref().map(ToString::to_string)
                } else {
                    let revision = revision_text(&local);
                    let query = FilesQuery {
                        revision,
                        link_revision: options.linkrev.as_deref().or(default_linkrev(general)),
                        ..FilesQuery::default()
                    };
                    match source.expanded(query).await {
                        Ok(rev) => rev,
                        Err(error) if query.link_revision == Some("base") => return Err(error),
                        Err(_) => {
                            let rev = source
                                .expanded(FilesQuery {
                                    link_revision: Some("base"),
                                    ..query
                                })
                                .await?;
                            mark_frozen(&package.store, name, output)?;
                            rev
                        }
                    }
                };
                output(&format!(
                    "Expanding to rev {}\n",
                    rev.as_deref().unwrap_or("None")
                ));
                update.revision = rev;
            } else if !options.service_files
                && options.link == LinkMode::Unexpand
                && link.is_some_and(is_expanded)
            {
                update.revision = link
                    .and_then(|info| info.lsrcmd5.as_ref())
                    .map(ToString::to_string);
                output(&format!(
                    "Unexpanding to rev {}\n",
                    update.revision.as_deref().unwrap_or("None")
                ));
            }
            output(&format!("Updating {name}\n"));
        }
        if update.revision.is_some()
            || options.service_files
            || options.run_local_services
            || needs_update(&local, info.get(name))
            || package.store.exists(MANIFEST)?
        {
            update_package(remote, &package, &display, &update, general, &mut *output).await?;
        } else if entry.state == " " {
            output(&format!(
                "At revision {}.\n",
                revision_text(&local).unwrap_or("None")
            ));
        }
        if entry.state == " " && options.link == LinkMode::Unexpand {
            package.store.unmark_frozen_link()?;
        }
    }
    for name in missing {
        let actual = root.join(name);
        if actual.symlink_metadata().is_ok()
            && (!general.do_package_tracking
                || !general
                    .exclude_glob
                    .iter()
                    .any(|pattern| fnmatch(pattern, name)))
        {
            return Err(package_exists(&project, name));
        }
        if options.link == LinkMode::Preserve {
            let Some(info) = info.get(name) else {
                continue;
            };
            if let Some(link) = info
                .linked
                .first()
                .filter(|linked| linked.project == project)
            {
                output(&format!(
                    "Skipping {name} (link to package {})\n",
                    link.package
                ));
                continue;
            }
        }
        output(&format!("checking out new package {name}\n"));
        let source = Source {
            remote,
            project: &project,
            package: name,
        };
        let prepared = checkout::prepare(source, &checkout_options, general).await?;
        let track = general
            .do_package_tracking
            .then_some((&wc.store, &mut *tracker));
        checkout::write_package(
            source,
            apiurl,
            &path.join(name),
            track,
            prepared,
            &checkout_options,
            general,
            output,
        )
        .await?;
    }
    Ok(())
}

fn git_checkout(path: &Path) -> Result<bool, WcError> {
    Ok(path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_dir())
        && (Store::open_unchecked(path)?.exists("_scm")? || path.join(".git").exists()))
}

fn package_exists(project: &str, package: &str) -> WcError {
    WcError::Invalid(format!(
        "PackageExists: {project}/{package}: can't add package '{package}': Object already exists"
    ))
}

fn delete_package(
    actual: &Path,
    display: &Path,
    general: &GeneralOptions,
    output: &mut impl FnMut(&str),
) -> Result<(), WcError> {
    if actual.symlink_metadata()?.is_symlink() {
        return Err(WcError::Invalid(format!(
            "cannot remove symbolic link '{}'",
            display.display()
        )));
    }
    let wc = PackageWc::open(actual)?;
    for (name, state) in wc.statuses(general)? {
        if !matches!(
            state,
            FileState::Modified | FileState::Conflict | FileState::Added | FileState::Unversioned
        ) {
            download::unlink(&actual.join(&name))?;
            output(&format!("D    {}\n", display.join(name).display()));
        }
    }
    let mut printed = display.join("..");
    if let Some(name) = display.file_name() {
        printed.push(name);
    }
    output(&format!("D    {}\n", printed.display()));
    fs::remove_dir_all(actual.join(".osc"))?;
    match fs::remove_dir(actual) {
        Ok(()) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::NotFound
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

#[derive(Deserialize)]
struct SourceInfoList {
    #[serde(rename = "sourceinfo", default)]
    packages: Vec<SourceInfo>,
}

#[derive(Deserialize)]
struct SourceInfo {
    #[serde(rename = "@package")]
    name: String,
    #[serde(rename = "@srcmd5")]
    srcmd5: Option<String>,
    #[serde(rename = "@lsrcmd5")]
    lsrcmd5: Option<String>,
    #[serde(default)]
    linked: Vec<Linked>,
}

#[derive(Deserialize)]
struct Linked {
    #[serde(rename = "@project")]
    project: String,
    #[serde(rename = "@package")]
    package: String,
}

async fn source_info(
    remote: &Remote<'_>,
    project: &str,
    names: &[&str],
) -> Result<HashMap<String, SourceInfo>, WcError> {
    let mut packages = HashMap::new();
    let mut chunks: Vec<_> = if names.is_empty() {
        vec![names]
    } else {
        names.chunks(100).rev().collect()
    };
    let mut nofilename = true;
    while let Some(chunk) = chunks.pop() {
        let mut query = vec![
            ("view", QueryValue::Text("info")),
            ("nofilename", QueryValue::Bool(nofilename)),
        ];
        if !chunk.is_empty() {
            query.push(("package", QueryValue::Repeated(chunk)));
        }
        match remote
            .send(
                Method::GET,
                &["source", project],
                &query,
                RequestBody::Empty,
            )
            .await
        {
            Err(ApiError::Http {
                code: StatusCode::BAD_REQUEST,
                ..
            }) if nofilename => {
                nofilename = false;
                chunks.push(chunk);
            }
            Err(ApiError::Http {
                code: StatusCode::URI_TOO_LONG | StatusCode::INTERNAL_SERVER_ERROR,
                ..
            }) if !chunk.is_empty() => {
                if let [package] = chunk {
                    return Err(WcError::Invalid(format!(
                        "package name too long: {package}"
                    )));
                }
                let (left, right) = chunk.split_at(chunk.len() / 2);
                chunks.extend([right, left]);
            }
            response => {
                let raw = response?.bytes().await.map_err(ApiError::from)?;
                let list: SourceInfoList = xml::from_str(xml_text(&raw)?)?;
                for mut info in list.packages {
                    package_name(&info.name)?;
                    packages.insert(std::mem::take(&mut info.name), info);
                }
            }
        }
    }
    Ok(packages)
}

fn needs_update(local: &Directory, upstream: Option<&SourceInfo>) -> bool {
    let Some(upstream) = upstream else {
        return true;
    };
    let source = local.srcmd5.as_ref().and_then(source_text);
    let link = link(local).filter(|info| is_link(info));
    if link.is_some_and(is_expanded) {
        return upstream.srcmd5.as_deref() != source;
    }
    if let Some(service) = local.items.iter().find_map(|item| match item {
        DirectoryItem::ServiceInfo(service)
            if service.xsrcmd5.is_some() || service.lsrcmd5.is_some() =>
        {
            Some(service)
        }
        _ => None,
    }) {
        let expanded = service.lsrcmd5.is_some() && service.xsrcmd5.is_none();
        if expanded {
            return true;
        }
        if let Some(_link) = link {
            return upstream.lsrcmd5.as_deref()
                != service.xsrcmd5.as_ref().map(|hash| hash.as_str());
        }
        return true;
    }
    if let Some(link) = link {
        upstream.lsrcmd5.as_deref() != link.lsrcmd5.as_ref().map(|hash| hash.as_str())
    } else {
        upstream.srcmd5.as_deref() != source
    }
}
