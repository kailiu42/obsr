//! Create projects, packages, and standalone source file checkouts.

mod scm;

use std::fs;
use std::io;
use std::path::Path;

use obsr_model::types::ProjectName;
use obsr_model::xml::package::PackageChild;
use obsr_model::xml::project::ProjectChild;
use obsr_model::xml::{self, Directory, PackageMeta};
use reqwest::Method;
use url::Url;

use super::download;
use super::files_xml::{self, entries, file_name, package_name, set_packages, xml_text};
use super::update::{self, LinkMode, Source, UpdateOptions, default_linkrev, link, source_text};
use super::{PackageWc, ProjectWc, WcError};
use crate::api::{ApiError, RequestBody};
use crate::config::GeneralOptions;
use crate::remote::Remote;
use crate::remote::source::{FileQuery, FilesQuery};
use crate::store::{ProjectPackages, Store, StoreKind, TrackedPackage};

/// Settings used for a package or project checkout.
#[derive(Debug, Clone, Default)]
pub struct CheckoutOptions {
    /// Requested source revision.
    pub revision: Option<String>,
    /// Source revision of the link target to use during expansion.
    pub linkrev: Option<String>,
    /// Skip files exceeding this limit in bytes, and persist it in the checkout.
    pub size_limit: Option<u64>,
    /// Check out package metadata rather than sources.
    pub meta: bool,
    /// Request expansion unless the mode explicitly specifies unexpanded sources.
    pub link: LinkMode,
    /// Include server-generated files without adding them to the pristine cache.
    pub service_files: bool,
    /// Run local source services after creating and updating a working copy.
    pub run_local_services: bool,
}

/// Create a local native package with an empty file manifest.
///
/// # Errors
///
/// Returns an error if the path is already initialized or its state cannot be written.
pub fn init_package(
    root: &Path,
    apiurl: &Url,
    project: &str,
    package: &str,
    options: &CheckoutOptions,
) -> Result<PackageWc, WcError> {
    package_name(package)?;
    validate_project(project)?;
    let store = init_store(root, apiurl, project, StoreKind::Package)?;
    store.set_package(Some(package))?;
    if options.meta {
        store.mark_meta_mode()?;
    }
    if let Some(limit) = options.size_limit.filter(|limit| *limit != 0) {
        store.set_size_limit(Some(limit))?;
    }
    store.set_files_raw(b"<directory />\n")?;
    PackageWc::open(root)
}

/// Create a local project, optionally recording an empty list of tracked packages.
///
/// # Errors
///
/// Returns an error if the path is already initialized or its state cannot be written.
pub fn init_project(
    root: &Path,
    apiurl: &Url,
    project: &str,
    general: &GeneralOptions,
) -> Result<ProjectWc, WcError> {
    validate_project(project)?;
    let store = init_store(root, apiurl, project, StoreKind::Project)?;
    if general.do_package_tracking {
        set_packages(
            &store,
            &ProjectPackages {
                name: project.to_owned(),
                packages: Vec::new(),
            },
        )?;
    }
    ProjectWc::open(root)
}

fn init_store(root: &Path, apiurl: &Url, project: &str, kind: StoreKind) -> Result<Store, WcError> {
    if !root.is_dir() {
        if root.symlink_metadata().is_ok() {
            return Err(WcError::Invalid(format!(
                "error: '{}' is no directory",
                root.display()
            )));
        }
        match kind {
            StoreKind::Project => fs::create_dir_all(root)?,
            StoreKind::Package => fs::create_dir(root)?,
        }
    }
    let metadata = root.join(".osc");
    match fs::create_dir(metadata) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return Err(WcError::Invalid(format!(
                "error: '{}' is already an initialized osc working copy",
                root.display()
            )));
        }
        Err(error) => return Err(error.into()),
    }
    let store = Store::open_unchecked(root)?;
    store.write_string("_osclib_version", Some(Store::VERSION))?;
    store.set_apiurl(Some(apiurl.as_str()))?;
    store.set_project(Some(project))?;
    Ok(store)
}

pub(super) fn validate_project(project: &str) -> Result<(), WcError> {
    ProjectName::try_from(project).map_err(|error| WcError::Invalid(error.to_string()))?;
    Ok(())
}

/// Check whether an explicit revision is available for a package to be checked out.
///
/// # Errors
///
/// Returns an error if the upstream directory request fails.
pub async fn check_revision(
    remote: &Remote<'_>,
    project: &str,
    package: &str,
    revision: &str,
    general: &GeneralOptions,
) -> Result<bool, WcError> {
    validate_project(project)?;
    package_name(package)?;
    Source {
        remote,
        project,
        package,
    }
    .check_revision(revision, default_linkrev(general))
    .await
}

/// Download one file into the supplied directory without creating a working copy.
///
/// # Errors
///
/// Returns an error if the name is invalid or the source file cannot be downloaded.
pub async fn checkout_file(
    remote: &Remote<'_>,
    project: &str,
    package: &str,
    file: &str,
    directory: &Path,
    options: &CheckoutOptions,
    general: &GeneralOptions,
) -> Result<(), WcError> {
    validate_project(project)?;
    package_name(package)?;
    file_name(file)?;
    let source = Source {
        remote,
        project,
        package,
    };
    if options.service_files && !options.meta {
        let listing = source
            .service_listing(
                FilesQuery {
                    revision: options.revision.as_deref(),
                    link_revision: options.linkrev.as_deref().or(default_linkrev(general)),
                    ..FilesQuery::default()
                },
                checkout_link_mode(options),
            )
            .await?
            .directory;
        files_xml::validate_entries(&listing)?;
        let entry = entries(&listing)
            .find(|entry| entry.name.as_deref() == Some(file))
            .filter(|_| {
                !files_xml::is_service_file(file) || update::service_results_allowed(&listing)
            })
            .ok_or_else(|| {
                WcError::Invalid(format!(
                    "file '{file}' is not in the selected source directory"
                ))
            })?;
        return source
            .download(
                entry,
                Some(update::pinned_source(&listing)?),
                false,
                &directory.join(file),
            )
            .await;
    }
    let mut revision = options.revision.as_deref().or(Some("latest"));
    let mut expected = None;
    let mut mtime = None;
    let listing;
    if options.link != LinkMode::Unexpand {
        listing = source
            .directory(FilesQuery {
                revision,
                link_revision: options.linkrev.as_deref().or(default_linkrev(general)),
                expand: true,
                ..FilesQuery::default()
            })
            .await?;
        revision = listing.srcmd5.as_ref().and_then(source_text);
        if let Some(entry) = entries(&listing).find(|entry| entry.name.as_deref() == Some(file)) {
            expected = entry.md5.as_ref();
            mtime = entry.mtime;
        }
    }
    let response = remote
        .get_file(
            project,
            package,
            file,
            FileQuery {
                revision,
                ..FileQuery::default()
            },
        )
        .await?;
    download::fetch(response, &directory.join(file), expected, mtime).await
}

/// Recover files from a server-side deleted package, without creating a working copy.
///
/// # Errors
///
/// Returns an error if the listing is invalid or any download fails.
pub async fn checkout_deleted(
    remote: &Remote<'_>,
    project: &str,
    package: &str,
    directory: &Path,
    options: &CheckoutOptions,
    mut output: impl FnMut(&str),
) -> Result<(), WcError> {
    validate_project(project)?;
    package_name(package)?;
    let source = Source {
        remote,
        project,
        package,
    };
    let revision = options.revision.as_deref().unwrap_or("latest");
    let listing = source
        .directory(FilesQuery {
            revision: Some(revision),
            deleted: true,
            ..FilesQuery::default()
        })
        .await?;
    for entry in entries(&listing) {
        file_name(entry.name.as_deref().unwrap_or_default())?;
    }
    if directory.is_dir() {
        output(&format!(
            "Restoring in existing directory {}\n",
            directory.display()
        ));
    } else {
        output(&format!("Creating {}\n", directory.display()));
        fs::create_dir_all(directory)?;
    }
    for entry in entries(&listing) {
        let name = entry.name.as_deref().unwrap_or_default();
        output(&format!("Restoring {name} to {}\n", directory.display()));
        let response = remote
            .get_file(
                project,
                package,
                name,
                FileQuery {
                    revision: Some(revision),
                    deleted: true,
                    ..FileQuery::default()
                },
            )
            .await?;
        download::fetch(response, &directory.join(name), entry.md5.as_ref(), None).await?;
    }
    output("done.\n");
    Ok(())
}

/// The local placement of a package checkout.
#[derive(Debug, Clone, Copy)]
pub enum Destination<'a> {
    /// Keep a project working copy as the package directory's parent.
    Project(&'a Path),
    /// Keep a standalone package working copy at this path.
    Standalone(&'a Path),
}

/// Check out a package and update its tracker if placed inside a project.
///
/// # Errors
///
/// Returns an error if metadata cannot be fetched or a local checkout cannot be created.
#[expect(
    clippy::too_many_arguments,
    reason = "the target can be a project or a standalone checkout"
)]
pub async fn checkout_package(
    remote: &Remote<'_>,
    apiurl: &Url,
    project: &str,
    package: &str,
    destination: Destination<'_>,
    options: &CheckoutOptions,
    general: &GeneralOptions,
    mut output: impl FnMut(&str),
) -> Result<(), WcError> {
    validate_project(project)?;
    package_name(package)?;
    let source = Source {
        remote,
        project,
        package,
    };
    let prepared = prepare(source, options, general).await?;
    let project_wc;
    let mut packages;
    let dir;
    let track = match destination {
        Destination::Standalone(path) => {
            dir = path.to_owned();
            None
        }
        Destination::Project(parent) => {
            let store = Store::open_unchecked(parent)?;
            match store.kind()? {
                Some(StoreKind::Package) => return Err(WcError::Invalid(
                    "checkout_package: package/project clash. Moving myself away not implemented"
                        .into(),
                )),
                Some(StoreKind::Project) => project_wc = ProjectWc::open(parent)?,
                None => {
                    output(&format!("A    {}\n", parent.display()));
                    project_wc = init_project(parent, apiurl, project, general)?;
                }
            }
            dir = parent.join(package);
            if Store::open_unchecked(&dir)?.kind()? == Some(StoreKind::Project) {
                return Err(WcError::Invalid(
                    "checkout_package: package/project clash. Moving project away not implemented"
                        .into(),
                ));
            }
            if general.do_package_tracking {
                let available = list_packages(remote, project).await?;
                packages = load_tracker(&project_wc, project, &available)?;
                Some((&project_wc.store, &mut packages))
            } else {
                None
            }
        }
    };
    write_package(
        source,
        apiurl,
        &dir,
        track,
        prepared,
        options,
        general,
        &mut output,
    )
    .await
}

pub(super) enum Prepared {
    Native(NativeCheckout),
    Scm(Box<scm::Checkout>),
}

pub(super) struct NativeCheckout {
    revision: Option<String>,
    frozen: bool,
    listing: Option<bytes::Bytes>,
}

fn checkout_link_mode(options: &CheckoutOptions) -> LinkMode {
    if options.link == LinkMode::Unexpand {
        LinkMode::Unexpand
    } else {
        LinkMode::Expand
    }
}

pub(super) async fn prepare(
    source: Source<'_>,
    options: &CheckoutOptions,
    general: &GeneralOptions,
) -> Result<Prepared, WcError> {
    if let Some(scm) = package_scm(source, options.revision.as_deref()).await? {
        return Ok(Prepared::Scm(Box::new(scm)));
    }
    if let Some(revision) = options.revision.as_deref()
        && !source
            .check_revision(revision, default_linkrev(general))
            .await?
    {
        return Err(WcError::Invalid(format!(
            "Revision '{revision}' does not exist"
        )));
    }
    prepare_native(source, options, general).await
}

async fn package_scm(
    source: Source<'_>,
    revision: Option<&str>,
) -> Result<Option<scm::Checkout>, WcError> {
    let raw = source.metadata().await?;
    let meta: PackageMeta = xml::from_str(xml_text(&raw)?)?;
    let Some(url) = meta.children.iter().find_map(|item| match item {
        PackageChild::ScmSync(url) if !url.is_empty() => Some(url.as_str()),
        _ => None,
    }) else {
        return Ok(None);
    };
    Ok(Some(scm::package(url, source, revision).await?))
}

async fn prepare_native(
    source: Source<'_>,
    options: &CheckoutOptions,
    general: &GeneralOptions,
) -> Result<Prepared, WcError> {
    let mut prepared = NativeCheckout {
        revision: options.revision.clone(),
        frozen: false,
        listing: None,
    };
    let query = FilesQuery {
        revision: options.revision.as_deref(),
        link_revision: options.linkrev.as_deref().or(default_linkrev(general)),
        meta: options.meta,
        ..FilesQuery::default()
    };
    if options.service_files && !options.meta {
        prepared.listing = Some(
            source
                .service_listing(query, checkout_link_mode(options))
                .await?
                .raw,
        );
    } else if options.link != LinkMode::Unexpand {
        let expanded = match source.expanded(query).await {
            Ok(rev) => rev,
            Err(error) => {
                if query.link_revision == Some("base") {
                    return Err(error);
                }
                let rev = source
                    .expanded(FilesQuery {
                        link_revision: Some("base"),
                        ..query
                    })
                    .await?;
                prepared.frozen = rev.is_some();
                rev
            }
        };
        if expanded.is_some() {
            prepared.revision = expanded;
        }
    }
    Ok(Prepared::Native(prepared))
}

#[expect(
    clippy::too_many_arguments,
    reason = "one checkout transaction updates both the package and optional project tracker"
)]
pub(super) async fn write_package(
    source: Source<'_>,
    apiurl: &Url,
    path: &Path,
    track: Option<(&Store, &mut ProjectPackages)>,
    prepared: Prepared,
    options: &CheckoutOptions,
    general: &GeneralOptions,
    output: &mut impl FnMut(&str),
) -> Result<(), WcError> {
    let prepared = match prepared {
        Prepared::Native(prepared) => prepared,
        Prepared::Scm(checkout) => {
            let exported = checkout.is_export();
            checkout
                .install(path, apiurl, source.project, Some(source.package))
                .await?;
            if let Some((store, tracker)) = track {
                track_package(tracker, source.package);
                set_packages(store, tracker)?;
            }
            scm_progress(path, exported, output);
            return Ok(());
        }
    };
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.is_symlink())
    {
        return Err(WcError::Invalid(format!(
            "cannot check out into symbolic link '{}'",
            path.display()
        )));
    }
    if !path.exists() {
        output(&format!("A    {}\n", path.display()));
    }
    let wc = init_package(path, apiurl, source.project, source.package, options)?;
    if prepared.frozen {
        update::mark_frozen(&wc.store, source.package, output)?;
    }
    if let Some((store, tracker)) = track {
        track_package(tracker, source.package);
        set_packages(store, tracker)?;
    }
    update::update_package_from_listing(
        source.remote,
        &wc,
        path,
        &UpdateOptions {
            revision: prepared.revision,
            size_limit: options.size_limit,
            service_files: options.service_files,
            ..UpdateOptions::default()
        },
        general,
        prepared.listing,
        &mut *output,
    )
    .await?;
    if options.run_local_services && !options.meta {
        output("Running all source services local\n");
        update::run_local_services(source.remote, &wc, options.service_files, output).await?;
    }
    Ok(())
}

/// Clone an SCM-managed project or check out its packages, skipping native sibling links.
///
/// # Errors
///
/// Returns an error if the project already exists or cannot be completely checked out.
#[expect(
    clippy::too_many_arguments,
    reason = "progress and warnings are written to separate caller-provided streams"
)]
pub async fn checkout_project(
    remote: &Remote<'_>,
    apiurl: &Url,
    project: &str,
    root: &Path,
    options: &CheckoutOptions,
    general: &GeneralOptions,
    mut output: impl FnMut(&str),
    mut warning: impl FnMut(&str),
) -> Result<(), WcError> {
    validate_project(project)?;
    if root.exists() {
        return Err(WcError::Invalid(format!(
            "osc: project directory '{}' already exists",
            root.display()
        )));
    }
    let meta = remote.project_metadata(project).await?;
    if let Some(url) = meta.children.iter().find_map(|item| match item {
        ProjectChild::ScmSync(url) if !url.is_empty() => Some(url.as_str()),
        _ => None,
    }) {
        let checkout = scm::Checkout::new(url)?;
        let exported = checkout.is_export();
        checkout.install(root, apiurl, project, None).await?;
        scm_progress(root, exported, &mut output);
        return Ok(());
    }
    let wc = init_project(root, apiurl, project, general)?;
    let names = list_packages(remote, project).await?;
    output(&format!("A    {}\n", root.display()));
    let mut tracker = ProjectPackages {
        name: project.to_owned(),
        packages: Vec::new(),
    };
    let package_options = CheckoutOptions {
        revision: None,
        ..options.clone()
    };
    for package in names {
        let source = Source {
            remote,
            project,
            package: &package,
        };
        let scm = package_scm(source, None).await?;
        if scm.is_none()
            && let Ok(listing) = source
                .directory(FilesQuery {
                    link_revision: default_linkrev(general),
                    ..FilesQuery::default()
                })
                .await
            && let Some(info) = link(&listing)
            && info.error.as_deref().is_none_or(str::is_empty)
            && info
                .project
                .as_ref()
                .is_some_and(|target| target.as_str() == project)
            && let Some(target) = &info.package
        {
            output(&format!("S    {package} link to package {target}\n"));
            continue;
        }
        let mut unexpanded;
        let prepared = match scm {
            Some(checkout) => Ok(Prepared::Scm(Box::new(checkout))),
            None => prepare_native(source, &package_options, general).await,
        };
        let (prepared, options) = match prepared {
            Err(WcError::Invalid(message)) if message.starts_with("LinkExpandError: ") => {
                warning(&format!(
                    "Link cannot be expanded:\n {message}\nUse \"osc repairlink\" for fixing merge conflicts:\n\n"
                ));
                unexpanded = package_options.clone();
                unexpanded.link = LinkMode::Unexpand;
                unexpanded.linkrev = None;
                (
                    prepare_native(source, &unexpanded, general).await?,
                    &unexpanded,
                )
            }
            result => (result?, &package_options),
        };
        let track = general
            .do_package_tracking
            .then_some((&wc.store, &mut tracker));
        write_package(
            source,
            apiurl,
            &root.join(&package),
            track,
            prepared,
            options,
            general,
            &mut output,
        )
        .await?;
    }
    Ok(())
}

fn scm_progress(path: &Path, exported: bool, output: &mut impl FnMut(&str)) {
    output(&format!("A    {}\n", path.display()));
    if exported {
        output("Exported a Git subdirectory. Run Git commands in the original repository.\n");
    }
}

pub(super) async fn list_packages(
    remote: &Remote<'_>,
    project: &str,
) -> Result<Vec<String>, WcError> {
    let raw = remote
        .send(Method::GET, &["source", project], &[], RequestBody::Empty)
        .await?
        .bytes()
        .await
        .map_err(ApiError::from)?;
    let listing: Directory = xml::from_str(xml_text(&raw)?)?;
    entries(&listing)
        .map(|entry| Ok(package_name(entry.name.as_deref().unwrap_or_default())?.into()))
        .collect()
}

pub(super) fn load_tracker(
    wc: &ProjectWc,
    project: &str,
    available: &[String],
) -> Result<ProjectPackages, WcError> {
    if wc.store.packages()?.is_some() {
        return wc.tracked_packages();
    }
    // A checkout created with tracking disabled can be imported on the next tracked operation.
    let mut tracker = ProjectPackages {
        name: project.to_owned(),
        packages: Vec::new(),
    };
    for entry in fs::read_dir(wc.store.root())? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name
            .to_str()
            .filter(|name| available.iter().any(|pkg| pkg == name))
        else {
            continue;
        };
        let store = Store::open_unchecked(&entry.path())?;
        if store.kind()? != Some(StoreKind::Package) {
            continue;
        }
        if !store.exists("_scm")? {
            PackageWc::open(store.root())?;
        }
        if store.package()?.as_deref() == Some(name) {
            track_package(&mut tracker, name);
        }
    }
    set_packages(&wc.store, &tracker)?;
    Ok(tracker)
}

fn track_package(tracker: &mut ProjectPackages, package: &str) {
    if let Some(entry) = tracker
        .packages
        .iter_mut()
        .find(|entry| entry.name == package)
    {
        entry.state = " ".into();
    } else {
        tracker.packages.push(TrackedPackage {
            name: package.to_owned(),
            state: " ".into(),
        });
    }
}
