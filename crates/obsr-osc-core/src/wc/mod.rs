//! Native OBS working-copy discovery, state, and operations.

pub mod changes;
pub mod checkout;
pub mod commit;
pub mod diff;
mod download;
mod files_xml;
mod merge;
pub mod service;
pub mod state;
pub mod update;

use std::io;
use std::path::{Component, Path, PathBuf};

use obsr_model::types::PackageName;
use obsr_model::xml::XmlError;
use thiserror::Error;

use crate::api::ApiError;
use crate::remote::Remote;
use crate::store::{ProjectPackages, Store, StoreError, StoreKind};

pub use state::FileState;

/// Failure to inspect or change an OBS working copy.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WcError {
    /// Metadata could not be read or written.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A working file could not be inspected or changed.
    #[error(transparent)]
    Io(#[from] io::Error),
    /// A request to the OBS API failed.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// Working-copy XML or an XML response was invalid.
    #[error(transparent)]
    Xml(#[from] XmlError),
    /// The path is not a working copy of the expected kind.
    #[error("Directory '{}' is not {expected}", path.display())]
    NotWorkingCopy {
        /// Path as supplied by the caller.
        path: PathBuf,
        /// Description of the expected working copy.
        expected: &'static str,
    },
    /// The command needs a native working copy, not a Git checkout.
    #[error("operations on a Git working copy are not supported")]
    Scm,
    /// The working copy needs repair before it can be used.
    #[error(
        "Your working copy '{dir}' is in an inconsistent state.\n\
         Please run 'osc repairwc {dir}'{repair}\n\
         of the working copy afterwards (via 'osc status {dir}')",
        dir = path.display(),
        repair = if *package {
            " (Note this might _remove_\nfiles from the .osc/ dir). Please check the state"
        } else {
            " and check the state"
        },
    )]
    Inconsistent {
        /// Working copy as supplied by the caller.
        path: PathBuf,
        /// Whether the working copy contains package sources.
        package: bool,
        /// Store paths that need repair.
        entries: Vec<String>,
    },
    /// Nothing by this name is tracked or present in the working copy.
    #[error("osc: '{0}' is not under version control")]
    Unversioned(String),
    /// A local source service exited unsuccessfully.
    #[error("a source service failed with exit code {0}")]
    ServiceExit(u8),
    /// Operation-specific invalid input or working-copy state.
    #[error("{0}")]
    Invalid(String),
}

/// An exact package checkout with consistent `.osc` metadata and pristine sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageWc {
    /// Anchored access to the package metadata and pristine sources.
    pub store: Store,
}

impl PackageWc {
    /// Opens exactly `path`, migrating legacy stores and checking local consistency.
    ///
    /// An interrupted update is left for the update command to resume.
    ///
    /// # Errors
    ///
    /// Returns an error if this is not a native package, or the store cannot be read.
    pub fn open(path: &Path) -> Result<Self, WcError> {
        let store = open_kind(path, StoreKind::Package)?;
        let package = Self { store };
        let mut entries = missing_metadata(
            &package.store,
            &[
                "_project",
                "_package",
                "_apiurl",
                "_files",
                "_osclib_version",
            ],
        )?;
        if entries.is_empty() {
            let state = state::PackageState::load(&package.store)?;
            if !package.store.exists("_in_update/_files")? {
                entries = state.inconsistent_sources(&package.store)?;
            }
        }
        check_entries(path, true, entries)?;
        Ok(package)
    }

    /// Resolves a package directory or one of its immediate files, even if the file is missing.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory is not a native package or the file name is invalid.
    pub fn discover(path: &Path) -> Result<(Self, Option<String>), WcError> {
        if path.is_dir() {
            return Self::open(path).map(|package| (package, None));
        }
        let (dir, name) = split_file(path)?;
        Ok((Self::open(dir)?, Some(name.to_owned())))
    }
}

/// An exact OBS project checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectWc {
    /// Anchored access to the project metadata and package tracker.
    pub store: Store,
    path: PathBuf,
}

impl ProjectWc {
    /// Opens exactly `path`, migrating a legacy store when necessary.
    ///
    /// # Errors
    ///
    /// Returns an error if this is not a native project or its metadata is missing.
    pub fn open(path: &Path) -> Result<Self, WcError> {
        let store = open_kind(path, StoreKind::Project)?;
        check_entries(
            path,
            false,
            missing_metadata(&store, &["_project", "_apiurl"])?,
        )?;
        Ok(Self {
            store,
            path: path.to_owned(),
        })
    }

    /// Reads project package tracking, validating its names before they can be used as paths.
    ///
    /// # Errors
    ///
    /// Returns an error if the tracker is missing, malformed or contains an invalid package name.
    pub fn tracked_packages(&self) -> Result<ProjectPackages, WcError> {
        let packages = self.store.packages().map_err(|error| match error {
            StoreError::Xml { path, .. } => WcError::Invalid(format!(
                "Cannot read package file '{}'. You can try to remove it and then run osc repairwc.",
                path.display()
            )),
            error => error.into(),
        })?;
        let Some(mut packages) = packages else {
            return Err(WcError::Inconsistent {
                path: self.path.clone(),
                package: false,
                entries: vec!["_packages".to_owned()],
            });
        };
        for package in &mut packages.packages {
            package.name = PackageName::try_from(std::mem::take(&mut package.name))
                .map_err(|error| WcError::Invalid(error.to_string()))?
                .into();
        }
        Ok(packages)
    }

    /// Imports native package checkouts when the legacy tracker exists but is empty.
    ///
    /// A populated tracker is never changed. An absent tracker still requires repair.
    ///
    /// # Errors
    ///
    /// Returns an error if the upstream package listing or local package metadata cannot be read.
    pub async fn migrate_empty_tracker(&self, remote: &Remote<'_>) -> Result<(), WcError> {
        let metadata = match self.store.path("_packages")?.metadata() {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        };
        if metadata.len() == 0 && metadata.is_file() {
            let project = self
                .store
                .project()?
                .ok_or_else(|| WcError::Invalid("project has no name".to_owned()))?;
            let available = checkout::list_packages(remote, &project).await?;
            checkout::load_tracker(self, &project, &available)?;
        }
        Ok(())
    }
}

/// Whether a path is managed by Git or marked as an SCM checkout.
///
/// Native `.osc` metadata takes precedence over `.git` in the same directory.
///
/// # Errors
///
/// Returns an error if the markers cannot be inspected.
pub fn is_scm_managed(path: &Path) -> Result<bool, WcError> {
    let start = Store::open_unchecked(path)?;
    for dir in start.root().ancestors() {
        if !dir.is_dir() {
            continue;
        }
        let store = Store::open_unchecked(dir)?;
        if store.kind()?.is_some() {
            return Ok(store.exists("_scm")?);
        }
        if dir.join(".git").try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn validate_local_name(name: &str) -> Result<(), WcError> {
    if !matches!(Path::new(name).components().next(), Some(Component::Normal(part)) if part == name)
        || name == ".osc"
        || name.contains(['\0', '\r', '\n'])
    {
        return Err(WcError::Invalid(format!(
            "invalid working copy file name '{name}'"
        )));
    }
    Ok(())
}

fn split_file(path: &Path) -> Result<(&Path, &str), WcError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            WcError::Invalid(format!("invalid working copy path '{}'", path.display()))
        })?;
    validate_local_name(name)?;
    let dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    Ok((dir, name))
}

fn open_kind(path: &Path, kind: StoreKind) -> Result<Store, WcError> {
    let store = Store::open_unchecked(path)?;
    let found = if store.root().is_dir() {
        store.kind()?
    } else {
        None
    };
    if found != Some(kind) {
        if found.is_none() && is_scm_managed(path)? {
            return Err(WcError::Scm);
        }
        return Err(WcError::NotWorkingCopy {
            path: path.to_owned(),
            expected: match (found, kind) {
                (None, _) => "a working copy",
                (_, StoreKind::Project) => "an OBS SCM working copy of a project",
                (_, StoreKind::Package) => "an OBS SCM working copy of a package",
            },
        });
    }
    if store.exists("_scm")? {
        return Err(WcError::Scm);
    }
    Ok(Store::open(path)?)
}

fn missing_metadata(store: &Store, required: &[&str]) -> Result<Vec<String>, WcError> {
    let mut entries = Vec::new();
    for &name in required {
        if !store.path(name)?.is_file() {
            entries.push(name.to_owned());
        }
    }
    Ok(entries)
}

fn check_entries(path: &Path, package: bool, entries: Vec<String>) -> Result<(), WcError> {
    if entries.is_empty() {
        Ok(())
    } else {
        Err(WcError::Inconsistent {
            path: path.to_owned(),
            package,
            entries,
        })
    }
}
