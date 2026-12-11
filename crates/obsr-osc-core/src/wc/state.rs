//! Classification of local files and packages before their next commit.

use std::collections::{BTreeMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use md5::{Digest, Md5};
use obsr_model::types::FileName;
use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem, DirectoryRevision};

use super::{PackageWc, ProjectWc, WcError, validate_local_name};
use crate::config::GeneralOptions;
use crate::store::Store;
use crate::util::fnmatch;

/// State reported for a source file by `osc status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileState {
    /// Contents match the pristine source.
    Unchanged,
    /// Contents differ from the pristine source.
    Modified,
    /// Newly scheduled for addition.
    Added,
    /// Scheduled for deletion.
    Deleted,
    /// An update left a conflict.
    Conflict,
    /// Omitted from the checkout, for example by a size limit.
    Skipped,
    /// A tracked file was deleted and then added again.
    Replaced,
    /// The expected working file is absent.
    Missing,
    /// The working file is not tracked.
    Unversioned,
}

impl FileState {
    /// Returns the single-character osc status code.
    #[must_use]
    pub const fn code(self) -> char {
        match self {
            Self::Unchanged => ' ',
            Self::Modified => 'M',
            Self::Added => 'A',
            Self::Deleted => 'D',
            Self::Conflict => 'C',
            Self::Skipped => 'S',
            Self::Replaced => 'R',
            Self::Missing => '!',
            Self::Unversioned => '?',
        }
    }
}

impl fmt::Display for FileState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl PackageWc {
    /// Classifies a single working file, regardless of ignore patterns.
    ///
    /// # Errors
    ///
    /// Returns an error if the file is neither tracked nor present, or cannot be read.
    pub fn status(&self, name: &str, options: &GeneralOptions) -> Result<FileState, WcError> {
        validate_local_name(name)?;
        let state = PackageState::load(&self.store)?;
        state.entry(name).status(&self.store, name, options)
    }

    /// Classifies all tracked and visible unversioned files in name order.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory, store, or a required file cannot be read.
    pub fn statuses(
        &self,
        options: &GeneralOptions,
    ) -> Result<BTreeMap<String, FileState>, WcError> {
        self.get_status(None, options, Excluded::Hide, &[])
    }

    /// Classifies one selected file or all working files, omitting the requested states.
    ///
    /// # Errors
    ///
    /// Returns an error if a selected file does not exist or a required file cannot be read.
    pub fn get_status(
        &self,
        name: Option<&str>,
        options: &GeneralOptions,
        excluded: Excluded,
        exclude_states: &[FileState],
    ) -> Result<BTreeMap<String, FileState>, WcError> {
        let mut result = BTreeMap::new();
        if let Some(name) = name {
            let status = self.status(name, options)?;
            if !exclude_states.contains(&status) {
                result.insert(name.to_owned(), status);
            }
            return Ok(result);
        }
        let state = PackageState::load(&self.store)?;
        let entries = state.index();
        for (&name, &entry) in &entries {
            let status = entry.status(&self.store, name, options)?;
            if !exclude_states.contains(&status) {
                result.insert(name.to_owned(), status);
            }
        }
        if !exclude_states.contains(&FileState::Unversioned) {
            for entry in fs::read_dir(self.store.root())? {
                let entry = entry?;
                let name = local_entry_name(entry.file_name())?;
                if name == ".osc" || entries.contains_key(name.as_str()) {
                    continue;
                }
                let ignored = is_excluded(&name, options);
                if (ignored && excluded == Excluded::Show) || (!ignored && !entry.path().is_dir()) {
                    result.insert(name, FileState::Unversioned);
                }
            }
        }
        Ok(result)
    }
}

/// Whether to display local entries matched by `exclude_glob`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Excluded {
    /// Keep ignored entries out of status output.
    Hide,
    /// Include ignored entries other than `.osc` itself.
    Show,
}

impl ProjectWc {
    /// Returns a package's single-character project status, without opening its working copy.
    ///
    /// # Errors
    ///
    /// Returns an error if the name is invalid or untracked and absent.
    pub fn status(&self, name: &str, options: &GeneralOptions) -> Result<char, WcError> {
        validate_local_name(name)?;
        let tracked = if options.do_package_tracking {
            self.tracked_packages()?
                .packages
                .into_iter()
                .find(|package| package.name == name)
        } else {
            None
        };
        project_status(
            name,
            tracked.as_ref().map(|package| package.state.as_str()),
            self.store.root().join(name).try_exists()?,
        )
    }

    /// Classifies the tracked packages and visible unversioned entries in name order.
    ///
    /// Returns an empty list when project package tracking is disabled.
    ///
    /// # Errors
    ///
    /// Returns an error if local package metadata or the project directory cannot be read.
    pub fn statuses(&self, options: &GeneralOptions) -> Result<BTreeMap<String, char>, WcError> {
        let mut result = BTreeMap::new();
        if !options.do_package_tracking {
            return Ok(result);
        }
        for package in self.tracked_packages()?.packages {
            let exists = self.store.root().join(&package.name).try_exists()?;
            let status = project_status(&package.name, Some(&package.state), exists)?;
            result.entry(package.name).or_insert(status);
        }
        for entry in fs::read_dir(self.store.root())? {
            let name = local_entry_name(entry?.file_name())?;
            if name != ".osc" && !is_excluded(&name, options) {
                result.entry(name).or_insert('?');
            }
        }
        Ok(result)
    }
}

fn project_status(name: &str, tracked: Option<&str>, exists: bool) -> Result<char, WcError> {
    match (tracked, exists) {
        (None, false) => Err(WcError::Unversioned(name.to_owned())),
        (None, true) => Ok('?'),
        (Some(" " | "A"), false) => Ok('!'),
        (Some(state), _) => {
            let mut chars = state.chars();
            match (chars.next(), chars.next()) {
                (Some(code), None) => Ok(code),
                _ => Err(WcError::Invalid(format!(
                    "invalid tracking state '{state}' for package '{name}'"
                ))),
            }
        }
    }
}

pub(super) struct PackageState {
    pub(super) revision: Option<DirectoryRevision>,
    pub(super) files: Vec<(String, DirectoryEntry)>,
    pub(super) added: Vec<String>,
    pub(super) deleted: Vec<String>,
    pub(super) conflicts: Vec<String>,
}

impl PackageState {
    pub(super) fn load(store: &Store) -> Result<Self, WcError> {
        let listing = store.files()?;
        let files = listing
            .items
            .into_iter()
            .filter_map(|item| match item {
                DirectoryItem::Entry(entry) => Some(entry),
                _ => None,
            })
            .map(|mut entry| {
                let name = entry.name.take().ok_or_else(|| {
                    WcError::Invalid("working copy source listing has an unnamed entry".to_owned())
                })?;
                let name = FileName::try_from(name)
                    .map_err(|error| WcError::Invalid(error.to_string()))?;
                Ok((name.into(), entry))
            })
            .collect::<Result<_, WcError>>()?;
        let state = Self {
            revision: listing.rev,
            files,
            added: store.to_be_added()?,
            deleted: store.to_be_deleted()?,
            conflicts: store.in_conflict()?,
        };
        for name in state
            .added
            .iter()
            .chain(&state.deleted)
            .chain(&state.conflicts)
        {
            validate_local_name(name)?;
        }
        Ok(state)
    }

    pub(super) fn entry(&self, name: &str) -> Entry<'_> {
        let listed = |names: &[String]| names.iter().any(|item| item == name);
        Entry {
            metadata: self
                .files
                .iter()
                .find(|(item, _)| item == name)
                .map(|(_, entry)| entry),
            added: listed(&self.added),
            deleted: listed(&self.deleted),
            conflict: listed(&self.conflicts),
        }
    }

    pub(super) fn index(&self) -> BTreeMap<&str, Entry<'_>> {
        let mut entries = BTreeMap::<_, Entry<'_>>::new();
        for (name, entry) in &self.files {
            entries
                .entry(name.as_str())
                .or_default()
                .metadata
                .get_or_insert(entry);
        }
        for name in &self.added {
            entries.entry(name.as_str()).or_default().added = true;
        }
        for name in &self.deleted {
            entries.entry(name.as_str()).or_default().deleted = true;
        }
        for name in &self.conflicts {
            entries.entry(name.as_str()).or_default().conflict = true;
        }
        entries
    }

    pub(super) fn inconsistent_sources(&self, store: &Store) -> Result<Vec<String>, WcError> {
        let sources = match store.sources_list_files() {
            Ok(sources) => sources,
            Err(crate::store::StoreError::InconsistentSources { entries, .. }) => {
                return Ok(entries
                    .into_iter()
                    .map(|name| name.to_string_lossy().into_owned())
                    .collect());
            }
            Err(error) => return Err(error.into()),
        };
        let mut actual: HashSet<&OsStr> = sources.iter().map(OsString::as_os_str).collect();
        let mut known = HashSet::with_capacity(self.files.len());
        let mut dirty = Vec::new();
        for (name, entry) in &self.files {
            known.insert(name.as_str());
            if actual.remove(OsStr::new(name)) == entry.skipped.is_some() {
                dirty.push(name.clone());
            }
        }
        dirty.extend(
            actual
                .into_iter()
                .map(|name| name.to_string_lossy().into_owned()),
        );
        dirty.extend(
            self.deleted
                .iter()
                .chain(&self.conflicts)
                .filter(|name| !known.contains(name.as_str()))
                .cloned(),
        );
        dirty.sort_unstable();
        dirty.dedup();
        Ok(dirty)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Entry<'a> {
    pub(super) metadata: Option<&'a DirectoryEntry>,
    pub(super) added: bool,
    pub(super) deleted: bool,
    conflict: bool,
}

impl Entry<'_> {
    pub(super) fn status(
        self,
        store: &Store,
        name: &str,
        options: &GeneralOptions,
    ) -> Result<FileState, WcError> {
        if self.deleted {
            return Ok(FileState::Deleted);
        }
        if self.conflict {
            return Ok(FileState::Conflict);
        }
        if self.metadata.is_some_and(|entry| entry.skipped.is_some()) {
            return Ok(FileState::Skipped);
        }

        let local = store.root().join(name);
        let working = match fs::metadata(&local) {
            Ok(metadata) => Some(metadata),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if self.added {
            return match working {
                None => Ok(FileState::Missing),
                Some(_) if store.sources_is_file(name)? => Ok(FileState::Replaced),
                Some(_) => Ok(FileState::Added),
            };
        }
        if let Some(entry) = self.metadata {
            if !store.sources_is_file(name)? {
                return Err(WcError::Inconsistent {
                    path: store.root().to_owned(),
                    package: true,
                    entries: vec![name.to_owned()],
                });
            }
            return match working {
                None => Ok(FileState::Missing),
                Some(metadata) => tracked_file_status(&local, &metadata, entry, options),
            };
        }
        if working.is_some() || local.is_symlink() {
            return Ok(FileState::Unversioned);
        }
        Err(WcError::Unversioned(name.to_owned()))
    }
}

fn tracked_file_status(
    path: &Path,
    metadata: &Metadata,
    entry: &DirectoryEntry,
    options: &GeneralOptions,
) -> Result<FileState, WcError> {
    if options.status_mtime_heuristic
        && let Some(mtime) = entry.mtime
        && metadata.modified()?.duration_since(UNIX_EPOCH).ok() == Some(Duration::from_secs(mtime))
    {
        return Ok(FileState::Unchanged);
    }
    let Some(expected) = &entry.md5 else {
        return Ok(FileState::Modified);
    };
    let mut file = File::open(path)?;
    let mut digest = Md5::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let size = file.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        digest.update(&buffer[..size]);
    }
    let hex = b"0123456789abcdef";
    let equal = digest
        .finalize()
        .iter()
        .flat_map(|&byte| [hex[usize::from(byte >> 4)], hex[usize::from(byte & 0xf)]])
        .eq(expected.as_str().bytes());
    Ok(if equal {
        FileState::Unchanged
    } else {
        FileState::Modified
    })
}

pub(super) fn is_excluded(name: &str, options: &GeneralOptions) -> bool {
    options
        .exclude_glob
        .iter()
        .any(|pattern| fnmatch(pattern, name))
}

pub(super) fn local_entry_name(name: OsString) -> Result<String, WcError> {
    name.into_string()
        .map_err(|name| WcError::Invalid(format!("working copy has a non-UTF-8 entry: {name:?}")))
}
