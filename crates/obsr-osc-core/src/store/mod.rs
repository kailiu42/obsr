//! Local `.osc` working-copy metadata and pristine sources.

mod metadata;
mod version;
mod xml;

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write as _};
use std::path::{self, Component, Path, PathBuf};

use obsr_model::xml::XmlError;
use thiserror::Error;

pub use metadata::{BuildRepository, BuildRoot, Metadata, ProjectPackages, TrackedPackage};

const STORE_DIR: &str = ".osc";
const SOURCES_DIR: &str = "sources";
const VERSION_FILE: &str = "_osclib_version";

/// The difference between project and package `.osc` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreKind {
    /// A checkout with a `_project` marker and no `_package` marker.
    Project,
    /// A checkout with both `_project` and `_package` markers.
    Package,
}

/// An error reading, writing, or migrating an OBS working copy.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum StoreError {
    /// No supported `.osc` working copy of the requested kind exists at this path.
    #[error("directory '{path}' is not an osc working copy{expected}")]
    NoWorkingCopy {
        /// Working-copy path.
        path: PathBuf,
        /// Description of the required kind, if any.
        expected: &'static str,
    },
    /// The `.osc` version is not supported.
    #[error(
        "the osc metadata of your working copy '{path}' has version {version}, \
         but should have version {}; do a fresh checkout or update your client",
        Store::VERSION
    )]
    WorkingCopyWrongVersion {
        /// Working-copy path.
        path: PathBuf,
        /// Version found on disk.
        version: String,
    },
    /// The pristine cache contains entries other than regular files.
    #[error("'{path}' contains entries other than regular files: {entries:?}")]
    InconsistentSources {
        /// Pristine cache directory.
        path: PathBuf,
        /// Unexpected entries.
        entries: Vec<OsString>,
    },
    /// A requested path would not address an entry in the store.
    #[error("invalid osc store path '{path}'")]
    InvalidPath {
        /// Rejected path.
        path: PathBuf,
    },
    /// The working copy contains missing or invalid local metadata.
    #[error("invalid osc metadata '{path}': {reason}")]
    InvalidMetadata {
        /// Invalid or missing file.
        path: PathBuf,
        /// Explanation of the problem.
        reason: &'static str,
    },
    /// XML could not be read or written.
    #[error("'{path}': {source}")]
    Xml {
        /// XML metadata path.
        path: PathBuf,
        /// XML codec error.
        #[source]
        source: XmlError,
    },
    /// A filesystem operation failed.
    #[error("'{path}': {source}")]
    Io {
        /// Path of the failed operation.
        path: PathBuf,
        /// Filesystem error.
        #[source]
        source: io::Error,
    },
}

/// Filesystem access to an OBS project or package checkout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    root: PathBuf,
}

impl Store {
    /// Current on-disk osc metadata version.
    pub const VERSION: &str = "2.0";

    /// Opens the working copy rooted at `path`, migrating supported older versions in place.
    ///
    /// # Errors
    ///
    /// Returns an error if this is not an OBS working copy, its version is unsupported,
    /// or the metadata cannot be read or migrated.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let store = Self::open_unchecked(path)?;
        store.check_version()?;
        if store.kind()?.is_none() {
            return Err(store.no_working_copy(""));
        }
        Ok(store)
    }

    /// Anchors metadata access at `path` without checking or changing the working copy.
    ///
    /// Use this when initializing a checkout or inspecting metadata without migrating it.
    ///
    /// # Errors
    ///
    /// Returns an error if the path cannot be made absolute.
    pub fn open_unchecked(path: &Path) -> Result<Self, StoreError> {
        let input = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        let mut root = path::absolute(input).map_err(|source| io_error(path, source))?;
        if root.components().any(|part| part == Component::ParentDir) {
            // Like osc's abspath, normalize `..` without resolving symlinks.
            let mut normalized = PathBuf::new();
            for part in root.components() {
                if part == Component::ParentDir {
                    normalized.pop();
                } else {
                    normalized.push(part);
                }
            }
            root = normalized;
        }
        Ok(Self { root })
    }

    /// Reads `_apiurl` from the closest enclosing OBS working copy without migrating it.
    ///
    /// An absent URL in the closest checkout does not inherit from a parent checkout.
    ///
    /// # Errors
    ///
    /// Returns an error if metadata cannot be inspected or the URL is not readable text.
    pub fn find_apiurl(start: &Path) -> Result<Option<String>, StoreError> {
        let start = Self::open_unchecked(start)?;
        for root in start.root.ancestors() {
            let project = root.join(STORE_DIR).join("_project");
            match project.try_exists() {
                Ok(true) => {
                    return Self {
                        root: root.to_owned(),
                    }
                    .apiurl();
                }
                Ok(false) => {}
                Err(source) if source.kind() == io::ErrorKind::NotADirectory => {}
                Err(source) => return Err(io_error(&project, source)),
            }
        }
        Ok(None)
    }

    /// Returns the working-copy root (not the `.osc` directory).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Classifies the working copy from its current marker files, without checking versions.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker paths cannot be inspected.
    pub fn kind(&self) -> Result<Option<StoreKind>, StoreError> {
        if !self.exists("_project")? {
            Ok(None)
        } else if self.exists("_package")? {
            Ok(Some(StoreKind::Package))
        } else {
            Ok(Some(StoreKind::Project))
        }
    }

    /// Resolves a relative metadata path inside `.osc`, including optional subdirectories.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, absolute, or traversing path.
    pub fn path(&self, name: impl AsRef<Path>) -> Result<PathBuf, StoreError> {
        let name = name.as_ref();
        if name.as_os_str().is_empty()
            || !name
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(StoreError::InvalidPath {
                path: name.to_owned(),
            });
        }
        Ok(self.root.join(STORE_DIR).join(name))
    }

    /// Checks whether a metadata path exists.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or filesystem failures other than absence.
    pub fn exists(&self, name: impl AsRef<Path>) -> Result<bool, StoreError> {
        let path = self.path(name)?;
        path.try_exists().map_err(|source| io_error(&path, source))
    }

    /// Lists the top-level non-directory entries in `.osc`.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be read.
    pub fn entries(&self) -> Result<Vec<OsString>, StoreError> {
        let path = self.root.join(STORE_DIR);
        fs::read_dir(&path)
            .map_err(|source| io_error(&path, source))?
            .filter_map(|entry| match entry {
                Ok(entry) if entry.path().is_dir() => None,
                Ok(entry) => Some(Ok(entry.file_name())),
                Err(source) => Some(Err(io_error(&path, source))),
            })
            .collect()
    }

    /// Reads metadata verbatim, returning `None` if the file is absent.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or failed reads other than absence.
    pub fn read_file(&self, name: impl AsRef<Path>) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.path(name)?;
        optional(&path, fs::read(&path))
    }

    /// Replaces metadata by writing through `<name>.new`, or removes it for `None`.
    ///
    /// The final rename is atomic; like osc, concurrent writers are not serialized.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or filesystem failures.
    pub fn write_file(
        &self,
        name: impl AsRef<Path>,
        value: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        let path = self.path(name)?;
        let Some(value) = value else {
            return optional(&path, fs::remove_file(&path)).map(|_| ());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
        }

        let mut staged_name = path.as_os_str().to_owned();
        staged_name.push(".new");
        let staged = Path::new(&staged_name);
        let mut file = match File::create_new(staged) {
            Ok(file) => file,
            Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
                // Replace an abandoned stage without following symlinks or truncating hardlinks.
                optional(staged, fs::remove_file(staged))?;
                File::create_new(staged).map_err(|source| io_error(staged, source))?
            }
            Err(source) => return Err(io_error(staged, source)),
        };
        let result = (|| {
            file.write_all(value)
                .map_err(|source| io_error(staged, source))?;
            drop(file);
            fs::rename(staged, &path).map_err(|source| io_error(&path, source))
        })();
        if result.is_err() {
            let _ = fs::remove_file(staged);
        }
        result
    }

    /// Reads the first line of a text file, trimming leading and trailing whitespace.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths, non-UTF-8 text, or failed reads other than absence.
    pub fn read_string(&self, name: impl AsRef<Path>) -> Result<Option<String>, StoreError> {
        let path = self.path(name)?;
        let Some(file) = optional(&path, File::open(&path))? else {
            return Ok(None);
        };
        let mut value = String::new();
        BufReader::new(file)
            .read_line(&mut value)
            .map_err(|source| io_error(&path, source))?;
        let first = value
            .split_once('\r')
            .map_or(value.as_str(), |(first, _)| first);
        Ok(Some(first.trim().to_owned()))
    }

    /// Writes text followed by a newline, or removes the file for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or filesystem failures.
    pub fn write_string(
        &self,
        name: impl AsRef<Path>,
        value: Option<&str>,
    ) -> Result<(), StoreError> {
        let value = value.map(|value| format!("{value}\n"));
        self.write_file(name, value.as_deref().map(str::as_bytes))
    }

    /// Reads an unsigned decimal integer, treating missing or invalid numbers as absent.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths, non-UTF-8 text, or failed reads other than absence.
    pub fn read_int(&self, name: impl AsRef<Path>) -> Result<Option<u64>, StoreError> {
        Ok(self
            .read_string(name)?
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse().ok()))
    }

    /// Writes an unsigned decimal integer followed by a newline, or removes it for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or filesystem failures.
    pub fn write_int(&self, name: impl AsRef<Path>, value: Option<u64>) -> Result<(), StoreError> {
        let value = value.map(|value| format!("{value}\n"));
        self.write_file(name, value.as_deref().map(str::as_bytes))
    }

    /// Reads metadata one line at a time without stripping whitespace within a line.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths, non-UTF-8 text, or failed reads other than absence.
    pub fn read_list(&self, name: impl AsRef<Path>) -> Result<Option<Vec<String>>, StoreError> {
        let path = self.path(name)?;
        Ok(optional(&path, fs::read_to_string(&path))?
            .map(|text| universal_lines(&text).map(str::to_owned).collect()))
    }

    /// Writes one line (with a newline) per entry, or removes the file for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or filesystem failures.
    pub fn write_list<S: AsRef<str>>(
        &self,
        name: impl AsRef<Path>,
        value: Option<&[S]>,
    ) -> Result<(), StoreError> {
        let value = value.map(|lines| {
            let mut text = String::new();
            for line in lines {
                text.push_str(line.as_ref());
                text.push('\n');
            }
            text
        });
        self.write_file(name, value.as_deref().map(str::as_bytes))
    }

    /// Resolves a plain source filename, creating `.osc/sources` if needed.
    ///
    /// # Errors
    ///
    /// Returns an error if the name is not a plain filename or the cache cannot be created.
    pub fn sources_get_path(&self, name: impl AsRef<OsStr>) -> Result<PathBuf, StoreError> {
        let name = name.as_ref();
        let path = Path::new(name);
        match path.components().next() {
            Some(Component::Normal(file)) if file == name => {}
            _ => {
                return Err(StoreError::InvalidPath {
                    path: path.to_owned(),
                });
            }
        }
        let dir = self.root.join(STORE_DIR).join(SOURCES_DIR);
        fs::create_dir_all(&dir).map_err(|source| io_error(&dir, source))?;
        Ok(dir.join(name))
    }

    /// Lists pristine files, reporting inconsistent entries rather than silently omitting them.
    ///
    /// A missing sources directory or a legacy `sources` file yields an empty list.
    ///
    /// # Errors
    ///
    /// Returns an error if the cache cannot be read or contains non-file entries.
    pub fn sources_list_files(&self) -> Result<Vec<OsString>, StoreError> {
        let path = self.root.join(STORE_DIR).join(SOURCES_DIR);
        let entries = match fs::read_dir(&path) {
            Ok(entries) => entries,
            Err(source)
                if matches!(
                    source.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(Vec::new());
            }
            Err(source) => return Err(io_error(&path, source)),
        };
        let mut files = Vec::new();
        let mut invalid = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| io_error(&path, source))?;
            if entry.path().is_file() {
                files.push(entry.file_name());
            } else {
                invalid.push(entry.file_name());
            }
        }
        if invalid.is_empty() {
            Ok(files)
        } else {
            Err(StoreError::InconsistentSources {
                path,
                entries: invalid,
            })
        }
    }

    /// Checks if a pristine source is a regular file.
    ///
    /// # Errors
    ///
    /// Returns an error if the name is not a plain filename or the cache cannot be opened.
    pub fn sources_is_file(&self, name: impl AsRef<OsStr>) -> Result<bool, StoreError> {
        let path = self.sources_get_path(name)?;
        Ok(optional(&path, fs::metadata(&path))?.is_some_and(|metadata| metadata.is_file()))
    }

    /// Removes a pristine source. It is not an error if it is already absent.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid name or filesystem failure other than absence.
    pub fn sources_delete_file(&self, name: impl AsRef<OsStr>) -> Result<(), StoreError> {
        let path = self.sources_get_path(name)?;
        optional(&path, fs::remove_file(&path)).map(|_| ())
    }

    fn require(&self, kind: StoreKind) -> Result<(), StoreError> {
        if self.kind()? == Some(kind) {
            Ok(())
        } else {
            Err(self.no_working_copy(match kind {
                StoreKind::Project => " of a project",
                StoreKind::Package => " of a package",
            }))
        }
    }

    fn no_working_copy(&self, expected: &'static str) -> StoreError {
        StoreError::NoWorkingCopy {
            path: self.root.clone(),
            expected,
        }
    }

    fn invalid(&self, name: &str, reason: &'static str) -> StoreError {
        StoreError::InvalidMetadata {
            path: self.root.join(STORE_DIR).join(name),
            reason,
        }
    }
}

fn io_error(path: &Path, source: io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

fn optional<T>(path: &Path, result: io::Result<T>) -> Result<Option<T>, StoreError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(io_error(path, source)),
    }
}

fn universal_lines(mut text: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let Some(end) = text.find(['\r', '\n']) else {
            return Some(std::mem::take(&mut text));
        };
        let (line, rest) = text.split_at(end);
        text = rest.strip_prefix("\r\n").unwrap_or(&rest[1..]);
        Some(line)
    })
}
