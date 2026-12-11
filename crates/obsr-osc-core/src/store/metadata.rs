use obsr_model::xml::directory::{DirectoryEntry, DirectoryItem};
use obsr_model::xml::{Directory, PackageMeta, ProjectMeta};
use serde::{Deserialize, Serialize};

use super::{Store, StoreError, StoreKind, VERSION_FILE};

/// Cached package or project metadata from `.osc/_meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Metadata {
    /// Metadata for a package checkout.
    Package(PackageMeta),
    /// Metadata for a project checkout.
    Project(ProjectMeta),
}

/// The repository, architecture and optional VM type from the last local build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRoot {
    /// Repository selected for the build.
    pub repo: String,
    /// Architecture selected for the build.
    pub arch: String,
    /// VM type, if one was used.
    pub vm_type: Option<String>,
}

/// A repository and architecture in a package's local build repository cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildRepository {
    /// Repository name.
    pub name: String,
    /// Architecture associated with the repository.
    pub arch: String,
}

/// A checked-out project's local `_packages` tracking file, not API project metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "project")]
pub struct ProjectPackages {
    /// Name of the project.
    #[serde(rename = "@name")]
    pub name: String,
    /// Tracked packages, in on-disk order.
    #[serde(rename = "package", default)]
    pub packages: Vec<TrackedPackage>,
}

/// Name and local status of a package tracked by its project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrackedPackage {
    /// Package name.
    #[serde(rename = "@name")]
    pub name: String,
    /// Literal osc tracking state, including a single space for an unchanged package.
    #[serde(rename = "@state")]
    pub state: String,
}

impl Store {
    /// Reads the working copy's API URL with surrounding slashes removed.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not readable text.
    pub fn apiurl(&self) -> Result<Option<String>, StoreError> {
        Ok(self.read_string("_apiurl")?.map(|mut value| {
            value.truncate(value.trim_end_matches('/').len());
            let leading = value.len() - value.trim_start_matches('/').len();
            value.drain(..leading);
            value
        }))
    }

    /// Sets the API URL without surrounding slashes, or clears it for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if the value cannot be written.
    pub fn set_apiurl(&self, value: Option<&str>) -> Result<(), StoreError> {
        self.write_string("_apiurl", value.map(|url| url.trim_matches('/')))
    }

    /// Reads the project name from either kind of checkout.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not readable text.
    pub fn project(&self) -> Result<Option<String>, StoreError> {
        self.read_string("_project")
    }

    /// Sets or clears the project marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be changed.
    pub fn set_project(&self, value: Option<&str>) -> Result<(), StoreError> {
        self.write_string("_project", value)
    }

    /// Reads the package name, or returns `None` if there is no package marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not readable text.
    pub fn package(&self) -> Result<Option<String>, StoreError> {
        self.read_string("_package")
    }

    /// Sets or clears the package marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be changed.
    pub fn set_package(&self, value: Option<&str>) -> Result<(), StoreError> {
        self.write_string("_package", value)
    }

    /// Reads the SCM URL marker as text; does not access the external SCM.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not readable text.
    pub fn scmurl(&self) -> Result<Option<String>, StoreError> {
        self.read_string("_scm")
    }

    /// Sets or clears the SCM URL marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be changed.
    pub fn set_scmurl(&self, value: Option<&str>) -> Result<(), StoreError> {
        self.write_string("_scm", value)
    }

    /// Reads the on-disk metadata version as text.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not readable text.
    pub fn osclib_version(&self) -> Result<Option<String>, StoreError> {
        self.read_string(VERSION_FILE)
    }

    /// Reads the optional pristine download size limit.
    ///
    /// # Errors
    ///
    /// Returns an error if the value is not readable text.
    pub fn size_limit(&self) -> Result<Option<u64>, StoreError> {
        self.read_int("_size_limit")
    }

    /// Sets or clears the download size limit.
    ///
    /// # Errors
    ///
    /// Returns an error if the value cannot be changed.
    pub fn set_size_limit(&self, value: Option<u64>) -> Result<(), StoreError> {
        self.write_int("_size_limit", value)
    }

    /// Reads the package files scheduled for addition, empty if none are recorded.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if the list cannot be read.
    pub fn to_be_added(&self) -> Result<Vec<String>, StoreError> {
        self.package_list("_to_be_added")
    }

    /// Sets or clears the package addition list.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if the list cannot be changed.
    pub fn set_to_be_added(&self, value: Option<&[String]>) -> Result<(), StoreError> {
        self.write_package_list("_to_be_added", value)
    }

    /// Reads the package files scheduled for deletion, empty if none are recorded.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if the list cannot be read.
    pub fn to_be_deleted(&self) -> Result<Vec<String>, StoreError> {
        self.package_list("_to_be_deleted")
    }

    /// Sets or clears the package deletion list.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if the list cannot be changed.
    pub fn set_to_be_deleted(&self, value: Option<&[String]>) -> Result<(), StoreError> {
        self.write_package_list("_to_be_deleted", value)
    }

    /// Reads the package files with conflicts, empty if none are recorded.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if the list cannot be read.
    pub fn in_conflict(&self) -> Result<Vec<String>, StoreError> {
        self.package_list("_in_conflict")
    }

    /// Sets or clears the package conflict list.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if the list cannot be changed.
    pub fn set_in_conflict(&self, value: Option<&[String]>) -> Result<(), StoreError> {
        self.write_package_list("_in_conflict", value)
    }

    fn package_list(&self, name: &str) -> Result<Vec<String>, StoreError> {
        self.require(StoreKind::Package)?;
        Ok(self.read_list(name)?.unwrap_or_default())
    }

    fn write_package_list(&self, name: &str, value: Option<&[String]>) -> Result<(), StoreError> {
        self.require(StoreKind::Package)?;
        self.write_list(name, value)
    }

    /// Reads the original `_files` bytes without interpreting or discarding XML.
    ///
    /// # Errors
    ///
    /// Returns an error outside a native package checkout or if `_files` cannot be read.
    pub fn files_raw(&self) -> Result<Vec<u8>, StoreError> {
        self.require_native_package()?;
        self.read_file("_files")?
            .ok_or_else(|| self.invalid("_files", "missing directory listing"))
    }

    /// Stores a server directory response unchanged, including unrecognized fields.
    ///
    /// # Errors
    ///
    /// Returns an error outside a native package checkout or if XML cannot be written.
    pub fn set_files_raw(&self, value: &[u8]) -> Result<(), StoreError> {
        self.require_native_package()?;
        self.write_xml("_files", "directory", Some(value))
    }

    /// Reads the typed directory listing. Any `skipped` attribute counts as present.
    ///
    /// # Errors
    ///
    /// Returns an error outside a native package checkout or if XML cannot be decoded.
    pub fn files(&self) -> Result<Directory, StoreError> {
        self.decode_xml("_files", "directory", &self.files_raw()?, true)
    }

    /// Writes a locally generated directory listing, sorted by file name as in osc.
    ///
    /// This does not retain directory-level metadata; use [`Self::set_files_raw`]
    /// for a server response.
    ///
    /// # Errors
    ///
    /// Returns an error outside a native package checkout or if XML cannot be written.
    pub fn set_files(&self, mut entries: Vec<DirectoryEntry>) -> Result<(), StoreError> {
        self.require_native_package()?;
        entries.sort_by(|a, b| {
            (&a.name, &a.md5, a.size, a.mtime, a.skipped.is_some()).cmp(&(
                &b.name,
                &b.md5,
                b.size,
                b.mtime,
                b.skipped.is_some(),
            ))
        });
        let listing = Directory {
            items: entries
                .into_iter()
                .map(|mut entry| {
                    entry.skipped = entry.skipped.map(|_| true);
                    DirectoryItem::Entry(entry)
                })
                .collect(),
            ..Directory::default()
        };
        self.write_typed_xml("_files", &listing, false)
    }

    fn require_native_package(&self) -> Result<(), StoreError> {
        self.require(StoreKind::Package)?;
        if self.exists("_scm")? {
            return Err(self.invalid("_scm", "package is managed via SCM"));
        }
        Ok(())
    }

    /// Reads the last build root, with an empty or literal `None` VM type treated as absent.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if metadata is invalid or unreadable.
    pub fn last_buildroot(&self) -> Result<Option<BuildRoot>, StoreError> {
        self.require(StoreKind::Package)?;
        let Some(lines) = self.read_list("_last_buildroot")? else {
            return Ok(None);
        };
        let [repo, arch, vm_type] = lines.try_into().map_err(|_| {
            self.invalid(
                "_last_buildroot",
                "expected three lines: repo, arch, vm_type",
            )
        })?;
        let vm_type = (!matches!(vm_type.as_str(), "" | "None")).then_some(vm_type);
        Ok(Some(BuildRoot {
            repo,
            arch,
            vm_type,
        }))
    }

    /// Stores the last build root as exactly three lines, or clears it for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if metadata cannot be changed.
    pub fn set_last_buildroot(&self, value: Option<&BuildRoot>) -> Result<(), StoreError> {
        self.require(StoreKind::Package)?;
        let lines = value.map(|value| {
            [
                value.repo.as_str(),
                value.arch.as_str(),
                value.vm_type.as_deref().unwrap_or_default(),
            ]
        });
        self.write_list(
            "_last_buildroot",
            lines.as_ref().map(|lines| lines.as_slice()),
        )
    }

    /// Reads the cached build repository and architecture pairs.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if metadata is invalid or unreadable.
    pub fn build_repositories(&self) -> Result<Option<Vec<BuildRepository>>, StoreError> {
        self.require(StoreKind::Package)?;
        self.read_list("_build_repositories")?
            .map(|lines| {
                lines
                    .into_iter()
                    .map(|mut line| {
                        let Some(at) = line.find(' ') else {
                            return Err(self.invalid(
                                "_build_repositories",
                                "expected a repository and architecture",
                            ));
                        };
                        let arch = line.split_off(at + 1);
                        if arch.contains(' ') {
                            return Err(self.invalid(
                                "_build_repositories",
                                "expected a repository and architecture",
                            ));
                        }
                        line.pop();
                        Ok(BuildRepository { name: line, arch })
                    })
                    .collect()
            })
            .transpose()
    }

    /// Stores repository and architecture pairs or clears the cache for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error outside a package checkout or if metadata cannot be changed.
    pub fn set_build_repositories(
        &self,
        value: Option<&[BuildRepository]>,
    ) -> Result<(), StoreError> {
        self.require(StoreKind::Package)?;
        let value = value.map(|repos| {
            let mut text = String::new();
            for repo in repos {
                text.push_str(&repo.name);
                text.push(' ');
                text.push_str(&repo.arch);
                text.push('\n');
            }
            text
        });
        self.write_file("_build_repositories", value.as_deref().map(str::as_bytes))
    }

    /// Reads the checkout's cached metadata as a project or package document.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata is unreadable or does not match the checkout kind.
    pub fn metadata(&self) -> Result<Option<Metadata>, StoreError> {
        let Some(raw) = self.read_file("_meta")? else {
            return Ok(None);
        };
        match self.kind()? {
            Some(StoreKind::Package) => self
                .decode_xml("_meta", "package", &raw, false)
                .map(Metadata::Package)
                .map(Some),
            Some(StoreKind::Project) => self
                .decode_xml("_meta", "project", &raw, false)
                .map(Metadata::Project)
                .map(Some),
            None => Err(self.no_working_copy("")),
        }
    }

    /// Stores the checkout's cached metadata unchanged, or clears it for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error if the metadata does not match the checkout kind or cannot be changed.
    pub fn set_metadata_raw(&self, value: Option<&[u8]>) -> Result<(), StoreError> {
        let root = match self.kind()? {
            Some(StoreKind::Package) => "package",
            Some(StoreKind::Project) => "project",
            None => return Err(self.no_working_copy("")),
        };
        self.write_xml("_meta", root, value)
    }

    /// Checks whether the checkout is in metadata mode.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be inspected.
    pub fn meta_mode(&self) -> Result<bool, StoreError> {
        self.exists("_meta_mode")
    }

    /// Adds the metadata-mode marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be written.
    pub fn mark_meta_mode(&self) -> Result<(), StoreError> {
        self.write_string("_meta_mode", Some(""))
    }

    /// Removes the metadata-mode marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be removed.
    pub fn unmark_meta_mode(&self) -> Result<(), StoreError> {
        self.write_string("_meta_mode", None)
    }

    /// Checks whether the checkout has a frozen link.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be inspected.
    pub fn frozen_link(&self) -> Result<bool, StoreError> {
        self.exists("_frozenlink")
    }

    /// Adds the frozen-link marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be written.
    pub fn mark_frozen_link(&self) -> Result<(), StoreError> {
        self.write_string("_frozenlink", Some(""))
    }

    /// Removes the frozen-link marker.
    ///
    /// # Errors
    ///
    /// Returns an error if the marker cannot be removed.
    pub fn unmark_frozen_link(&self) -> Result<(), StoreError> {
        self.write_string("_frozenlink", None)
    }

    /// Reads local project package tracking without making network requests.
    ///
    /// A missing or empty `_packages` file returns `None`.
    ///
    /// # Errors
    ///
    /// Returns an error outside a project checkout or if XML cannot be decoded.
    pub fn packages(&self) -> Result<Option<ProjectPackages>, StoreError> {
        self.require(StoreKind::Project)?;
        let Some(raw) = self.read_file("_packages")?.filter(|raw| !raw.is_empty()) else {
            return Ok(None);
        };
        self.decode_xml("_packages", "project", &raw, false)
            .map(Some)
    }

    /// Writes local package tracking or clears it for `None`.
    ///
    /// # Errors
    ///
    /// Returns an error outside a project checkout or if metadata cannot be changed.
    pub fn set_packages(&self, value: Option<&ProjectPackages>) -> Result<(), StoreError> {
        self.require(StoreKind::Project)?;
        match value {
            Some(value) => self.write_typed_xml("_packages", value, true),
            None => self.write_file("_packages", None),
        }
    }
}
