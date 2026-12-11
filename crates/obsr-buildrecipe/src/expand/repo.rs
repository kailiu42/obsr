use std::collections::{BTreeMap, BTreeSet};

use bstr::BString;

use crate::{deps, prjconf::BuildConfig};

use super::{IntrepoOptions, intrepo, trim};

/// Package identity and dependency metadata from an internal build repository.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoPackage {
    /// Package name, also used as its expansion identifier.
    pub name: BString,
    /// Package architecture, if known.
    pub arch: Option<BString>,
    /// Location of the binary package.
    pub location: Option<BString>,
    /// The numeric EVR epoch.
    pub epoch: Option<BString>,
    /// The version, inferred from a self provide when reading Intrepo.
    pub version: Option<BString>,
    /// The release, inferred from a self provide when reading Intrepo.
    pub release: Option<BString>,
    /// Build time, when available from a structured repository.
    pub buildtime: Option<BString>,
    /// Debian Multi-Arch policy.
    pub multiarch: Option<BString>,
    /// Explicit capabilities; a package only supplies its name if listed here.
    pub provides: Vec<BString>,
    /// Required capabilities.
    pub requires: Vec<BString>,
    /// Conflicting capabilities.
    pub conflicts: Vec<BString>,
    /// Obsoleted packages.
    pub obsoletes: Vec<BString>,
    /// Recommended capabilities.
    pub recommends: Vec<BString>,
    /// Supplement predicates.
    pub supplements: Vec<BString>,
}

/// Repository operations needed by the dependency expander.
pub trait RepoQuery<'repo> {
    /// Apply the binary type and file-provides policy for this expansion.
    fn configure(&mut self, config: &BuildConfig);

    /// Resolve distinct capability providers using the current matching policy.
    fn what_provides(&mut self, requirement: &[u8]) -> Vec<&'repo [u8]>;

    /// Return the package metadata for a repository identifier.
    fn package(&self, name: &[u8]) -> Option<&'repo RepoPackage>;

    /// List packages with at least one supplement, in bytewise name order.
    fn supplement_packages(&self) -> &[&'repo RepoPackage];

    /// Whether any package has a Multi-Arch field.
    fn has_multiarch(&self) -> bool;

    /// Whether a plain capability has an indexed provider, without matching versions.
    fn has_provider(&self, name: &[u8]) -> bool;
}

/// Immutable, name-indexed packages; the last entry with a given name wins.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemRepo {
    packages: BTreeMap<BString, RepoPackage>,
}

impl MemRepo {
    /// Parse the obs-build internal repository format without performing I/O.
    #[must_use]
    pub fn parse(input: &[u8], options: IntrepoOptions) -> Self {
        Self::from_packages(intrepo::parse(input, options))
    }

    /// Index packages by name, preserving their explicit metadata.
    #[must_use]
    pub fn from_packages(packages: impl IntoIterator<Item = RepoPackage>) -> Self {
        Self {
            packages: packages
                .into_iter()
                .map(|pkg| (pkg.name.clone(), pkg))
                .collect(),
        }
    }

    /// Look up a package by name without provider matching.
    #[must_use]
    pub fn package(&self, name: &[u8]) -> Option<&RepoPackage> {
        self.packages.get(name)
    }

    /// Inspect repository packages in bytewise name order.
    pub fn packages(&self) -> impl Iterator<Item = &RepoPackage> {
        self.packages.values()
    }

    /// Create a reusable query with a private capability cache.
    #[must_use]
    pub fn query(&self, config: &BuildConfig) -> MemQuery<'_> {
        MemQuery::new(self, config)
    }
}

/// Provider index and versioned/alternative lookup cache for an in-memory repository.
#[derive(Debug)]
pub struct MemQuery<'repo> {
    repo: &'repo MemRepo,
    binarytype: BString,
    provided: BTreeMap<&'repo [u8], Vec<&'repo [u8]>>,
    fileprovides: BTreeMap<BString, Vec<BString>>,
    files: BTreeMap<BString, Vec<&'repo [u8]>>,
    matched: BTreeMap<BString, Vec<&'repo [u8]>>,
    supplements: Vec<&'repo RepoPackage>,
    has_multiarch: bool,
}

impl<'repo> MemQuery<'repo> {
    fn new(repo: &'repo MemRepo, config: &BuildConfig) -> Self {
        let mut query = Self {
            repo,
            binarytype: BString::default(),
            provided: BTreeMap::new(),
            fileprovides: BTreeMap::new(),
            files: BTreeMap::new(),
            matched: BTreeMap::new(),
            supplements: Vec::new(),
            has_multiarch: false,
        };
        for package in repo.packages() {
            for capability in &package.provides {
                let packages = query
                    .provided
                    .entry(capability_name(capability))
                    .or_default();
                if packages.last().copied() != Some(package.name.as_slice()) {
                    packages.push(&package.name);
                }
            }
            if !package.supplements.is_empty() {
                query.supplements.push(package);
            }
            query.has_multiarch |= package.multiarch.as_ref().is_some_and(|s| !s.is_empty());
        }
        query.configure(config);
        query
    }

    fn base_providers(&self, name: &[u8]) -> Option<&[&'repo [u8]]> {
        self.files
            .get(name)
            .or_else(|| self.provided.get(name))
            .map(Vec::as_slice)
    }

    fn resolve(&mut self, requirement: &[u8]) -> Vec<&'repo [u8]> {
        if requirement.contains(&b'|') {
            let mut seen = BTreeSet::new();
            return alternatives(requirement)
                .flat_map(|option| self.what_provides(option))
                .filter(|name| seen.insert(*name))
                .collect();
        }
        let name = deps::name(requirement);
        let bare = !requirement.iter().any(|b| matches!(b, b'<' | b'=' | b'>'));
        let name = if self.binarytype == b"deb" {
            name.strip_suffix(b":any").unwrap_or(name)
        } else {
            name
        };
        if bare {
            // An unversioned lookup is exact, apart from Debian's :any suffix.
            let lookup = if self.binarytype == b"deb" {
                requirement.strip_suffix(b":any").unwrap_or(requirement)
            } else {
                requirement
            };
            return self.base_providers(lookup).unwrap_or_default().to_vec();
        }
        self.base_providers(name)
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(|package| {
                self.package(package).is_some_and(|pkg| {
                    pkg.provides
                        .iter()
                        .any(|provided| deps::matches(provided, requirement, &self.binarytype))
                })
            })
            .collect()
    }
}

impl<'repo> RepoQuery<'repo> for MemQuery<'repo> {
    fn configure(&mut self, config: &BuildConfig) {
        if self.binarytype != config.binarytype {
            self.binarytype.clone_from(&config.binarytype);
            self.matched.clear();
        }
        if self.fileprovides == config.fileprovides {
            return;
        }
        self.fileprovides.clone_from(&config.fileprovides);
        self.files.clear();
        self.matched.clear();
        for (path, names) in &config.fileprovides {
            let mut providers = self
                .provided
                .get(path.as_slice())
                .cloned()
                .unwrap_or_default();
            let mut seen: BTreeSet<_> = providers.iter().copied().collect();
            for name in names {
                if let Some(package) = self.package(name)
                    && !package.provides.is_empty()
                    && seen.insert(package.name.as_slice())
                {
                    providers.push(&package.name);
                }
            }
            if !providers.is_empty() {
                self.files.insert(path.clone(), providers);
            }
        }
    }

    fn what_provides(&mut self, requirement: &[u8]) -> Vec<&'repo [u8]> {
        if let Some(providers) = self.base_providers(requirement) {
            return providers.to_vec();
        }
        if let Some(providers) = self.matched.get(requirement) {
            return providers.clone();
        }
        let providers = self.resolve(requirement);
        self.matched.insert(requirement.into(), providers.clone());
        providers
    }

    fn package(&self, name: &[u8]) -> Option<&'repo RepoPackage> {
        self.repo.package(name)
    }

    fn supplement_packages(&self) -> &[&'repo RepoPackage] {
        &self.supplements
    }

    fn has_multiarch(&self) -> bool {
        self.has_multiarch
    }

    fn has_provider(&self, name: &[u8]) -> bool {
        self.base_providers(name)
            .is_some_and(|providers| !providers.is_empty())
    }
}

pub(super) fn alternatives(requirement: &[u8]) -> impl Iterator<Item = &[u8]> {
    requirement.split(|&b| b == b'|').map(trim)
}

pub(super) fn capability_name(capability: &[u8]) -> &[u8] {
    capability
        .split(|b| matches!(b, b' ' | b'<' | b'=' | b'>'))
        .next()
        .unwrap_or_default()
}
