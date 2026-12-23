use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use obsr_solv_sys::{DependencyParts, PackageId, RepoMetadata};

use crate::repo::{self, BIN_COOKIE, PackageData};
use crate::{BinRef, BinaryInfo, DepId, Relation, SolvError, depparse};

/// Distribution-specific version comparison and dependency syntax.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum DistType {
    /// RPM packages.
    #[default]
    Rpm,
    /// Debian packages.
    Deb,
    /// Arch Linux packages.
    Arch,
    /// Alpine packages.
    Apk,
}

impl From<DistType> for obsr_solv_sys::DistType {
    fn from(value: DistType) -> Self {
        match value {
            DistType::Rpm => Self::Rpm,
            DistType::Deb => Self::Deb,
            DistType::Arch => Self::Arch,
            DistType::Apk => Self::Apk,
        }
    }
}

/// Repository identity, valid only in the pool that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoId(u64, obsr_solv_sys::RepoId);

/// Package identity, valid only in the pool that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PkgId(u64, PackageId);

impl PkgId {
    /// Numeric index used by libsolv in this pool.
    pub fn get(self) -> u32 {
        u32::try_from(self.1.as_raw()).expect("package indexes are nonnegative")
    }

    /// Whether the provider represents a capability supplied by the native package system.
    pub fn is_system(self) -> bool {
        self.1 == PackageId::SYSTEM
    }
}

/// Policy for overlapping package names when calculating considered packages.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum RepoOrder {
    /// Choose the first repository containing that name.
    #[default]
    Ordered,
    /// Choose by version rather than repository insertion order.
    Unordered,
}

/// Source packages waiting in other project repositories, keyed by repository.
pub type PrpNotReady = BTreeMap<String, BTreeSet<String>>;

/// Per-repository scheduling indexes, built from considered packages only.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreparedHashes {
    /// Map of binary name to selected package identity.
    pub dep2pkg: BTreeMap<String, PkgId>,
    /// Map of binary name to the source package that built it.
    pub dep2src: BTreeMap<String, String>,
    /// Binary names provided by the repository being scheduled.
    pub depislocal: BTreeSet<String>,
    /// Unready sources in repositories this repository depends on.
    pub notready: BTreeSet<String>,
    /// Binary names by source package, sorted by name.
    pub subpacks: BTreeMap<String, Vec<String>>,
}

/// Borrowed package in a libsolv pool.
#[derive(Debug, Clone, Copy)]
pub struct PkgRef<'pool> {
    pool: &'pool Pool,
    id: PackageId,
}

impl<'pool> PkgRef<'pool> {
    fn entry(self) -> &'pool PackageData {
        &self.pool.packages[&self.id]
    }

    fn native(self) -> obsr_solv_sys::Package<'pool> {
        self.pool
            .native
            .package(self.id)
            .expect("live package retained during borrow")
    }

    /// Package name without the architecture or version.
    pub fn name(self) -> &'pool str {
        &self.entry().fields.name
    }

    /// Distribution architecture recorded in the metadata.
    pub fn arch(self) -> &'pool str {
        &self.entry().fields.arch
    }

    /// Repository this package was loaded from.
    pub fn repo_name(self) -> &'pool str {
        let repo = self.native().repo();
        self.pool
            .native
            .repo_name(repo)
            .expect("live package has a repository")
    }

    /// OBS path for the binary, if the package supplies a location.
    pub fn path(self) -> Option<String> {
        self.native().location()
    }

    /// Storage identity associated with this binary in the repository snapshot.
    pub fn build_id(self) -> Option<&'pool str> {
        self.native().build_id()
    }

    /// Source name from the binary header, or the binary name if absent.
    ///
    /// Unlike [`Self::obs_producer`], this identity does not use the OBS catalog.
    pub fn source_name(self) -> &'pool str {
        self.native()
            .source()
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| self.name())
    }

    /// OBS build producer from the snapshot, separate from the physical source header.
    pub fn obs_producer(self) -> Option<&'pool str> {
        self.native().obs_producer()
    }

    /// Header MD5 for binary deduplication, if provided by the package format.
    pub fn header_md5(self) -> Option<String> {
        self.native().header_md5()
    }

    /// Published binary location as expected by the OBS scheduler.
    pub fn full_path(self, repo_arch: &str) -> Option<String> {
        let package_path = self.path()?;
        Some(format!(
            "{}/{repo_arch}/:full/{package_path}",
            self.repo_name()
        ))
    }

    /// Export the package fields using OBS's libsolv testcase dependency notation.
    pub fn data(self) -> BinaryInfo {
        repo::export(&self.pool.native, self.id, self.entry())
    }

    /// OBS build annotation, when present.
    pub fn annotation(self) -> Option<&'pool str> {
        self.entry().fields.annotation.as_deref()
    }

    pub(crate) fn multiarch(self) -> Option<&'pool str> {
        self.entry().fields.multiarch.as_deref()
    }

    pub(crate) fn name_id(self) -> DepId {
        self.entry().name_id
    }

    pub(crate) fn evr_id(self) -> DepId {
        self.entry().evr_id
    }

    pub(crate) fn provides(self) -> &'pool [DepId] {
        &self.entry().dependencies.provides
    }

    pub(crate) fn requires(self) -> &'pool [DepId] {
        &self.entry().dependencies.requires
    }

    pub(crate) fn conflicts(self) -> &'pool [DepId] {
        &self.entry().dependencies.conflicts
    }

    pub(crate) fn obsoletes(self) -> &'pool [DepId] {
        &self.entry().dependencies.obsoletes
    }

    pub(crate) fn recommends(self) -> &'pool [DepId] {
        &self.entry().dependencies.recommends
    }

    pub(crate) fn supplements(self) -> &'pool [DepId] {
        &self.entry().dependencies.supplements
    }
}

/// Owns libsolv state and package IDs; one pool is used by one scheduler task.
pub struct Pool {
    pub(super) native: obsr_solv_sys::Pool,
    packages: HashMap<PackageId, PackageData>,
    identity: u64,
    dist: DistType,
    prepared: bool,
    has_multiarch: bool,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("dist", &self.dist)
            .field("packages", &self.packages.len())
            .field("prepared", &self.prepared)
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// Create an empty pool with RPM version comparison.
    pub fn new() -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            native: obsr_solv_sys::Pool::new(),
            packages: HashMap::new(),
            identity: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            dist: DistType::Rpm,
            prepared: false,
            has_multiarch: false,
        }
    }

    /// Select version comparison and request syntax; rebuild the provider index afterward.
    pub fn set_disttype(&mut self, dist: DistType) {
        if self.dist != dist {
            self.native.set_dist_type(dist.into());
            self.dist = dist;
            self.prepared = false;
        }
    }

    /// Compares two epoch-version-release strings using the pool's distribution rules.
    ///
    /// # Errors
    ///
    /// Returns an error if either string contains an interior NUL.
    pub fn evrcmp(&self, left: &str, right: &str) -> Result<CmpOrdering, SolvError> {
        Ok(self.native.evrcmp(left, right)?)
    }

    /// Set precedence used by the unordered repository selection policy.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository does not belong to this pool.
    pub fn set_repo_priority(&mut self, repo: RepoId, priority: i32) -> Result<(), SolvError> {
        let repo = self.local_repo(repo)?;
        self.native.set_repo_priority(repo, priority)?;
        self.prepared = false;
        Ok(())
    }

    fn local_repo(&self, repo: RepoId) -> Result<obsr_solv_sys::RepoId, SolvError> {
        if repo.0 == self.identity && self.native.repo_name(repo.1).is_some() {
            Ok(repo.1)
        } else {
            Err(SolvError::UnknownRepo)
        }
    }

    fn record_packages(&mut self, ids: impl IntoIterator<Item = PackageId>) {
        for id in ids {
            self.packages.insert(id, repo::snapshot(self, id));
        }
    }

    fn complete_repo(
        &mut self,
        repo: obsr_solv_sys::RepoId,
        result: Result<(), SolvError>,
    ) -> Result<RepoId, SolvError> {
        if let Err(err) = result {
            self.native.remove_repo(repo)?;
            return Err(err);
        }
        let ids: Vec<_> = self.native.repo_packages(repo)?.collect();
        self.record_packages(ids);
        Ok(RepoId(self.identity, repo))
    }

    /// Read a named repository from a `.solv` cache.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed solv data rather than leaving a partial repository.
    pub fn repo_from_solv(&mut self, name: &str, bytes: &[u8]) -> Result<RepoId, SolvError> {
        self.prepared = false;
        let repo = self.native.load_repo(name, bytes)?;
        self.complete_repo(repo, Ok(()))
    }

    /// Load a trusted `:full` snapshot, retaining only binaries for the pool's distribution.
    ///
    /// Set the distribution before loading. `:full` can retain binaries built under a
    /// previous configuration, which must not take precedence over a matching repository.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed solver data or invalid artifact paths.
    pub fn repo_from_full_solv(&mut self, name: &str, bytes: &[u8]) -> Result<RepoId, SolvError> {
        self.prepared = false;
        let repo = self.native.load_repo(name, bytes)?;
        let result = (|| {
            let mut foreign = Vec::new();
            for id in self.native.repo_packages(repo)? {
                let package = self.native.package(id).expect("enumerated live package");
                let dist = package
                    .location()
                    .as_deref()
                    .map_or(Ok(None), repo::location_dist)?;
                if dist != Some(self.dist) {
                    foreign.push(id);
                }
            }
            for id in foreign {
                self.native.remove_package(id)?;
            }
            Ok(())
        })();
        self.complete_repo(repo, result)
    }

    /// Records catalog-only build owners on the stated repository's package entries.
    ///
    /// # Errors
    ///
    /// Returns an error for a different repository's package or an invalid producer name.
    pub fn set_repo_producers<'producer>(
        &mut self,
        repo: RepoId,
        producers: impl IntoIterator<Item = (PkgId, &'producer str)>,
    ) -> Result<(), SolvError> {
        let native_repo = self.local_repo(repo)?;
        let mut changed = false;
        for (pkg, producer) in producers {
            let Some(package) = self.pkg(pkg).filter(|p| p.native().repo() == native_repo) else {
                return Err(SolvError::UnknownRepo);
            };
            if package.obs_producer() != Some(producer) {
                self.native.set_package_producer(pkg.1, producer)?;
                changed = true;
            }
        }
        if changed {
            self.native.internalize(native_repo)?;
        }
        Ok(())
    }

    /// Import package records in caller order. Dependencies follow libsolv testcase syntax.
    ///
    /// # Errors
    ///
    /// Returns an error if a record cannot be represented in libsolv.
    pub fn repo_from_data(&mut self, name: &str, pkgs: &[BinaryInfo]) -> Result<RepoId, SolvError> {
        self.prepared = false;
        let id = self.native.add_repo(name)?;
        let result = (|| {
            for pkg in pkgs {
                repo::add_data(&mut self.native, id, pkg)?;
            }
            self.native.set_repo_metadata(
                id,
                &RepoMetadata {
                    cookie: Some(BIN_COOKIE),
                    external: name == "/external/",
                    ..RepoMetadata::default()
                },
            )?;
            self.native.internalize(id)?;
            Ok(())
        })();
        self.complete_repo(id, result)
    }

    /// Import binary headers; skips source RPMs, patch RPMs and non-package files.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid paths or unreadable supported packages.
    pub fn repo_from_bins(
        &mut self,
        name: &str,
        dir: &Path,
        bins: &[BinRef<'_>],
    ) -> Result<RepoId, SolvError> {
        self.prepared = false;
        let id = self.native.add_repo(name)?;
        let result = (|| {
            for bin in bins {
                if let Some(dist) = repo::package_dist(bin.path)? {
                    self.import_bin(id, dir, bin, dist)?;
                }
            }
            self.native.set_repo_metadata(
                id,
                &RepoMetadata {
                    cookie: Some(BIN_COOKIE),
                    ..RepoMetadata::default()
                },
            )?;
            self.native.internalize(id)?;
            Ok(())
        })();
        self.complete_repo(id, result)
    }

    fn import_bin(
        &mut self,
        repo: obsr_solv_sys::RepoId,
        dir: &Path,
        bin: &BinRef<'_>,
        dist: DistType,
    ) -> Result<PackageId, SolvError> {
        let path = bin
            .path
            .to_str()
            .ok_or_else(|| SolvError::ArtifactPath(bin.path.into()))?;
        let id = self
            .native
            .import_package(repo, &dir.join(bin.path), dist.into())?;
        if let Err(err) = self.native.set_package_origin(id, Some(path), Some(bin.id)) {
            self.native.remove_package(id)?;
            return Err(err.into());
        }
        Ok(id)
    }

    /// Update a binary cache, preserving IDs for entries with unchanged path and storage identity.
    ///
    /// As with BSSolv, the relative order of tied APK requirements after serialization
    /// can depend on the cache's update history. Callers should not treat it as canonical.
    ///
    /// # Errors
    ///
    /// Returns an error for the wrong pool, an unsupported repository, or an invalid binary.
    pub fn update_from_bins(
        &mut self,
        repo: RepoId,
        dir: &Path,
        bins: &[BinRef<'_>],
    ) -> Result<bool, SolvError> {
        let repo = self.local_repo(repo)?;
        self.reject_unsupported(repo)?;
        let cookie = self.native.repo_has_bin_cookie(repo);
        let old: Vec<_> = self.native.repo_packages(repo)?.collect();
        let mut by_origin = HashMap::<String, HashMap<String, PackageId>>::new();
        if cookie {
            for id in old.iter().copied() {
                let pkg = self.native.package(id).expect("enumerated live package");
                if let (Some(origin), Some(path)) = (pkg.build_id(), pkg.location()) {
                    by_origin
                        .entry(origin.to_owned())
                        .or_default()
                        .entry(path.trim_start_matches("./").to_owned())
                        .or_insert(id);
                }
            }
        }
        let mut reused = BTreeSet::new();
        let mut additions = Vec::new();
        for bin in bins {
            if let Some(dist) = repo::package_dist(bin.path)? {
                let path = bin
                    .path
                    .to_str()
                    .ok_or_else(|| SolvError::ArtifactPath(bin.path.into()))?;
                if let Some(id) = by_origin.get(bin.id).and_then(|origins| origins.get(path)) {
                    reused.insert(*id);
                } else {
                    additions.push((bin, dist));
                }
            }
        }
        if cookie && reused.len() == old.len() && additions.is_empty() {
            return Ok(false);
        }

        self.prepared = false;
        let mut added = Vec::with_capacity(additions.len());
        for (bin, dist) in additions {
            match self.import_bin(repo, dir, bin, dist) {
                Ok(id) => added.push(id),
                Err(err) => {
                    for id in added {
                        self.native.remove_package(id)?;
                    }
                    self.native.internalize(repo)?;
                    return Err(err);
                }
            }
        }
        for id in old.into_iter().filter(|id| !reused.contains(id)) {
            self.native.remove_package(id)?;
            self.packages.remove(&id);
        }
        if !cookie {
            let external = self.native.repo_metadata(repo)?.external;
            self.native.set_repo_metadata(
                repo,
                &RepoMetadata {
                    cookie: Some(BIN_COOKIE),
                    external,
                    ..RepoMetadata::default()
                },
            )?;
        }
        self.native.internalize(repo)?;
        self.record_packages(added);
        Ok(true)
    }

    /// Write an OBS-compatible `.solv` cache to the caller's destination.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown repository or failed serialization or write.
    pub fn write_solv(&self, repo: RepoId, out: &mut impl Write) -> Result<(), SolvError> {
        out.write_all(&self.solv_bytes(repo)?)
            .map_err(SolvError::Write)
    }

    /// Serializes the repository as an OBS-compatible `.solv` cache.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown repository or failed serialization.
    pub fn solv_bytes(&self, repo: RepoId) -> Result<Vec<u8>, SolvError> {
        Ok(self.native.serialize_repo(self.local_repo(repo)?)?)
    }

    fn reject_unsupported(&self, id: obsr_solv_sys::RepoId) -> Result<(), SolvError> {
        if self.native.buildservice_unsupported(id) {
            return Err(SolvError::Unsupported("modules or download-on-demand"));
        }
        Ok(())
    }

    /// Index considered packages. Call after all the repositories have been loaded.
    ///
    /// # Errors
    ///
    /// Returns an error if a repository needs module or download-on-demand rules.
    pub fn create_whatprovides(&mut self, order: RepoOrder) -> Result<(), SolvError> {
        self.prepared = false;
        for id in self.native.repos() {
            self.reject_unsupported(id)?;
        }
        match order {
            RepoOrder::Ordered => self.native.create_what_provides()?,
            RepoOrder::Unordered => self.native.create_what_provides_unordered()?,
        }
        self.has_multiarch = self.packages.values().any(|p| p.fields.multiarch.is_some());
        self.prepared = true;
        Ok(())
    }

    /// Find providers using libsolv testcase dependency notation.
    ///
    /// Like BSSolv, this is distinct from the argument syntax accepted by the expander.
    /// Returns an empty list if the index is not built or the dependency has no providers.
    pub fn whatprovides(&mut self, dep: &str) -> Vec<PkgId> {
        if !self.prepared {
            return Vec::new();
        }
        let Ok(dep) = self.native.parse_dependency(dep) else {
            return Vec::new();
        };
        self.providers(dep)
    }

    /// Borrow an existing package. IDs from another pool are rejected.
    pub fn pkg(&self, id: PkgId) -> Option<PkgRef<'_>> {
        (id.0 == self.identity && self.packages.contains_key(&id.1)).then_some(PkgRef {
            pool: self,
            id: id.1,
        })
    }

    /// Iterate through packages in a repository in their pool order.
    pub fn packages(&self, repo: RepoId) -> impl Iterator<Item = PkgId> + '_ {
        self.local_repo(repo)
            .ok()
            .and_then(|id| self.native.repo_packages(id).ok())
            .into_iter()
            .flatten()
            .map(|id| PkgId(self.identity, id))
    }

    /// Compute OBS source/binary scheduling maps for the active provider index.
    pub fn prepare_hashes(&self, prp: &str, notready: &PrpNotReady) -> PreparedHashes {
        self.scheduling_maps(prp, notready, false)
    }

    /// Build maps for a trusted `:full` catalog. Arch and local APK split packages
    /// use the OBS owner, which is unavailable to the generic BSSolv header mapping.
    pub fn prepare_full_hashes(&self, prp: &str, notready: &PrpNotReady) -> PreparedHashes {
        self.scheduling_maps(
            prp,
            notready,
            matches!(self.dist, DistType::Arch | DistType::Apk),
        )
    }

    fn scheduling_maps(
        &self,
        prp: &str,
        notready: &PrpNotReady,
        catalog_owners: bool,
    ) -> PreparedHashes {
        let mut result = PreparedHashes::default();
        if !self.prepared {
            return result;
        }
        let mut groups = HashMap::<&str, (usize, Vec<String>)>::new();
        for repo in self.native.repos() {
            let name = self
                .native
                .repo_name(repo)
                .expect("enumerated live repository");
            let local = name == prp;
            let waiting = notready.get(name);
            for id in self
                .native
                .repo_packages(repo)
                .expect("enumerated live repository")
            {
                if !self.native.is_considered(id) {
                    continue;
                }
                let pkg = self.native.package(id).expect("enumerated live package");
                let binary = pkg.name();
                let producer = if catalog_owners && (local || self.dist == DistType::Arch) {
                    pkg.obs_producer()
                } else {
                    None
                };
                let source = producer
                    .or_else(|| pkg.source().filter(|s| !s.is_empty()))
                    .unwrap_or(binary);
                let bare =
                    producer.unwrap_or_else(|| source.strip_prefix("container:").unwrap_or(source));
                result
                    .dep2pkg
                    .insert(binary.to_owned(), PkgId(self.identity, id));
                result.dep2src.insert(binary.to_owned(), bare.to_owned());
                if local {
                    result.depislocal.insert(binary.to_owned());
                } else if waiting.is_some_and(|waiting| waiting.contains(bare)) {
                    result.notready.insert(bare.to_owned());
                }
                // Only a catalog owner in this target can identify a previous
                // subpackage. Do not exclude uploads or remote owners' packages.
                if catalog_owners {
                    if local && let Some(producer) = producer {
                        result
                            .subpacks
                            .entry(producer.to_owned())
                            .or_default()
                            .push(binary.to_owned());
                    }
                    continue;
                }
                let order = groups.len();
                groups
                    .entry(source)
                    .or_insert_with(|| (order, Vec::new()))
                    .1
                    .push(binary.to_owned());
            }
        }
        // XS groups by its interned source ID; unseen strings receive IDs in traversal
        // order. This also controls which group wins when `container:` is stripped.
        let mut groups: Vec<_> = groups.into_iter().collect();
        groups.sort_unstable_by_key(|(source, (order, _))| {
            self.native
                .lookup_name(source)
                .map_or((true, *order), |id| {
                    (
                        false,
                        usize::try_from(id.as_raw()).expect("string ID is nonnegative"),
                    )
                })
        });
        for (source, (_, mut binaries)) in groups {
            binaries.sort_unstable();
            let bare = source.strip_prefix("container:").unwrap_or(source);
            result.subpacks.insert(bare.to_owned(), binaries);
        }
        if catalog_owners {
            for binaries in result.subpacks.values_mut() {
                binaries.sort_unstable();
            }
        }
        result
    }

    pub(crate) fn identity(&self) -> u64 {
        self.identity
    }

    pub(crate) fn is_prepared(&self) -> bool {
        self.prepared
    }

    pub(crate) fn is_rpm(&self) -> bool {
        self.dist == DistType::Rpm
    }

    pub(crate) fn has_multiarch(&self) -> bool {
        self.has_multiarch
    }

    pub(crate) fn lookup_name(&self, name: &str) -> Option<DepId> {
        self.native.lookup_name(name)
    }

    pub(crate) fn intern(&mut self, text: &str) -> DepId {
        // Perl's char * entry points stop at the first NUL.
        let text = text.split('\0').next().unwrap_or_default();
        self.native
            .intern(text)
            .expect("dependency atom has no interior NUL")
    }

    pub(crate) fn parse_dep(&mut self, text: &str) -> DepId {
        let text = text.split('\0').next().unwrap_or_default();
        depparse::parse(&mut self.native, text, self.dist)
            .expect("NUL-free dependency with in-pool operands")
    }

    pub(crate) fn dep_text(&self, id: DepId) -> String {
        self.native
            .dependency_text(id)
            .expect("dependency belongs to this pool")
    }

    pub(crate) fn dep_atom_bytes(&self, dep: DepId) -> Option<&[u8]> {
        self.native.dependency_atom_bytes(dep)
    }

    pub(crate) fn relation(&self, id: DepId) -> Option<(DepId, DepId, Relation)> {
        match self.native.dependency_parts(id)? {
            DependencyParts::Relation {
                name,
                evr,
                operator,
            } => Some((name, evr, operator)),
            DependencyParts::Atom => None,
        }
    }

    pub(crate) fn package_ids(&self) -> impl Iterator<Item = PkgId> + '_ {
        self.native.packages().map(|id| PkgId(self.identity, id))
    }

    pub(crate) fn providers(&mut self, dep: DepId) -> Vec<PkgId> {
        self.native
            .providers(dep)
            .expect("provider index is built and dependency belongs to this pool")
            .into_iter()
            .map(|id| PkgId(self.identity, id))
            .collect()
    }

    pub(crate) fn matches_nevr(&self, pkg: PkgId, dep: DepId) -> bool {
        pkg.0 == self.identity && self.native.match_nevr(pkg.1, dep)
    }

    pub(crate) fn is_installable(&self, pkg: PkgId) -> bool {
        pkg.0 == self.identity && self.native.is_installable(pkg.1)
    }

    pub(crate) fn add_file_providers(&mut self, file: DepId, pkgs: &[PkgId]) {
        let pkgs: Vec<_> = pkgs
            .iter()
            .filter(|id| id.0 == self.identity)
            .map(|id| id.1)
            .collect();
        self.native
            .add_file_providers(file, &pkgs)
            .expect("file and providers belong to this pool");
    }
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}
