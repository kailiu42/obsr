use std::ptr::{self, NonNull};

use crate::{DependencyId, DependencyKind, Error, PackageId, Pool, RepoId, ffi, raw};

/// Borrows one package and its stable metadata from a native pool.
#[derive(Debug)]
pub struct Package<'pool> {
    pub(crate) pool: &'pool Pool,
    pub(crate) id: PackageId,
    pub(crate) raw: NonNull<ffi::Solvable>,
}

impl<'pool> Package<'pool> {
    /// This package's native index.
    #[must_use]
    pub fn id(&self) -> PackageId {
        self.id
    }

    /// The repository owning this package.
    #[must_use]
    pub fn repo(&self) -> RepoId {
        // SAFETY: Only live repository-owned solvables can be wrapped as Package.
        RepoId(unsafe { (*self.repo_ptr().as_ptr()).repoid })
    }

    /// The package's plain name ID.
    #[must_use]
    pub fn name_id(&self) -> DependencyId {
        // SAFETY: The shared Pool borrow prevents the solvable array moving.
        DependencyId(unsafe { (*self.raw.as_ptr()).name })
    }

    /// The package's combined epoch, version and release ID, or raw zero if missing.
    #[must_use]
    pub fn evr_id(&self) -> DependencyId {
        // SAFETY: The shared Pool borrow prevents the solvable array moving.
        DependencyId(unsafe { (*self.raw.as_ptr()).evr })
    }

    /// The package's architecture ID.
    #[must_use]
    pub fn arch_id(&self) -> DependencyId {
        // SAFETY: The shared Pool borrow prevents the solvable array moving.
        DependencyId(unsafe { (*self.raw.as_ptr()).arch })
    }

    /// The package name as raw bytes.
    #[must_use]
    pub fn name_bytes(&self) -> &'pool [u8] {
        self.core_bytes(self.name_id())
    }

    /// The combined epoch, version and release as raw bytes.
    #[must_use]
    pub fn evr_bytes(&self) -> &'pool [u8] {
        self.core_bytes(self.evr_id())
    }

    /// The package architecture as raw bytes.
    #[must_use]
    pub fn arch_bytes(&self) -> &'pool [u8] {
        self.core_bytes(self.arch_id())
    }

    /// The package name.
    #[must_use]
    pub fn name(&self) -> &'pool str {
        // SAFETY: Input names are Rust strings; native loads check UTF-8 before exposing them.
        unsafe { str::from_utf8_unchecked(self.name_bytes()) }
    }

    /// The combined epoch, version and release.
    #[must_use]
    pub fn evr(&self) -> &'pool str {
        // SAFETY: Input versions are Rust strings; native loads check UTF-8. The EVR
        // recovered from a native relation is also checked when constructing the package.
        unsafe { str::from_utf8_unchecked(self.evr_bytes()) }
    }

    /// The package architecture.
    #[must_use]
    pub fn arch(&self) -> &'pool str {
        // SAFETY: Input architectures are Rust strings; native loads check UTF-8.
        unsafe { str::from_utf8_unchecked(self.arch_bytes()) }
    }

    /// Checks whether the architecture marks this as a source package.
    #[must_use]
    pub fn is_source(&self) -> bool {
        // SAFETY: The helper only compares the integer architecture ID with native constants.
        unsafe { ffi::obsr_key_is_source(self.arch_id().0) != 0 }
    }

    /// Iterates the native dependency list, including marker IDs in the stored order.
    pub fn dependencies(
        &self,
        kind: DependencyKind,
    ) -> impl ExactSizeIterator<Item = DependencyId> + 'pool {
        // SAFETY: The package and its repo are live under the shared pool borrow.
        let span = unsafe { ffi::obsr_package_deps(self.raw.as_ptr(), kind.key()) };
        // SAFETY: The shim bounds the span within the initialized dependency array, which
        // cannot move or change during the shared pool borrow.
        let ids: &'pool [ffi::Id] = unsafe { raw::native_ids(span) };
        ids.iter().copied().map(DependencyId)
    }

    /// The source package name as raw bytes.
    #[must_use]
    pub fn source_bytes(&self) -> Option<&'pool [u8]> {
        let key = ffi::SOLVABLE_SOURCENAME as i32;
        // SAFETY: The shared pool keeps this package, repository and repodata alive.
        if unsafe { ffi::solvable_lookup_void(self.raw.as_ptr(), key) } != 0 {
            Some(self.name_bytes())
        } else {
            self.metadata(key)
        }
    }

    /// The source package name, when stored as UTF-8.
    #[must_use]
    pub fn source(&self) -> Option<&'pool str> {
        str::from_utf8(self.source_bytes()?).ok()
    }

    /// The BSSolv build identifier as raw bytes.
    #[must_use]
    pub fn build_id_bytes(&self) -> Option<&'pool [u8]> {
        self.metadata(self.pool.keys.build_id)
    }

    /// The BSSolv build identifier, when stored as UTF-8.
    #[must_use]
    pub fn build_id(&self) -> Option<&'pool str> {
        str::from_utf8(self.build_id_bytes()?).ok()
    }

    /// OBS build producer from the trusted catalog, distinct from the package header's source.
    #[must_use]
    pub fn obs_producer(&self) -> Option<&'pool str> {
        str::from_utf8(self.metadata(self.pool.keys.obs_producer)?).ok()
    }

    /// The Debian multiarch value as raw bytes.
    #[must_use]
    pub fn multiarch_bytes(&self) -> Option<&'pool [u8]> {
        self.metadata(ffi::SOLVABLE_MULTIARCH as i32)
    }

    /// The Debian multiarch value, when stored as UTF-8.
    #[must_use]
    pub fn multiarch(&self) -> Option<&'pool str> {
        str::from_utf8(self.multiarch_bytes()?).ok()
    }

    /// The BSSolv annotation as raw bytes.
    #[must_use]
    pub fn annotation_bytes(&self) -> Option<&'pool [u8]> {
        self.metadata(self.pool.keys.annotation)
    }

    /// The BSSolv annotation, when stored as UTF-8.
    #[must_use]
    pub fn annotation(&self) -> Option<&'pool str> {
        str::from_utf8(self.annotation_bytes()?).ok()
    }

    /// The assembled artifact path as raw bytes.
    #[must_use]
    pub fn location_bytes(&self) -> Option<Vec<u8>> {
        // SAFETY: The package stays live under the pool borrow; the medianr output is optional.
        let p = unsafe { ffi::solvable_get_location(self.raw.as_ptr(), ptr::null_mut()) };
        // SAFETY: Any returned path is a temporary C string, copied before the next native call.
        Some(unsafe { raw::nullable_bytes(p) }?.to_vec())
    }

    /// The assembled artifact path, when encoded as UTF-8.
    #[must_use]
    pub fn location(&self) -> Option<String> {
        String::from_utf8(self.location_bytes()?).ok()
    }

    /// The package identifier when it is an MD5 hexadecimal checksum.
    #[must_use]
    pub fn header_md5(&self) -> Option<String> {
        let (kind, hex) = self.checksum_hex(ffi::SOLVABLE_PKGID as i32)?;
        (kind == ffi::REPOKEY_TYPE_MD5 as i32).then_some(hex)
    }

    /// The artifact checksum in `algorithm:hex` form.
    #[must_use]
    pub fn checksum(&self) -> Option<String> {
        self.checksum_text(ffi::SOLVABLE_CHECKSUM as i32)
    }

    /// The header checksum in `algorithm:hex` form.
    #[must_use]
    pub fn header_id(&self) -> Option<String> {
        self.checksum_text(ffi::SOLVABLE_HDRID as i32)
    }

    /// The module membership strings stored in this package.
    #[must_use]
    pub fn modules(&self) -> Vec<String> {
        self.pool
            .strings(self.repo_ptr(), self.id.0, self.pool.keys.modules)
    }

    pub(crate) fn validate(&self) -> Result<(), Error> {
        for id in [self.name_id(), self.evr_id(), self.arch_id()] {
            str::from_utf8(
                self.pool
                    .atom_bytes(id.0)
                    .ok_or(Error::InvalidDependency(id))?,
            )?;
        }
        for kind in [
            DependencyKind::Provides,
            DependencyKind::Requires,
            DependencyKind::Obsoletes,
            DependencyKind::Conflicts,
            DependencyKind::Recommends,
            DependencyKind::Suggests,
            DependencyKind::Supplements,
            DependencyKind::Enhances,
        ] {
            for id in self.dependencies(kind) {
                self.pool.check_dependency(id)?;
            }
        }
        Ok(())
    }

    fn repo_ptr(&self) -> NonNull<ffi::Repo> {
        // SAFETY: The package is live and repo-owned. Pool is immutably borrowed.
        let ptr = unsafe { (*self.raw.as_ptr()).repo };
        NonNull::new(ptr).expect("repository-owned libsolv package has no repository")
    }

    fn core_bytes(&self, id: DependencyId) -> &'pool [u8] {
        self.pool
            .atom_bytes(id.0)
            .expect("package has an invalid plain string ID")
    }

    fn metadata(&self, key: ffi::Id) -> Option<&'pool [u8]> {
        self.pool.repo_bytes(self.repo_ptr(), self.id.0, key)
    }

    fn checksum_hex(&self, key: ffi::Id) -> Option<(ffi::Id, String)> {
        let mut kind = 0;
        // SAFETY: The live package keeps repodata valid; kind is a writable output.
        let p = unsafe { ffi::solvable_lookup_checksum(self.raw.as_ptr(), key, &mut kind) };
        // SAFETY: A non-null checksum is a temporary C string; copy it before any native call.
        let text = unsafe { raw::nullable_c_str(p) }?.to_str().ok()?.to_owned();
        Some((kind, text))
    }

    fn checksum_text(&self, key: ffi::Id) -> Option<String> {
        let (kind, hex) = self.checksum_hex(key)?;
        // SAFETY: The helper accepts integer checksum kinds and returns null for unknown kinds.
        let p = unsafe { ffi::solv_chksum_type2str(kind) };
        // SAFETY: A non-null algorithm name is a static C string.
        let name = unsafe { raw::nullable_c_str(p) }?.to_str().ok()?;
        Some(format!("{name}:{hex}"))
    }
}
