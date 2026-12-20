use std::{
    cmp::Ordering,
    collections::BTreeSet,
    ffi::{CStr, CString, c_char},
    mem::MaybeUninit,
    path::Path,
    ptr::{self, NonNull},
    slice,
};

use crate::{
    DependencyId, DependencyParts, DistType, Error, Package, PackageId, PackageInput, REPO_COOKIE,
    Relation, RepoId, RepoMetadata, ffi, raw,
};

/// Owns a native solver pool and all of its repositories and solvables.
///
/// IDs are local to this pool and a removed ID does not become valid again. Native temporary
/// buffers and caches (including lazy provider results) are not thread-safe; the pool can be
/// moved between threads but cannot be shared between them.
#[derive(Debug)]
pub struct Pool {
    raw: NonNull<ffi::Pool>,
    pub(crate) keys: ffi::obsr_keys,
    dirty: BTreeSet<RepoId>,
    invalid_text: BTreeSet<DependencyId>,
}

// SAFETY: The pool, its repositories, and all allocations are owned by this handle. libsolv has
// no thread affinity for these objects. There are no native callbacks into thread-local Rust
// state, and the raw pointer keeps Pool !Sync, so native caches cannot be accessed concurrently.
unsafe impl Send for Pool {}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    /// Creates an empty pool with RPM semantics and the BSSolv key order.
    #[must_use]
    pub fn new() -> Self {
        let mut keys = MaybeUninit::uninit();
        // SAFETY: keys has writable storage for the output struct.
        let raw = unsafe { ffi::obsr_pool_create(keys.as_mut_ptr()) };
        // SAFETY: The shim initializes every field before returning the newly owned pool.
        let keys = unsafe { keys.assume_init() };
        Self {
            raw: NonNull::new(raw).expect("libsolv pool allocation returned null"),
            keys,
            dirty: BTreeSet::new(),
            invalid_text: BTreeSet::new(),
        }
    }

    /// Changes version comparison and package manager semantics.
    pub fn set_dist_type(&mut self, dist: DistType) {
        // SAFETY: The handle exclusively owns the live pool; dist is a supported native enum.
        if unsafe { (*self.raw()).disttype } != dist.raw() {
            self.invalidate();
            // SAFETY: The pool is live and exclusively borrowed; the distribution is supported.
            unsafe { ffi::obsr_set_disttype(self.raw(), dist.raw()) };
        }
    }

    /// Compares two epoch-version-release strings under the pool's distribution semantics.
    ///
    /// # Errors
    /// Returns an error for an interior NUL in either string.
    pub fn evrcmp(&self, left: &str, right: &str) -> Result<Ordering, Error> {
        let left = CString::new(left)?;
        let right = CString::new(right)?;
        // SAFETY: The pool and both C strings remain live. The comparison reads their
        // contents without retaining pointers or modifying the pool.
        let order = unsafe {
            ffi::pool_evrcmp_str(
                self.raw(),
                left.as_ptr(),
                right.as_ptr(),
                ffi::EVRCMP_COMPARE as std::ffi::c_int,
            )
        };
        Ok(order.cmp(&0))
    }

    /// Applies a native architecture policy and discards the previous provider index.
    ///
    /// # Errors
    /// Returns an error for an architecture name with an interior NUL.
    pub fn set_arch(&mut self, arch: &str) -> Result<(), Error> {
        let arch = CString::new(arch)?;
        self.invalidate();
        // SAFETY: The live pool is exclusively borrowed and arch remains a valid C string.
        unsafe { ffi::pool_setarch(self.raw(), arch.as_ptr()) };
        Ok(())
    }

    /// Returns live repository IDs in libsolv search order.
    pub fn repos(&self) -> impl Iterator<Item = RepoId> + '_ {
        // SAFETY: The pool is live; structural mutation requires an exclusive borrow.
        let end = unsafe { (*self.raw()).nrepos };
        (1..end).filter_map(|raw| self.repo_id(raw))
    }

    /// Checks whether a number names a live repository in this pool.
    #[must_use]
    pub fn repo_id(&self, raw: i32) -> Option<RepoId> {
        let id = RepoId(raw);
        self.repo_ptr(id).ok().map(|_| id)
    }

    /// Returns the name of a live repository.
    #[must_use]
    pub fn repo_name(&self, id: RepoId) -> Option<&str> {
        let repo = self.repo_ptr(id).ok()?;
        // SAFETY: The validated repo is live under the pool borrow.
        let p = unsafe { (*repo.as_ptr()).name };
        // SAFETY: The repo's name is a C string that stays allocated until exclusive removal.
        unsafe { self.stable_bytes(p) }.and_then(|name| str::from_utf8(name).ok())
    }

    /// Adds a repository with the BSSolv data-format cookie.
    ///
    /// # Errors
    /// Returns an error for a repository name with an interior NUL.
    pub fn add_repo(&mut self, name: &str) -> Result<RepoId, Error> {
        let repo = self.create_repo(name)?;
        // SAFETY: The new repo is exclusively owned and libsolv copies the cookie C string.
        unsafe {
            ffi::repo_set_str(
                repo.as_ptr(),
                ffi::SOLVID_META,
                self.keys.cookie,
                c"buildservice repo 1.1".as_ptr(),
            );
        }
        if name == "/external/" {
            // SAFETY: The new repo is exclusively owned and the marker key is interned.
            unsafe { ffi::obsr_set_void(repo.as_ptr(), ffi::SOLVID_META, self.keys.external) };
        }
        // SAFETY: The new repo is exclusively owned, with no borrowed repodata.
        unsafe { ffi::repo_internalize(repo.as_ptr()) };
        // SAFETY: Internalizing the repo leaves the repo itself live.
        Ok(RepoId(unsafe { (*repo.as_ptr()).repoid }))
    }

    /// Loads the `.solv` byte stream into a new repository.
    ///
    /// # Errors
    /// Returns an error if the name contains NUL or if the native stream is invalid. The
    /// failed repository is freed before the error is returned.
    pub fn load_repo(&mut self, name: &str, bytes: &[u8]) -> Result<RepoId, Error> {
        let repo = self.create_repo(name)?;
        let ids = self.id_counts();
        // SAFETY: The newly created repo is live and its ID is initialized.
        let id = RepoId(unsafe { (*repo.as_ptr()).repoid });
        // SAFETY: repo is live and uniquely owned. bytes stays live and no native code
        // writes to it. The C shim closes the buffer stream before returning.
        let code = unsafe { ffi::obsr_load(repo.as_ptr(), bytes.as_ptr(), bytes.len()) };
        self.track_native_strings(ids);
        let result = if code == 0 {
            self.repo_packages(id).and_then(|mut packages| {
                packages.try_for_each(|package| self.validate_package(package))
            })
        } else {
            Err(self.native_error("load repository", code))
        };
        if let Err(error) = result {
            // SAFETY: The failed repo belongs to this pool and its ID was never exposed.
            unsafe { ffi::repo_free(repo.as_ptr(), 1) };
            return Err(error);
        }
        Ok(id)
    }

    /// Writes an internalized repository using the BSSolv key filter.
    ///
    /// # Errors
    /// Returns an error for an invalid repository, pending modifications, or a native write error.
    pub fn serialize_repo(&self, id: RepoId) -> Result<Vec<u8>, Error> {
        let repo = self.repo_ptr(id)?;
        if self.dirty.contains(&id) {
            return Err(Error::NotInternalized(id));
        }
        let mut buffer = ptr::null_mut();
        let mut len = 0;
        // SAFETY: The repo belongs to the live pool. Serialization uses its stable internalized
        // records and can mutate native caches but doesn't modify shared, borrowed string data.
        // On error the shim frees the memory stream; on success it returns its allocation.
        let code = unsafe { ffi::obsr_serialize(repo.as_ptr(), &mut buffer, &mut len) };
        if code != 0 {
            return Err(self.native_error("serialize repository", code));
        }
        let output = if len == 0 {
            Vec::new()
        } else {
            // SAFETY: Successful serialization returned exactly len initialized bytes. The
            // buffer belongs to the C allocator, so copy into a Rust-owned Vec before freeing.
            unsafe { slice::from_raw_parts(buffer, len) }.to_vec()
        };
        // SAFETY: Only the shim allocated this buffer and it has not been freed.
        unsafe { ffi::obsr_buffer_free(buffer) };
        Ok(output)
    }

    /// Publishes pending package and repository metadata edits.
    ///
    /// # Errors
    /// Returns an error for an invalid repository.
    pub fn internalize(&mut self, id: RepoId) -> Result<(), Error> {
        let repo = self.repo_ptr(id)?;
        // SAFETY: The repo is live and the exclusive borrow excludes borrowed repodata views.
        unsafe { ffi::repo_internalize(repo.as_ptr()) };
        self.dirty.remove(&id);
        Ok(())
    }

    /// Removes a repository and all its packages without aliasing previously issued IDs.
    ///
    /// # Errors
    /// Returns an error for an invalid repository.
    pub fn remove_repo(&mut self, id: RepoId) -> Result<(), Error> {
        let repo = self.repo_ptr(id)?;
        self.invalidate();
        // SAFETY: The live repo is owned by the exclusively borrowed pool. Do not recycle IDs.
        unsafe { ffi::repo_free(repo.as_ptr(), 0) };
        self.dirty.remove(&id);
        Ok(())
    }

    /// Sets a repository's priority for unordered BSSolv provider selection.
    ///
    /// # Errors
    /// Returns an error for an invalid repository.
    pub fn set_repo_priority(&mut self, id: RepoId, priority: i32) -> Result<(), Error> {
        let repo = self.repo_ptr(id)?;
        self.invalidate();
        // SAFETY: The live repo is owned by the exclusively borrowed pool.
        unsafe { (*repo.as_ptr()).priority = priority };
        Ok(())
    }

    /// Returns repository-level metadata published by [`Self::internalize`].
    ///
    /// # Errors
    /// Returns an error for an invalid repository.
    pub fn repo_metadata(&self, id: RepoId) -> Result<RepoMetadata<'_>, Error> {
        let repo = self.repo_ptr(id)?;
        // SAFETY: repo is live and belongs to this pool.
        let external = unsafe {
            ffi::repo_lookup_void(repo.as_ptr(), ffi::SOLVID_META, self.keys.external) != 0
        };
        Ok(RepoMetadata {
            cookie: self.repo_text(repo, ffi::SOLVID_META, self.keys.cookie),
            dod_url: self.repo_text(repo, ffi::SOLVID_META, self.keys.dod_url),
            dod_cookie: self.repo_text(repo, ffi::SOLVID_META, self.keys.dod_cookie),
            dod_resources: self.strings(repo, ffi::SOLVID_META, self.keys.dod_resources),
            external,
        })
    }

    /// Replaces BSSolv metadata on a repository.
    ///
    /// # Errors
    /// Returns an error for an invalid repository or metadata containing NUL.
    pub fn set_repo_metadata(&mut self, id: RepoId, meta: &RepoMetadata<'_>) -> Result<(), Error> {
        let repo = self.repo_ptr(id)?;
        let cookie = c_option(meta.cookie)?;
        let url = c_option(meta.dod_url)?;
        let dod_cookie = c_option(meta.dod_cookie)?;
        let resources = meta
            .dod_resources
            .iter()
            .map(|s| CString::new(s.as_str()))
            .collect::<Result<Vec<_>, _>>()?;
        self.invalidate();
        self.dirty.insert(id);
        Self::set_text(repo, ffi::SOLVID_META, self.keys.cookie, cookie.as_deref());
        Self::set_text(repo, ffi::SOLVID_META, self.keys.dod_url, url.as_deref());
        Self::set_text(
            repo,
            ffi::SOLVID_META,
            self.keys.dod_cookie,
            dod_cookie.as_deref(),
        );
        // SAFETY: The live repo is exclusively borrowed; clear any existing resource array.
        unsafe { ffi::repo_unset(repo.as_ptr(), ffi::SOLVID_META, self.keys.dod_resources) };
        for resource in resources {
            // SAFETY: The repo is exclusively borrowed and the setter interns the C string.
            unsafe {
                ffi::repo_add_poolstr_array(
                    repo.as_ptr(),
                    ffi::SOLVID_META,
                    self.keys.dod_resources,
                    resource.as_ptr(),
                );
            }
        }
        if meta.external {
            // SAFETY: The repo is exclusively borrowed and the marker key is interned.
            unsafe { ffi::obsr_set_void(repo.as_ptr(), ffi::SOLVID_META, self.keys.external) };
        } else {
            // SAFETY: The repo is exclusively borrowed, so no view can alias removed metadata.
            unsafe { ffi::repo_unset(repo.as_ptr(), ffi::SOLVID_META, self.keys.external) };
        }
        Ok(())
    }

    /// Checks the BSSolv data-format cookie used to gate reuse of binary cache entries.
    #[must_use]
    pub fn repo_has_bin_cookie(&self, id: RepoId) -> bool {
        self.repo_ptr(id).is_ok_and(|repo| {
            self.repo_text(repo, ffi::SOLVID_META, self.keys.cookie) == Some(REPO_COOKIE)
        })
    }

    /// Checks for BSSolv metadata requiring download-on-demand or modular repository handling.
    #[must_use]
    pub fn buildservice_unsupported(&self, id: RepoId) -> bool {
        self.repo_ptr(id).is_ok_and(|repo| {
            self.repo_bytes(repo, ffi::SOLVID_META, self.keys.dod_url).is_some()
                // SAFETY: repo is live and belongs to this pool; key inspection holds no references.
                || unsafe { ffi::obsr_repo_has_key(repo.as_ptr(), self.keys.modules) != 0 }
        })
    }

    /// Checks whether a number names a live package or the system solvable.
    #[must_use]
    pub fn package_id(&self, raw: i32) -> Option<PackageId> {
        let id = PackageId(raw);
        self.solvable(id).ok().map(|_| id)
    }

    /// Returns a view of a repository-owned package; the system solvable has no package.
    #[must_use]
    pub fn package(&self, id: PackageId) -> Option<Package<'_>> {
        if id == PackageId::SYSTEM {
            return None;
        }
        let raw = self.solvable(id).ok()?;
        Some(Package {
            pool: self,
            id,
            raw,
        })
    }

    /// Iterates over all repository-owned package slots in libsolv ID order.
    pub fn packages(&self) -> impl Iterator<Item = PackageId> + '_ {
        // SAFETY: The pool is live and structural mutation requires an exclusive borrow.
        let end = unsafe { (*self.raw()).nsolvables };
        (2..end).filter_map(|raw| self.package_id(raw))
    }

    /// Iterates over the package slots owned by a single repository.
    ///
    /// # Errors
    /// Returns an error for an invalid repository.
    pub fn repo_packages(&self, id: RepoId) -> Result<impl Iterator<Item = PackageId> + '_, Error> {
        let repo = self.repo_ptr(id)?;
        // SAFETY: The shared pool borrow keeps the repo live while reading the lower bound.
        let start = unsafe { (*repo.as_ptr()).start };
        // SAFETY: The shared pool borrow also protects the upper bound during iteration.
        let end = unsafe { (*repo.as_ptr()).end };
        Ok((start..end).filter_map(move |raw| {
            let id = PackageId(raw);
            let package = self.solvable(id).ok()?;
            // SAFETY: Both pointers were checked and are owned by this live pool.
            (unsafe { (*package.as_ptr()).repo } == repo.as_ptr()).then_some(id)
        }))
    }

    /// Inserts a package and appends its versioned self-provide when appropriate.
    ///
    /// # Errors
    /// Returns an error for invalid IDs, an empty name, or text containing NUL.
    pub fn add_package(
        &mut self,
        id: RepoId,
        input: &PackageInput<'_>,
    ) -> Result<PackageId, Error> {
        let repo = self.repo_ptr(id)?;
        if input.name.is_empty() {
            return Err(Error::InvalidInput("empty package name"));
        }
        let name = self.intern(input.name)?.0;
        let arch = self.intern(input.arch)?.0;
        let evr = if input.evr.is_empty() {
            0
        } else {
            self.intern(input.evr)?.0
        };
        let lists = input.dependencies;
        let lists = [
            lists.provides,
            lists.requires,
            lists.conflicts,
            lists.obsoletes,
            lists.recommends,
            lists.suggests,
            lists.supplements,
            lists.enhances,
        ];
        let mut spans = [ffi::obsr_ids {
            data: ptr::null(),
            count: 0,
        }; 8];
        for (slot, list) in spans.iter_mut().zip(lists) {
            for &dep in list {
                self.check_dependency(dep)?;
            }
            *slot = raw::dependency_span(list)?;
        }
        // BSSolv can recover a missing version from the last versioned self-provide.
        // A native dependency may contain escaped non-UTF-8 even though its input was &str.
        if evr == 0 {
            let recovered =
                lists[0]
                    .iter()
                    .rev()
                    .find_map(|&provide| match self.dependency_parts(provide) {
                        Some(DependencyParts::Relation {
                            name: provided,
                            evr,
                            operator: Relation::Equal,
                        }) if provided.0 == name && evr.0 >= 0 => Some(evr.0),
                        _ => None,
                    });
            if let Some(evr) = recovered {
                str::from_utf8(
                    self.atom_bytes(evr)
                        .ok_or(Error::InvalidDependency(DependencyId(evr)))?,
                )?;
            }
        }
        let location = location(input.location.map(str::as_bytes))?;
        let source = c_option(input.source)?;
        let build_id = c_option(input.build_id)?;
        let multiarch = c_option(input.multiarch)?;
        let annotation = c_option(input.annotation.filter(|s| s.len() < 100_000))?;
        let md5 = c_option(input.header_md5)?;
        let checksum = checksum_parts(input.checksum)?;
        let header_id = checksum_parts(input.header_id)?;
        let modules = input
            .modules
            .iter()
            .copied()
            .map(CString::new)
            .collect::<Result<Vec<_>, _>>()?;
        self.invalidate();
        self.dirty.insert(id);
        // SAFETY: repo belongs to our exclusive pool. Name/arch/evr are interned. The fixed
        // array contains eight valid spans of repr(transparent) ID values, all checked above.
        let p = unsafe { ffi::obsr_add_package(repo.as_ptr(), name, evr, arch, spans.as_ptr()) };
        Self::write_location(repo, p, &location);
        Self::set_text(repo, p, self.keys.build_id, build_id.as_deref());
        Self::set_text(repo, p, self.keys.annotation, annotation.as_deref());
        if let Some(source) = source {
            // SAFETY: The package belongs to the exclusive repo; the setter interns the C string.
            unsafe {
                ffi::repo_set_poolstr(
                    repo.as_ptr(),
                    p,
                    ffi::SOLVABLE_SOURCENAME as i32,
                    source.as_ptr(),
                );
            }
        }
        if let Some(multiarch) = multiarch {
            // SAFETY: The package belongs to the exclusive repo; the setter interns the C string.
            unsafe {
                ffi::repo_set_poolstr(
                    repo.as_ptr(),
                    p,
                    ffi::SOLVABLE_MULTIARCH as i32,
                    multiarch.as_ptr(),
                );
            }
        }
        if let Some(md5) = md5 {
            // SAFETY: The package belongs to the exclusive repo and both arguments are live
            // C strings. The shim checks the hex format before storing the checksum.
            unsafe {
                ffi::obsr_set_checksum(
                    repo.as_ptr(),
                    p,
                    ffi::SOLVABLE_PKGID as i32,
                    c"md5".as_ptr(),
                    md5.as_ptr(),
                );
            }
        }
        for (key, value) in [
            (ffi::SOLVABLE_CHECKSUM, checksum),
            (ffi::SOLVABLE_HDRID, header_id),
        ] {
            if let Some((kind, hex)) = value {
                // SAFETY: The package belongs to the exclusive repo. The shim validates the
                // algorithm and hex C strings before storing a checksum.
                unsafe {
                    ffi::obsr_set_checksum(
                        repo.as_ptr(),
                        p,
                        key as i32,
                        kind.as_ptr(),
                        hex.as_ptr(),
                    );
                }
            }
        }
        for module in modules {
            // SAFETY: The package belongs to the exclusive repo; the setter interns the C string.
            unsafe {
                ffi::repo_add_poolstr_array(repo.as_ptr(), p, self.keys.modules, module.as_ptr())
            };
        }
        Ok(PackageId(p))
    }

    /// Imports an RPM, DEB, Arch, or APK v2 artifact from a filesystem path.
    ///
    /// # Errors
    /// Returns an error for an invalid repository, path, or package.
    pub fn import_package(
        &mut self,
        id: RepoId,
        path: &Path,
        dist: DistType,
    ) -> Result<PackageId, Error> {
        let repo = self.repo_ptr(id)?;
        let file = path
            .file_name()
            .ok_or(Error::InvalidInput("package path has no filename"))?;
        let filename = location(Some(file.as_encoded_bytes()))?;
        let path = CString::new(path.as_os_str().as_encoded_bytes())?;
        self.invalidate();
        let ids = self.id_counts();
        // SAFETY: The repo is live in the exclusive pool, and path is a C string for this call.
        let p = PackageId(unsafe { ffi::obsr_import(repo.as_ptr(), path.as_ptr(), dist.raw()) });
        self.track_native_strings(ids);
        if p.0 == 0 {
            return Err(self.native_error("import package", -1));
        }
        if let Err(error) = self.validate_package(p) {
            // SAFETY: The newly imported package belongs to this repo; its ID wasn't exposed.
            unsafe { ffi::repo_free_solvable(repo.as_ptr(), p.0, 1) };
            return Err(error);
        }
        Self::write_location(repo, p.0, &filename);
        self.dirty.insert(id);
        Ok(p)
    }

    /// Updates the artifact path and Build Service identifier of a package.
    ///
    /// # Errors
    /// Returns an error for an invalid package or interior NUL.
    pub fn set_package_origin(
        &mut self,
        id: PackageId,
        path: Option<&str>,
        build_id: Option<&str>,
    ) -> Result<(), Error> {
        let repo_id = self.package(id).ok_or(Error::InvalidPackage(id))?.repo();
        let repo = self.repo_ptr(repo_id)?;
        let location = location(path.map(str::as_bytes))?;
        let build_id = c_option(build_id)?;
        self.invalidate();
        self.dirty.insert(repo_id);
        Self::write_location(repo, id.0, &location);
        Self::set_text(repo, id.0, self.keys.build_id, build_id.as_deref());
        Ok(())
    }

    /// Records the trusted OBS producer separately from the source recorded in the header.
    ///
    /// # Errors
    /// Returns an error for an invalid package or a producer containing an interior NUL.
    pub fn set_package_producer(&mut self, id: PackageId, producer: &str) -> Result<(), Error> {
        let repo_id = self.package(id).ok_or(Error::InvalidPackage(id))?.repo();
        let repo = self.repo_ptr(repo_id)?;
        let producer = CString::new(producer)?;
        self.dirty.insert(repo_id);
        Self::set_text(repo, id.0, self.keys.obs_producer, Some(&producer));
        Ok(())
    }

    /// Removes a package without recycling its ID.
    ///
    /// # Errors
    /// Returns an error for an invalid or system package.
    pub fn remove_package(&mut self, id: PackageId) -> Result<(), Error> {
        let repo_id = self.package(id).ok_or(Error::InvalidPackage(id))?.repo();
        let repo = self.repo_ptr(repo_id)?;
        self.invalidate();
        // SAFETY: The validated package belongs to the live repo in the exclusive pool.
        unsafe { ffi::repo_free_solvable(repo.as_ptr(), id.0, 0) };
        Ok(())
    }

    /// Interns a literal dependency name or version without parsing operators.
    ///
    /// # Errors
    /// Returns an error for an interior NUL or a string too large for libsolv.
    pub fn intern(&mut self, text: &str) -> Result<DependencyId, Error> {
        let len = name_len(text)?;
        // SAFETY: pool_strn2id reads exactly len bytes and this borrow permits reallocation.
        Ok(DependencyId(unsafe {
            ffi::pool_strn2id(self.raw(), text.as_ptr().cast(), len, 1)
        }))
    }

    /// Looks up a literal name without creating another string ID.
    #[must_use]
    pub fn lookup_name(&self, text: &str) -> Option<DependencyId> {
        let len = name_len(text).ok()?;
        // SAFETY: The native lookup is read-only; the input has exactly len readable bytes.
        let id =
            DependencyId(unsafe { ffi::obsr_lookup_name(self.raw(), text.as_ptr().cast(), len) });
        (id.0 != 0).then_some(id)
    }

    /// Interns the relation formed by two existing operands and the given operator.
    ///
    /// # Errors
    /// Returns an error if either operand or the operation is invalid.
    pub fn relation(
        &mut self,
        name: DependencyId,
        evr: DependencyId,
        operator: Relation,
    ) -> Result<DependencyId, Error> {
        self.check_dependency(name)?;
        if evr.0 != 0 || operator != Relation::Namespace {
            self.check_dependency(evr)?;
        }
        if matches!(operator, Relation::Other(_)) {
            return Err(Error::InvalidInput("unknown dependency operator"));
        }
        // SAFETY: Both operands were checked in this pool; a null namespace operand is valid.
        Ok(DependencyId(unsafe {
            ffi::pool_rel2id(self.raw(), name.0, evr.0, operator.flags(), 1)
        }))
    }

    /// Parses libsolv testcase syntax, the on-wire BSSolv dependency representation.
    ///
    /// # Errors
    /// Returns an error for malformed syntax or interior NUL.
    pub fn parse_dependency(&mut self, text: &str) -> Result<DependencyId, Error> {
        let text = CString::new(text)?;
        let ids = self.id_counts();
        // SAFETY: The pool is exclusively borrowed and text is valid for this call.
        let id = DependencyId(unsafe { ffi::testcase_str2dep(self.raw(), text.as_ptr()) });
        self.track_native_strings(ids);
        if id.0 == 0 {
            return Err(Error::InvalidDependencyText);
        }
        self.check_dependency(id)?;
        Ok(id)
    }

    /// Parses the RPM rich dependency grammar; invalid syntax is `None`.
    ///
    /// # Errors
    /// Returns an error for an interior NUL.
    pub fn parse_rich_dependency(&mut self, text: &str) -> Result<Option<DependencyId>, Error> {
        let text = CString::new(text)?;
        let ids = self.id_counts();
        // SAFETY: The pool is exclusively borrowed and text is valid for this call.
        let id = DependencyId(unsafe { ffi::pool_parserpmrichdep(self.raw(), text.as_ptr()) });
        self.track_native_strings(ids);
        if id.0 != 0 {
            self.check_dependency(id)?;
        }
        Ok((id.0 != 0).then_some(id))
    }

    /// Looks up an indexed dependency without exposing a native pointer.
    #[must_use]
    pub fn dependency_id(&self, raw: i32) -> Option<DependencyId> {
        let id = DependencyId(raw);
        self.check_dependency(id).ok().map(|()| id)
    }

    /// Returns the unescaped bytes of an interned atom, not a relation.
    #[must_use]
    pub fn dependency_atom_bytes(&self, id: DependencyId) -> Option<&[u8]> {
        (id.0 > 0).then_some(())?;
        self.atom_bytes(id.0)
    }

    /// Returns the text of an interned UTF-8 atom, not a relation.
    #[must_use]
    pub fn dependency_atom(&self, id: DependencyId) -> Option<&str> {
        str::from_utf8(self.dependency_atom_bytes(id)?).ok()
    }

    /// Identifies an atom or returns the validated operands and operator of a relation.
    #[must_use]
    pub fn dependency_parts(&self, id: DependencyId) -> Option<DependencyParts> {
        self.check_dependency(id).ok()?;
        if id.0 > 0 {
            return Some(DependencyParts::Atom);
        }
        // SAFETY: The pool is live and the shim bounds-checks the relation ID.
        let p = unsafe { ffi::obsr_relation(self.raw(), id.0) };
        if p.is_null() {
            return None;
        }
        // SAFETY: A non-null result points to an aligned, initialized record in the live pool.
        let relation = unsafe { p.read() };
        Some(DependencyParts::Relation {
            name: DependencyId(relation.name),
            evr: DependencyId(relation.evr),
            operator: Relation::from_flags(relation.flags),
        })
    }

    /// Formats a dependency in testcase syntax as used by BSSolv repository data.
    ///
    /// # Errors
    /// Returns an error for an invalid ID or non-UTF-8 result.
    pub fn dependency_string(&self, id: DependencyId) -> Result<String, Error> {
        self.check_dependency(id)?;
        // SAFETY: The dependency was checked in this live pool.
        let p = unsafe { ffi::testcase_dep2str(self.raw(), id.0) };
        // SAFETY: The valid dependency produces a C string copied before any buffer reuse.
        unsafe { raw::copied_string(p) }
    }

    /// Formats a dependency with native package-manager display conventions.
    ///
    /// # Errors
    /// Returns an error for an invalid ID or non-UTF-8 result.
    pub fn dependency_text(&self, id: DependencyId) -> Result<String, Error> {
        self.check_dependency(id)?;
        // SAFETY: The dependency was checked in this live pool.
        let p = unsafe { ffi::pool_dep2str(self.raw(), id.0) };
        // SAFETY: The valid dependency produces a C string copied before any buffer reuse.
        unsafe { raw::copied_string(p) }
    }

    /// Checks whether two dependencies intersect under the pool's version semantics.
    ///
    /// # Errors
    /// Returns an error for an invalid dependency ID.
    pub fn matches_dependency(
        &self,
        left: DependencyId,
        right: DependencyId,
    ) -> Result<bool, Error> {
        self.check_dependency(left)?;
        self.check_dependency(right)?;
        // SAFETY: Both dependency IDs were validated in this live pool.
        Ok(unsafe { ffi::pool_match_dep(self.raw(), left.0, right.0) != 0 })
    }

    /// Checks the package's own name, version, and architecture, ignoring virtual provides.
    #[must_use]
    pub fn match_nevr(&self, package: PackageId, dep: DependencyId) -> bool {
        self.solvable(package).is_ok_and(|s| {
            self.check_dependency(dep).is_ok()
                // SAFETY: The live solvable and dependency both belong to this pool.
                && unsafe { ffi::pool_match_nevr(self.raw(), s.as_ptr(), dep.0) != 0 }
        })
    }

    /// Checks the native architecture and considered policy for a package.
    #[must_use]
    pub fn is_installable(&self, package: PackageId) -> bool {
        self.solvable(package).is_ok_and(|s| {
            // SAFETY: The solvable is live and an installed considered bitmap spans the pool.
            unsafe { ffi::pool_installable(self.raw(), s.as_ptr()) != 0 }
        })
    }

    /// Builds the provider index with ordered BSSolv repository selection.
    ///
    /// # Errors
    /// Returns an error if modified repository data cannot be finalized.
    pub fn create_what_provides(&mut self) -> Result<(), Error> {
        self.build_index(ffi::OBSR_ORDERED)
    }

    /// Builds the provider index with unordered BSSolv repository priorities.
    ///
    /// # Errors
    /// Returns an error if modified repository data cannot be finalized.
    pub fn create_what_provides_unordered(&mut self) -> Result<(), Error> {
        self.build_index(ffi::OBSR_UNORDERED)
    }

    /// Builds a native provider index without the BSSolv duplicate/priority policy.
    ///
    /// # Errors
    /// Returns an error if modified repository data cannot be finalized.
    pub fn create_what_provides_unfiltered(&mut self) -> Result<(), Error> {
        self.build_index(ffi::OBSR_UNFILTERED)
    }

    /// Indicates that a package belongs to the current considered selection.
    #[must_use]
    pub fn is_considered(&self, id: PackageId) -> bool {
        id != PackageId::SYSTEM
            && self.solvable(id).is_ok()
            && self.has_index()
            // SAFETY: The live package index is within the current considered bitmap.
            && unsafe { ffi::obsr_considered(self.raw(), id.0) != 0 }
    }

    /// Iterates over considered packages in ascending solvable ID order.
    pub fn considered_packages(&self) -> impl Iterator<Item = PackageId> + '_ {
        self.packages().filter(|&id| self.is_considered(id))
    }

    /// Looks up a capability or a rich relation, preserving libsolv's provider order.
    ///
    /// # Errors
    /// Returns an error for invalid dependencies or a missing provider index.
    pub fn providers(&self, id: DependencyId) -> Result<Vec<PackageId>, Error> {
        self.check_dependency(id)?;
        self.require_index()?;
        // SAFETY: The pool has a current index; id is valid. The native cache can expand
        // during this call, so copy the resulting provider IDs before calling back into it.
        let span = unsafe { ffi::obsr_providers(self.raw(), id.0) };
        // SAFETY: The freshly returned span is readable and no intervening native call occurred.
        let ids = unsafe { raw::native_ids(span) };
        Ok(ids.iter().copied().map(PackageId).collect())
    }

    /// Adds providers for a literal file capability to the active provider index.
    ///
    /// # Errors
    /// Returns an error for invalid package or dependency IDs, or a missing provider index.
    pub fn add_file_providers(
        &mut self,
        id: DependencyId,
        packages: &[PackageId],
    ) -> Result<(), Error> {
        if id.0 <= 0 {
            return Err(Error::InvalidDependency(id));
        }
        for &package in packages {
            self.solvable(package)?;
        }
        let mut providers = self.providers(id)?;
        providers.extend_from_slice(packages);
        providers.sort_unstable();
        providers.dedup();
        let (data, len) = raw::package_span_mut(&mut providers)?;
        // SAFETY: The index and atom were validated by providers(), package IDs are from
        // this pool, and providers keeps the mutable native ID span alive for the call.
        unsafe { ffi::obsr_set_providers(self.raw(), id.0, data, len) };
        Ok(())
    }

    fn raw(&self) -> *mut ffi::Pool {
        self.raw.as_ptr()
    }

    fn create_repo(&mut self, name: &str) -> Result<NonNull<ffi::Repo>, Error> {
        let name = CString::new(name)?;
        self.invalidate();
        // SAFETY: The exclusively borrowed pool is live, and repo_create copies the name.
        let repo = unsafe { ffi::repo_create(self.raw(), name.as_ptr()) };
        Ok(NonNull::new(repo).expect("libsolv repository allocation returned null"))
    }

    fn repo_ptr(&self, id: RepoId) -> Result<NonNull<ffi::Repo>, Error> {
        // SAFETY: The pool is live and obsr_repo bounds-checks and handles removed slots.
        NonNull::new(unsafe { ffi::obsr_repo(self.raw(), id.0) }).ok_or(Error::InvalidRepo(id))
    }

    fn solvable(&self, id: PackageId) -> Result<NonNull<ffi::Solvable>, Error> {
        // SAFETY: The pool is live and obsr_package bounds-checks and handles removed slots.
        NonNull::new(unsafe { ffi::obsr_package(self.raw(), id.0) })
            .ok_or(Error::InvalidPackage(id))
    }

    fn validate_package(&self, id: PackageId) -> Result<(), Error> {
        let package = self.package(id).ok_or(Error::InvalidPackage(id))?;
        package.validate()
    }

    pub(crate) fn check_dependency(&self, id: DependencyId) -> Result<(), Error> {
        // SAFETY: Only evaluates native bounds checks in this live pool.
        if unsafe { ffi::obsr_valid_dep(self.raw(), id.0) } == 0 {
            return Err(Error::InvalidDependency(id));
        }
        if self.invalid_text.contains(&id) {
            return Err(Error::NonUtf8Dependency(id));
        }
        Ok(())
    }

    fn id_counts(&self) -> (i32, i32) {
        // SAFETY: The live pool's string table cannot be changed without exclusive access.
        let strings = unsafe { (*self.raw()).ss.nstrings };
        // SAFETY: The live pool's relation table cannot be changed without exclusive access.
        let relations = unsafe { (*self.raw()).nrels };
        (strings, relations)
    }

    fn track_native_strings(&mut self, (first_atom, first_relation): (i32, i32)) {
        let (atoms, relations) = self.id_counts();
        for id in first_atom..atoms {
            if self
                .atom_bytes(id)
                .is_some_and(|atom| str::from_utf8(atom).is_err())
            {
                self.invalid_text.insert(DependencyId(id));
            }
        }
        if self.invalid_text.is_empty() {
            return;
        }
        // IDs cannot be un-interned after a failed native parse or load. Check newly interned
        // nodes against quarantined atoms; relations are interned after their children.
        for index in first_relation..relations {
            // SAFETY: The index is positive and within the current relation table.
            let id = DependencyId(unsafe { ffi::obsr_relation_id(index) });
            // SAFETY: The live pool is exclusively borrowed and the ID names an existing relation.
            let p = unsafe { ffi::obsr_relation(self.raw(), id.0) };
            // SAFETY: The in-bounds ID guarantees a non-null initialized relation record.
            let rel = unsafe { p.read() };
            if self.invalid_text.contains(&DependencyId(rel.name))
                || self.invalid_text.contains(&DependencyId(rel.evr))
            {
                self.invalid_text.insert(id);
            }
        }
    }

    fn invalidate(&mut self) {
        // SAFETY: The pool is live and exclusively borrowed. C drops both native indexes.
        unsafe { ffi::obsr_invalidate(self.raw()) };
    }

    fn has_index(&self) -> bool {
        // SAFETY: The pointer field belongs to the live pool and is null before index creation.
        unsafe { !(*self.raw()).whatprovides.is_null() }
    }

    fn require_index(&self) -> Result<(), Error> {
        if self.has_index() {
            Ok(())
        } else {
            Err(Error::MissingProviderIndex)
        }
    }

    fn build_index(&mut self, mode: ffi::obsr_considered_mode) -> Result<(), Error> {
        for id in std::mem::take(&mut self.dirty) {
            self.internalize(id)?;
        }
        if mode != ffi::OBSR_UNFILTERED && self.repos().any(|id| self.buildservice_unsupported(id))
        {
            return Err(Error::InvalidInput(
                "modular and download-on-demand repositories are unsupported",
            ));
        }
        // SAFETY: The pool is exclusive and all packages were validated on admission.
        unsafe { ffi::obsr_create_whatprovides(self.raw(), mode) };
        Ok(())
    }

    fn native_error(&self, operation: &'static str, code: i32) -> Error {
        // SAFETY: The pool is live under the shared borrow.
        let p = unsafe { ffi::pool_errstr(self.raw()) };
        // SAFETY: A non-null error string remains valid until the next native call; copy it now.
        let message = unsafe { raw::nullable_c_str(p) }
            .map_or_else(String::new, |text| text.to_string_lossy().into_owned());
        Error::Native {
            operation,
            code,
            message,
        }
    }

    pub(crate) fn atom_bytes(&self, id: ffi::Id) -> Option<&[u8]> {
        // SAFETY: The live pool exposes the upper bound of plain string IDs, including ID_NULL.
        let bound = unsafe { (*self.raw()).ss.nstrings };
        if !(0..bound).contains(&id) {
            return None;
        }
        // SAFETY: The plain ID was bounds-checked against this live pool.
        let p = unsafe { ffi::pool_id2str(self.raw(), id) };
        // SAFETY: The interned C string cannot move while the shared pool borrow is live.
        unsafe { self.stable_bytes(p) }
    }

    pub(crate) fn repo_bytes(
        &self,
        repo: NonNull<ffi::Repo>,
        entry: ffi::Id,
        key: ffi::Id,
    ) -> Option<&[u8]> {
        // SAFETY: Private callers only pass a live repo from this pool and a validated entry.
        let p = unsafe { ffi::repo_lookup_str(repo.as_ptr(), entry, key) };
        // SAFETY: Repodata is loaded without stubs or paging. Returned C strings are stable
        // across shared lookups and cannot be changed or removed under the pool borrow.
        unsafe { self.stable_bytes(p) }
    }

    fn repo_text(&self, repo: NonNull<ffi::Repo>, entry: ffi::Id, key: ffi::Id) -> Option<&str> {
        str::from_utf8(self.repo_bytes(repo, entry, key)?).ok()
    }

    pub(crate) fn strings(
        &self,
        repo: NonNull<ffi::Repo>,
        entry: ffi::Id,
        key: ffi::Id,
    ) -> Vec<String> {
        let mut queue = MaybeUninit::uninit();
        // SAFETY: The repo and entry were checked, and queue is writable output storage.
        unsafe { ffi::obsr_lookup_idarray(repo.as_ptr(), entry, key, queue.as_mut_ptr()) };
        // SAFETY: The shim initialized the queue and its owned elements before returning.
        let mut queue = unsafe { queue.assume_init() };
        let span = ffi::obsr_ids {
            data: queue.elements,
            count: queue.count,
        };
        // SAFETY: The initialized Queue keeps its elements allocated throughout collection.
        let result = unsafe { raw::native_ids(span) }
            .iter()
            .filter_map(|&id| self.dependency_atom(DependencyId(id)))
            .map(str::to_owned)
            .collect();
        // SAFETY: This initialized Queue is uniquely owned and has not been freed.
        unsafe { ffi::queue_free(&mut queue) };
        result
    }

    fn set_text(repo: NonNull<ffi::Repo>, entry: ffi::Id, key: ffi::Id, value: Option<&CStr>) {
        if let Some(value) = value {
            // SAFETY: The repo and entry are checked and exclusive; libsolv copies the C string.
            unsafe { ffi::repo_set_str(repo.as_ptr(), entry, key, value.as_ptr()) };
        } else {
            // SAFETY: The repo and entry are checked and exclusive, with no borrowed metadata.
            unsafe { ffi::repo_unset(repo.as_ptr(), entry, key) };
        }
    }

    fn write_location(repo: NonNull<ffi::Repo>, entry: ffi::Id, location: &Location) {
        // SAFETY: Private callers exclusively own the pool and pass a checked repo/entry.
        // Both optional pointers are backed by C strings for the duration of the call.
        unsafe {
            ffi::obsr_set_location(
                repo.as_ptr(),
                entry,
                location.dir.as_deref().map_or(ptr::null(), CStr::as_ptr),
                location.file.as_deref().map_or(ptr::null(), CStr::as_ptr),
            );
        }
    }

    /// # Safety
    /// Non-null pointer must name a C string owned by the pool, stable until its next
    /// exclusive borrow. Do not pass libsolv's rotating temporary strings.
    unsafe fn stable_bytes(&self, p: *const c_char) -> Option<&[u8]> {
        // SAFETY: A non-null pointer remains a valid C string for the returned pool borrow.
        unsafe { raw::nullable_bytes(p) }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        // SAFETY: The live pool is exclusively owned; release its indexes and considered bitmap.
        unsafe { ffi::obsr_invalidate(self.raw()) };
        // SAFETY: The uniquely owned pool has not been freed; libsolv destroys its remaining data.
        unsafe { ffi::pool_free(self.raw()) };
    }
}

fn c_option(text: Option<&str>) -> Result<Option<CString>, Error> {
    Ok(text.map(CString::new).transpose()?)
}

fn name_len(text: &str) -> Result<u32, Error> {
    // libsolv 0.7.41 strpool.c rejects larger individual strings by terminating the process.
    if text.len() >= 0x4000_0000 {
        Err(Error::InvalidInput("dependency name too long"))
    } else if text.as_bytes().contains(&0) {
        Err(Error::InvalidInput("dependency name contains NUL"))
    } else {
        Ok(text.len() as u32)
    }
}

fn checksum_parts(text: Option<&str>) -> Result<Option<(CString, CString)>, Error> {
    text.and_then(|s| s.split_once(':'))
        .map(|(alg, hex)| Ok((CString::new(alg)?, CString::new(hex)?)))
        .transpose()
}

struct Location {
    dir: Option<CString>,
    file: Option<CString>,
}

fn location(path: Option<&[u8]>) -> Result<Location, Error> {
    let (dir, file) = match path {
        Some(path) => match path.iter().rposition(|&c| c == b'/') {
            Some(i) => (
                Some(CString::new(&path[..i])?),
                Some(CString::new(&path[i + 1..])?),
            ),
            None => (None, Some(CString::new(path)?)),
        },
        None => (None, None),
    };
    Ok(Location { dir, file })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn location_splits_the_last_slash_and_preserves_bytes() -> Result<(), Error> {
        let empty = location(None)?;
        assert_eq!((empty.dir, empty.file), (None, None));
        let filename = location(Some(b"package"))?;
        assert_eq!(filename.dir, None);
        assert_eq!(filename.file.as_deref(), Some(c"package"));
        let path = location(Some(b"repo/\xff/package"))?;
        assert_eq!(path.dir.as_deref(), Some(c"repo/\xff"));
        assert_eq!(path.file.as_deref(), Some(c"package"));
        Ok(())
    }

    #[test]
    fn location_rejects_nul_in_each_path_component() {
        for path in [&b"pa\0ckage"[..], b"pa\0th/package", b"path/pa\0ckage"] {
            assert!(
                matches!(location(Some(path)), Err(Error::Nul(_))),
                "{path:?}"
            );
        }
    }

    #[test]
    fn checksum_parts_accepts_absence_and_rejects_nul_in_each_field() -> Result<(), Error> {
        assert_eq!(checksum_parts(None)?, None);
        assert_eq!(checksum_parts(Some("not-a-checksum"))?, None);
        let checksum = checksum_parts(Some("md5:ab12"))?;
        assert_eq!(
            checksum
                .as_ref()
                .map(|(kind, hex)| (kind.as_c_str(), hex.as_c_str())),
            Some((c"md5", c"ab12"))
        );
        for text in ["md\0:ab12", "md5:ab\0cd"] {
            assert!(
                matches!(checksum_parts(Some(text)), Err(Error::Nul(_))),
                "{text:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn name_len_counts_utf8_bytes_and_rejects_interior_nul() -> Result<(), Error> {
        assert_eq!(name_len("")?, 0);
        assert_eq!(name_len("café")?, 5);
        assert!(matches!(
            name_len("bad\0name"),
            Err(Error::InvalidInput("dependency name contains NUL"))
        ));
        Ok(())
    }
}
