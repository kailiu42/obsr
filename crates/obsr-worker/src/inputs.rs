use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, Permissions},
    io,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
};

use md5::{Digest as _, Md5};
use obsr_buildrecipe::recipe::RecipeType;
use obsr_model::{
    types::{FileName, Producer},
    xml::buildinfo::BuildDependency,
};
use obsr_proto::{
    capability::CapabilityToken,
    worker::v1::{BinaryInput, JobOutcome, ResolveInputsResponse, ResourceGrant, SourceInput},
};
use obsr_storage_client::worker::{ConflictKind, DataPlaneError, InputFile, WorkerDataPlane};
use rustix::fs::statvfs;
use tokio::{io::AsyncReadExt as _, sync::watch};

use crate::{
    Runtime,
    cache::{BinaryCache, BinaryFile, detach_artifact, digest_eq, disk},
    executor::{
        BuildPlan,
        args::vm_disk_mib,
        pesign,
        recipe::{MAX_RECIPE_BYTES, RecipeError, RecipeFeatures},
    },
    project_certificate::{ProjectCertificate, source_name_conflicts},
    project_public_key::{self, ProjectPublicKey},
    resources::MIB,
};

pub(crate) const SOURCES: &str = ".build-srcdir";
const PACKAGES: &str = ".pkgs";
const FOLLOWUP_DISK_OVERFLOW: &str = "pesign follow-up disk budget overflows";

/// A failed input preparation. Use `diagnostic` for logging, not `Display`.
#[derive(Debug, thiserror::Error)]
pub(crate) enum InputError {
    #[error("{0}")]
    Manifest(&'static str),
    #[error(transparent)]
    Recipe(RecipeError),
    #[error(transparent)]
    Storage(#[from] DataPlaneError),
}

impl From<io::Error> for InputError {
    fn from(error: io::Error) -> Self {
        DataPlaneError::Io(error).into()
    }
}

impl InputError {
    pub(crate) fn outcome(&self) -> Option<JobOutcome> {
        match self {
            Self::Manifest(_) | Self::Recipe(_) => Some(JobOutcome::Failed),
            Self::Storage(error) => classify(error),
        }
    }

    pub(crate) fn unauthorized(&self) -> bool {
        matches!(self, Self::Storage(DataPlaneError::Unauthorized))
    }

    pub(crate) fn diagnostic(&self) -> (&'static str, Option<u16>) {
        use DataPlaneError as Error;

        let error = match self {
            Self::Manifest(reason) | Self::Recipe(RecipeError(reason)) => return (reason, None),
            Self::Storage(error) => error,
        };
        match error {
            Error::Unauthorized => ("storage capability rejected", Some(401)),
            Error::Forbidden => ("storage access forbidden", Some(403)),
            Error::NotFound => ("storage object not found", Some(404)),
            Error::TooLarge => ("storage size limit exceeded", Some(413)),
            Error::Status { status, .. } => ("storage request failed", Some(status.as_u16())),
            Error::Conflict(kind) => (
                match kind {
                    ConflictKind::Fenced => "storage fenced the lease",
                    ConflictKind::AlreadyCommitted => "storage attempt already committed",
                    ConflictKind::Unknown => "storage request conflicted",
                },
                Some(409),
            ),
            Error::DigestMismatch => ("storage SHA-256 differs from the job manifest", None),
            Error::Timeout => ("storage request timed out", None),
            Error::Transport => ("storage transport failed", None),
            Error::Unstable => ("storage transfer could not stabilize", None),
            Error::Protocol => ("invalid storage protocol data", None),
            Error::Io(error) if error.kind() == io::ErrorKind::StorageFull => {
                ("insufficient local disk space for build inputs", None)
            }
            Error::Io(_) => ("local file I/O failed while staging build inputs", None),
            Error::Configuration => ("invalid storage client configuration", None),
            Error::UntrustedUrl => ("untrusted storage URL", None),
            Error::InvalidName => ("invalid storage filename", None),
            Error::UploadExpired => ("storage upload expired", None),
            _ => ("storage operation failed", None),
        }
    }
}

/// Maps exhausted data-plane errors; fencing and rejected credentials use the lease path.
pub(crate) fn classify(error: &DataPlaneError) -> Option<JobOutcome> {
    use DataPlaneError as Error;
    match error {
        Error::Unauthorized | Error::Conflict(ConflictKind::Fenced) => None,
        Error::DigestMismatch
        | Error::Io(_)
        | Error::Configuration
        | Error::UntrustedUrl
        | Error::UploadExpired => Some(JobOutcome::Badhost),
        error if error.is_retryable() => Some(JobOutcome::Badhost),
        _ => Some(JobOutcome::Failed),
    }
}

/// Selects whether verified input hashes must be retained for native execution.
#[derive(Clone, Copy)]
pub(crate) enum Capture {
    Legacy,
    Native(u64),
    Compare(u64),
}

/// Stages the verified source tree and packages under a slot's build root.
///
/// A rejected credential leaves neither directory published, so a caller can wait
/// for a new capability and retry preparation in the same root.
pub(crate) async fn prepare(
    runtime: &Runtime,
    root: &Path,
    plan: &BuildPlan<'_>,
    resolved: &ResolveInputsResponse,
    cap: &watch::Receiver<CapabilityToken>,
    capture: Capture,
    grant: Option<&ResourceGrant>,
) -> Result<PreparedInputs, InputError> {
    let budget = match capture {
        Capture::Native(bytes) => StageBudget::Native(bytes),
        _ if plan.mode.is_followup() => {
            // Native admission reserves its input, output and staging allowance
            // separately from the guest disk; this is the legacy KVM budget.
            let config = &runtime.config.build;
            let disk = vm_disk_mib(config.vm.disk, grant)
                .map_err(|_| InputError::Recipe(RecipeError("missing resource charge")))?;
            StageBudget::Followup(FollowupDisk {
                guest_disk: disk
                    .checked_mul(MIB)
                    .ok_or(InputError::Manifest(FOLLOWUP_DISK_OVERFLOW))?,
                swap: u64::from(config.vm.swap) * MIB,
                log: config.logsizelimit,
            })
        }
        Capture::Legacy => StageBudget::Unbounded,
        Capture::Compare(bytes) => StageBudget::Compare(bytes),
    };
    let mut prepared = stage_with_budget(
        &runtime.plane,
        Some(&runtime.cache),
        root,
        plan,
        resolved,
        cap,
        budget,
    )
    .await?;
    prepared.recipe = inspect_recipe(&root.join(SOURCES).join(plan.name)).await?;
    if prepared.recipe.needs_project_public_key {
        if plan.mode.is_followup() {
            return Err(InputError::Recipe(RecipeError(
                "needspubkeyforbuild is not supported for pesign follow-up",
            )));
        }
        if resolved
            .sources
            .iter()
            .any(|source| project_public_key::source_name_conflicts(&source.name))
        {
            return Err(InputError::Recipe(RecipeError(
                "source file collides with _pubkey",
            )));
        }
    }
    if !plan.mode.is_followup()
        && prepared.recipe.needs_project_certificate
        && resolved
            .sources
            .iter()
            .any(|source| source_name_conflicts(&source.name))
    {
        return Err(InputError::Recipe(RecipeError(
            "source file collides with _projectcert.crt",
        )));
    }
    Ok(prepared)
}

/// Stages verified inputs inside a build pod.
pub(crate) async fn stage(
    plane: &WorkerDataPlane,
    root: &Path,
    plan: &BuildPlan<'_>,
    resolved: &ResolveInputsResponse,
    cap: &watch::Receiver<CapabilityToken>,
    native_input_cap: Option<u64>,
) -> Result<PreparedInputs, InputError> {
    stage_with_budget(
        plane,
        None,
        root,
        plan,
        resolved,
        cap,
        native_input_cap.map_or(StageBudget::Unbounded, StageBudget::Native),
    )
    .await
}

enum StageBudget {
    Unbounded,
    Native(u64),
    Compare(u64),
    Followup(FollowupDisk),
}

async fn stage_with_budget(
    plane: &WorkerDataPlane,
    cache: Option<&BinaryCache>,
    root: &Path,
    plan: &BuildPlan<'_>,
    resolved: &ResolveInputsResponse,
    cap: &watch::Receiver<CapabilityToken>,
    budget: StageBudget,
) -> Result<PreparedInputs, InputError> {
    let sources = Source::check_manifest(plan, &resolved.sources)?;
    let pesign_rpms = plan
        .mode
        .is_followup()
        .then(|| pesign::check_sources(&resolved.sources))
        .transpose()
        .map_err(InputError::Recipe)?;
    let binaries = binaries(plan, resolved)?;
    let (capture_native, native_staged_bytes) = match budget {
        StageBudget::Unbounded => (false, 0),
        StageBudget::Native(limit) | StageBudget::Compare(limit) => {
            // Cache materialization can copy across filesystems or retain an
            // unlinked inode. Charge the full staged size before downloading.
            let sizes = resolved
                .sources
                .iter()
                .map(|input| input.size)
                .chain(resolved.binaries.iter().map(|input| input.size));
            match sum_staged(sizes, 4096).filter(|&size| size <= limit) {
                Some(size) => (true, size),
                None if matches!(budget, StageBudget::Compare(_)) => (false, 0),
                None => {
                    return Err(InputError::Manifest(
                        "native input staging exceeds its budget",
                    ));
                }
            }
        }
        StageBudget::Followup(ref limits) => {
            let slot = DiskSpace::inspect(root)?;
            let cache = cache
                .filter(|_| !binaries.is_empty())
                .map(|cache| DiskSpace::inspect(cache.directory()))
                .transpose()?;
            limits.check(slot, cache, resolved)?;
            (false, 0)
        }
    };
    let root = if root.is_absolute() {
        Cow::Borrowed(root)
    } else {
        Cow::Owned(tokio::fs::canonicalize(root).await?)
    };
    let stage = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(root.as_ref())?;
    let staged_sources = stage.path().join(SOURCES);
    let staged_packages = stage.path().join(PACKAGES);
    fs::create_dir(&staged_sources)?;
    fs::create_dir(&staged_packages)?;

    let mut prepared_sources = Vec::new();
    for source in sources {
        let path = staged_sources.join(&source.record.name);
        let outcome = plane.download(&source.input, cap, &path).await?;
        metrics::counter!("obsr_worker_download_bytes_total").increment(outcome.size);
        verify_source(&path, &source.record.md5).await?;
        if capture_native {
            prepared_sources.push(PreparedSource {
                name: source.record.name.clone(),
                md5: source.record.md5.clone(),
                path: root.join(SOURCES).join(&source.record.name),
                size: outcome.size,
                sha256: outcome.sha256,
            });
        }
    }

    let mut inputs = PreparedInputs {
        recipe: RecipeFeatures::default(),
        project_certificate: None,
        project_public_key: None,
        packages: BTreeMap::new(),
        dependencies: Vec::with_capacity(binaries.len()),
        sources: prepared_sources,
        package_pins: BTreeMap::new(),
        native_staged_bytes,
        pesign_rpms,
    };
    let packages = root.join(PACKAGES);
    for (index, binary) in binaries {
        let ResolvedBinary {
            file,
            mut dependency,
            record,
        } = binary;
        // Different dependencies can have the same package basename. Preserve
        // the basename and its format suffix without letting one replace the other.
        let index_path = index.to_string();
        let staged = staged_packages.join(&index_path);
        fs::create_dir(&staged)?;
        let path = staged.join(file.filename());
        if let Some(cache) = cache {
            cache.materialize(plane, cap, &file, &path).await?;
        } else {
            let outcome = plane
                .download(&InputFile::try_from(record)?, cap, &path)
                .await?;
            metrics::counter!("obsr_worker_download_bytes_total").increment(outcome.size);
        }
        if capture_native {
            if matches!(budget, StageBudget::Native(_)) {
                dependency.srcmd5 = plan.info.build_dependencies[index].srcmd5.clone();
            }
            inputs
                .package_pins
                .insert(file.name().to_owned(), (record.size, record.sha256.clone()));
        }
        inputs.packages.insert(
            file.name().to_owned(),
            packages.join(index_path).join(file.filename()),
        );
        inputs.dependencies.push(dependency);
    }

    fs::rename(staged_sources, root.join(SOURCES))?;
    fs::rename(staged_packages, packages)?;
    Ok(inputs)
}

struct DiskSpace {
    device: u64,
    available: u64,
    block: u64,
}

impl DiskSpace {
    fn inspect(path: &Path) -> io::Result<Self> {
        let stat = statvfs(path).map_err(io::Error::from)?;
        let available = stat
            .f_bavail
            .checked_mul(stat.f_frsize)
            .ok_or_else(|| io::Error::other("available disk space overflows"))?;
        Ok(Self {
            device: fs::metadata(path)?.dev(),
            available,
            block: stat.f_frsize.max(4096),
        })
    }
}

struct FollowupDisk {
    guest_disk: u64,
    swap: u64,
    log: u64,
}

impl FollowupDisk {
    fn check(
        &self,
        slot: DiskSpace,
        cache: Option<DiskSpace>,
        resolved: &ResolveInputsResponse,
    ) -> Result<(), InputError> {
        let (slot_bytes, cache_bytes) = self
            .requirements(&slot, cache.as_ref(), resolved)
            .ok_or(InputError::Manifest(FOLLOWUP_DISK_OVERFLOW))?;
        match cache {
            Some(cache) if slot.device == cache.device => {
                let combined = slot_bytes
                    .checked_add(cache_bytes)
                    .ok_or(InputError::Manifest(FOLLOWUP_DISK_OVERFLOW))?;
                require_disk_space(combined, slot.available.min(cache.available))?;
            }
            Some(cache) => {
                require_disk_space(slot_bytes, slot.available)?;
                require_disk_space(cache_bytes, cache.available)?;
            }
            None => require_disk_space(slot_bytes, slot.available)?,
        }
        Ok(())
    }

    fn requirements(
        &self,
        slot: &DiskSpace,
        cache: Option<&DiskSpace>,
        resolved: &ResolveInputsResponse,
    ) -> Option<(u64, u64)> {
        let block = slot.block;
        let mut source_bytes = 0_u64;
        let mut rpm_bytes = 0_u64;
        for source in &resolved.sources {
            let bytes = staged_bytes(source.size, block)?;
            source_bytes = source_bytes.checked_add(bytes)?;
            if source.name.ends_with(".rpm") {
                rpm_bytes = rpm_bytes.checked_add(bytes)?;
            }
        }
        let binary_bytes = sum_staged(resolved.binaries.iter().map(|binary| binary.size), block)?;
        let cache_bytes = if let Some(cache) = cache {
            // Even on a shared filesystem, count a cache write and a staged
            // copy: linking is optional and build scripts can isolate packages.
            sum_staged(
                resolved.binaries.iter().map(|binary| binary.size),
                cache.block,
            )?
        } else {
            0
        };
        // KVM returns results through the swap image and extracts them on the
        // host. Leave room for either its full contents or growth on repack.
        let result_bytes = self.swap.max(rpm_bytes.checked_mul(2)?);
        let slot_bytes = self
            .guest_disk
            .checked_add(self.swap)?
            .checked_add(result_bytes)?
            .checked_add(self.log.checked_next_multiple_of(block)?)?
            .checked_add(block.checked_mul(8)?)? // staging directories and build metadata
            .checked_add(source_bytes)?
            .checked_add(binary_bytes)?;
        Some((slot_bytes, cache_bytes))
    }
}

fn staged_bytes(size: u64, block: u64) -> Option<u64> {
    // Charge one extra block for staging metadata, even for an empty file.
    size.checked_next_multiple_of(block)?.checked_add(block)
}

fn sum_staged(mut sizes: impl Iterator<Item = u64>, block: u64) -> Option<u64> {
    sizes.try_fold(0_u64, |total, size| {
        total.checked_add(staged_bytes(size, block)?)
    })
}

fn require_disk_space(required: u64, available: u64) -> Result<(), InputError> {
    if required > available {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            "insufficient disk space for pesign follow-up",
        )
        .into());
    }
    Ok(())
}

/// Verified inputs and their publishable dependency provenance in build order.
pub(crate) struct PreparedInputs {
    pub(crate) recipe: RecipeFeatures,
    pub(crate) project_certificate: Option<ProjectCertificate>,
    pub(crate) project_public_key: Option<ProjectPublicKey>,
    pub(crate) packages: BTreeMap<String, PathBuf>,
    pub(crate) dependencies: Vec<BuildDependency>,
    pub(crate) sources: Vec<PreparedSource>,
    pub(crate) package_pins: BTreeMap<String, (u64, String)>,
    pub(crate) native_staged_bytes: u64,
    pub(crate) pesign_rpms: Option<BTreeSet<String>>,
}

pub(crate) struct PreparedSource {
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) md5: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
}

/// Validates resolution against buildinfo and recovers dependency provenance in build order.
pub(crate) fn provenance(
    plan: &BuildPlan<'_>,
    resolved: &ResolveInputsResponse,
) -> Result<Vec<BuildDependency>, InputError> {
    Source::check_manifest(plan, &resolved.sources)?;
    Ok(binaries(plan, resolved)?
        .into_iter()
        .map(|(_, binary)| binary.dependency)
        .collect())
}

async fn inspect_recipe(path: &Path) -> Result<RecipeFeatures, InputError> {
    let file = tokio::fs::File::open(path).await?;
    let length = file.metadata().await?.len();
    let too_large = || InputError::Recipe(RecipeError("build recipe exceeds 16 MiB"));
    if length > MAX_RECIPE_BYTES {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_RECIPE_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_RECIPE_BYTES {
        return Err(too_large());
    }
    RecipeFeatures::inspect(&bytes).map_err(InputError::Recipe)
}

/// Gives archives that obs-build exposes their own inodes before it can link them into the build.
pub(crate) async fn isolate_packages(packages: &BTreeMap<String, PathBuf>) -> io::Result<()> {
    if packages.is_empty() {
        return Ok(());
    }
    let paths: Vec<_> = packages.values().cloned().collect();
    disk(move || {
        for path in paths {
            detach_artifact(&path)?;
        }
        Ok(())
    })
    .await
}

async fn verify_source(path: &Path, expected: &str) -> Result<(), InputError> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut digest = Md5::new();
    let mut buf = [0; 64 * 1024];
    loop {
        // Yield between reads so cancelling preparation doesn't leave a
        // blocking task hashing the rest of a large RPM or archive.
        let read = file.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        digest.update(&buf[..read]);
    }
    if digest_eq(&digest.finalize(), expected) {
        Ok(())
    } else {
        Err(InputError::Manifest(
            "source file MD5 differs from the input manifest",
        ))
    }
}

struct Source<'a> {
    record: &'a SourceInput,
    input: InputFile,
}

impl<'a> Source<'a> {
    fn check_manifest(
        plan: &BuildPlan<'_>,
        sources: &'a [SourceInput],
    ) -> Result<Vec<Self>, InputError> {
        let mut inputs = Vec::with_capacity(sources.len());
        for record in sources {
            check_filename(&record.name)?;
            obsr_model::types::Md5::try_from(record.md5.as_str())
                .map_err(|_| InputError::Manifest("invalid source file MD5"))?;
            inputs.push(Self {
                record,
                input: InputFile::try_from(record)?,
            });
        }
        inputs.sort_unstable_by_key(|source| source.record.name.as_str());
        if inputs
            .windows(2)
            .any(|pair| pair[0].record.name == pair[1].record.name)
        {
            return Err(InputError::Manifest("duplicate source filename"));
        }
        let info = plan.info;
        let recipe = plan.name;
        if inputs
            .binary_search_by(|source| source.record.name.as_str().cmp(recipe))
            .is_err()
        {
            return Err(InputError::Manifest(
                "build recipe is missing from the source manifest",
            ));
        }
        if recipe.ends_with("debian.control")
            && !inputs
                .iter()
                .any(|source| source.record.name.ends_with(".obscpio") && source.record.size != 0)
        {
            // Only obs-build, inside the build root, expands the source tree.
            return Err(InputError::Manifest(
                "debian.control requires a nonempty .obscpio source archive",
            ));
        }
        let mut revision = Md5::new();
        for source in &inputs {
            // Upstream bs_worker getsources: bytewise filename order, and
            // exactly two spaces between the hex digest and filename.
            revision.update(source.record.md5.as_bytes());
            revision.update(b"  ");
            revision.update(source.record.name.as_bytes());
            revision.update(b"\n");
        }
        let expected = if plan.mode.is_followup() {
            info.verifymd5.as_ref().ok_or(InputError::Manifest(
                "pesign follow-up lacks a source verification checksum",
            ))?
        } else {
            info.verifymd5
                .as_ref()
                .or(info.srcmd5.as_ref())
                .ok_or(InputError::Manifest(
                    "buildinfo lacks a source verification checksum",
                ))?
        };
        if !digest_eq(&revision.finalize(), expected.as_str()) {
            return Err(InputError::Manifest(
                "source verification checksum differs from buildinfo",
            ));
        }
        Ok(inputs)
    }
}

struct ResolvedBinary<'a> {
    file: BinaryFile<'a>,
    dependency: BuildDependency,
    record: &'a BinaryInput,
}

fn binaries<'a>(
    plan: &BuildPlan<'_>,
    resolved: &'a ResolveInputsResponse,
) -> Result<Vec<(usize, ResolvedBinary<'a>)>, InputError> {
    let info = plan.info;
    let mut expected = HashMap::with_capacity(info.build_dependencies.len());
    for (index, dependency) in info.build_dependencies.iter().enumerate() {
        if dependency
            .repoarch
            .as_ref()
            .is_some_and(|arch| arch.as_str() == "src")
        {
            return Err(InputError::Manifest(
                "extra source dependencies are not supported",
            ));
        }
        let name = dependency
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or(InputError::Manifest("build dependency lacks a name"))?;
        if expected.insert(name, (index, dependency)).is_some() {
            return Err(InputError::Manifest("duplicate build dependency name"));
        }
    }
    let mut binaries = Vec::with_capacity(resolved.binaries.len());
    for binary in &resolved.binaries {
        let (index, dep) = expected
            .remove(binary.name.as_str())
            .ok_or(InputError::Manifest(
                "unexpected or duplicate resolved binary",
            ))?;
        let checksum = dep
            .hdrmd5
            .as_ref()
            .ok_or(InputError::Manifest("build dependency lacks a header MD5"))?;
        if binary.hdrmd5 != checksum.as_str() {
            return Err(InputError::Manifest(
                "resolved binary header MD5 differs from buildinfo",
            ));
        }
        check_binary_pins(binary, dep, plan)?;
        check_filename(&binary.filename)?;
        if !matches_binary_suffix(plan.dependencies, &binary.filename) {
            return Err(InputError::Manifest(
                "resolved binary filename has the wrong package format",
            ));
        }
        if binary.size == 0 {
            return Err(InputError::Manifest("resolved binary is empty"));
        }
        binaries.push((
            index,
            ResolvedBinary {
                file: BinaryFile::try_from(binary)?,
                dependency: dependency_provenance(dep, binary)?,
                record: binary,
            },
        ));
    }
    if !expected.is_empty() {
        return Err(InputError::Manifest(
            "resolved inputs are missing a build dependency",
        ));
    }
    binaries.sort_unstable_by_key(|(index, _)| *index);
    Ok(binaries)
}

fn dependency_provenance(
    dep: &BuildDependency,
    binary: &BinaryInput,
) -> Result<BuildDependency, InputError> {
    let invalid = |_| InputError::Manifest("invalid resolved binary provenance");
    let mut published = BuildDependency::default();
    published.name = dep.name.clone();
    published.preinstall = dep.preinstall;
    published.vminstall = dep.vminstall;
    published.cbpreinstall = dep.cbpreinstall;
    published.cbinstall = dep.cbinstall;
    published.runscripts = dep.runscripts;
    published.notmeta = dep.notmeta;
    published.noinstall = dep.noinstall;
    published.installonly = dep.installonly;
    published.sysroot = dep.sysroot;
    published.epoch = dep.epoch.clone();
    published.version = dep.version.clone();
    published.release = dep.release.clone();
    published.arch = dep.arch.clone();
    published.hdrmd5 = dep.hdrmd5.clone();
    published.project = Some(binary.project.parse().map_err(invalid)?);
    published.repository = Some(binary.repository.parse().map_err(invalid)?);
    published.repoarch = Some(binary.arch.parse().map_err(invalid)?);
    published.binary = Some(binary.filename.parse().map_err(invalid)?);
    published.package = match binary.package.parse().map_err(invalid)? {
        Producer::Package(package) => Some(package),
        Producer::Volatile => None,
    };
    Ok(published)
}

fn check_binary_pins(
    binary: &BinaryInput,
    dep: &BuildDependency,
    plan: &BuildPlan<'_>,
) -> Result<(), InputError> {
    let info = plan.info;
    // The gateway reports the repository architecture, not the package
    // header's architecture (which may be all/noarch/any).
    let repoarch = dep.repoarch.as_ref().or(info.arch.as_ref());
    // The scheduler preserves the RPM source name for remote targets.
    // Only local RPM jobs pin the OBS producer returned by ResolveInputs.
    let remote_rpm = plan.dependencies == RecipeType::Spec
        && (dep
            .project
            .as_ref()
            .zip(info.project.as_ref())
            .is_some_and(|(a, b)| a != b)
            || dep
                .repository
                .as_ref()
                .zip(info.repository.as_ref())
                .is_some_and(|(a, b)| a != b)
            || repoarch != info.arch.as_ref());
    let pins = [
        (
            dep.project.as_ref().map(AsRef::as_ref),
            binary.project.as_str(),
            "resolved binary project differs from buildinfo",
        ),
        (
            dep.repository.as_ref().map(AsRef::as_ref),
            binary.repository.as_str(),
            "resolved binary repository differs from buildinfo",
        ),
        (
            repoarch.map(AsRef::as_ref),
            binary.arch.as_str(),
            "resolved binary repository architecture differs from buildinfo",
        ),
        (
            dep.package
                .as_ref()
                .filter(|_| !remote_rpm)
                .map(AsRef::as_ref),
            binary.package.as_str(),
            "resolved binary producer differs from buildinfo",
        ),
        (
            dep.binary.as_ref().map(FileName::as_str),
            binary.filename.as_str(),
            "resolved binary filename differs from buildinfo",
        ),
    ];
    for (pin, actual, error) in pins {
        if pin.is_some_and(|pin| pin != actual) {
            return Err(InputError::Manifest(error));
        }
    }
    Ok(())
}

/// Checks that a build dependency is an installable binary in the selected format.
pub(crate) fn matches_binary_suffix(recipe: RecipeType, filename: &str) -> bool {
    match recipe {
        RecipeType::Spec => {
            filename.ends_with(".rpm")
                && ![".src.rpm", ".nosrc.rpm", ".patch.rpm"]
                    .into_iter()
                    .any(|suffix| filename.ends_with(suffix))
        }
        RecipeType::Dsc => filename.ends_with(".deb"),
        RecipeType::Arch => obsr_builder::core::is_arch_binary(filename),
        RecipeType::Apk => filename.ends_with(".apk"),
        _ => false,
    }
}

fn check_filename(name: &str) -> Result<(), DataPlaneError> {
    if name.len() > 255 {
        return Err(DataPlaneError::InvalidName);
    }
    FileName::try_from(name)
        .map(drop)
        .map_err(|_| DataPlaneError::InvalidName)
}

#[cfg(test)]
mod tests {
    use obsr_model::xml::BuildInfo;
    use obsr_storage_client::worker::{TrustedOrigins, WorkerDataPlane};

    use super::*;
    use crate::{cache::BinaryCache, config::Cache};

    const APK_CONFIG: &str = "Type: apk\nBinarytype: apk\nRepotype: apk\nSupport: abuild";
    const ALPHA_MD5: &str = "2c1743a391305fbf367df8e4f069f9f9";
    const OMEGA_MD5: &str = "c6d6bd7ebf806f43c76acc3681703b81";
    const SOURCE_LIST_MD5: &str = "2627ed8fae70e0381083903ae7c2256b";
    const UNSORTED_MD5: &str = "7b3634fd387db2e47e865041a4a9098b";
    const ALPHA_SHA256: &str = "8ed3f6ad685b959ead7022518e1af76cd816f8e8ec7ccdda1ed4018e8f2223f8";
    const OMEGA_SHA256: &str = "304b4a90a76a1cbe4c112e074b30e75181f54df43d60f883597457844293b341";

    fn source_info(name: &str) -> BuildInfo {
        let mut info = BuildInfo::default();
        info.arch = Some("x86_64".parse().unwrap());
        info.config = Some(String::new());
        info.file = Some(name.to_owned());
        info
    }

    fn plan(info: &BuildInfo) -> BuildPlan<'_> {
        BuildPlan::new(info).expect("valid build plan")
    }

    fn source(name: &str, md5: &str, sha256: &str) -> SourceInput {
        SourceInput {
            name: name.to_owned(),
            md5: md5.to_owned(),
            sha256: sha256.to_owned(),
            size: 5,
            url: "https://storage.example/opaque".to_owned(),
        }
    }

    #[test]
    fn verifies_the_upstream_source_list_in_filename_order() {
        let mut info = source_info("a.spec");
        info.srcmd5 = Some(SOURCE_LIST_MD5.try_into().expect("valid source revision"));
        let entries = [
            source("z.tar", OMEGA_MD5, OMEGA_SHA256),
            source("a.spec", ALPHA_MD5, ALPHA_SHA256),
        ];
        assert!(
            Source::check_manifest(&plan(&info), &entries).is_ok(),
            "falls back to srcmd5"
        );
        info.verifymd5 = Some(
            UNSORTED_MD5
                .try_into()
                .expect("valid but incorrect checksum"),
        );
        assert!(
            matches!(
                Source::check_manifest(&plan(&info), &entries),
                Err(InputError::Manifest(_))
            ),
            "verifymd5, when present, takes precedence and must describe the sorted list"
        );

        let mut repeated = entries.clone();
        repeated[0].name = repeated[1].name.clone();
        assert!(matches!(
            Source::check_manifest(&plan(&info), &repeated),
            Err(InputError::Manifest("duplicate source filename"))
        ));
        let mut escaped = entries;
        escaped[0].name = "../escape".to_owned();
        assert!(matches!(
            Source::check_manifest(&plan(&info), &escaped),
            Err(InputError::Storage(DataPlaneError::InvalidName))
        ));
    }

    #[test]
    fn followup_requires_a_new_sorted_verification_digest_and_source_sha256() {
        fn followup_plan(info: &BuildInfo) -> BuildPlan<'_> {
            let mut plan = plan(info);
            plan.mode = pesign::Mode::Followup;
            plan
        }

        let mut info = source_info(pesign::RECIPE);
        let mut entries = [
            source("z.tar", OMEGA_MD5, OMEGA_SHA256),
            source(pesign::RECIPE, ALPHA_MD5, ALPHA_SHA256),
        ];
        let sorted = format!("{ALPHA_MD5}  {}\n{OMEGA_MD5}  z.tar\n", pesign::RECIPE);
        let digest = hex::encode(Md5::digest(sorted));

        info.srcmd5 = Some(digest.parse().expect("source revision"));
        assert!(matches!(
            Source::check_manifest(&followup_plan(&info), &entries),
            Err(InputError::Manifest(
                "pesign follow-up lacks a source verification checksum"
            ))
        ));
        let unsorted = format!("{OMEGA_MD5}  z.tar\n{ALPHA_MD5}  {}\n", pesign::RECIPE);
        info.verifymd5 = Some(
            hex::encode(Md5::digest(unsorted))
                .parse()
                .expect("valid but incorrect checksum"),
        );
        assert!(matches!(
            Source::check_manifest(&followup_plan(&info), &entries),
            Err(InputError::Manifest(
                "source verification checksum differs from buildinfo"
            ))
        ));
        info.srcmd5 = Some(ALPHA_MD5.parse().expect("original source revision"));
        info.verifymd5 = Some(digest.parse().expect("follow-up source digest"));
        assert!(Source::check_manifest(&followup_plan(&info), &entries).is_ok());

        entries[0].sha256 = OMEGA_MD5.to_owned();
        assert!(matches!(
            Source::check_manifest(&followup_plan(&info), &entries),
            Err(InputError::Storage(DataPlaneError::Protocol))
        ));
    }

    #[tokio::test]
    async fn followup_rejects_a_certificate_source_before_beginning_downloads() {
        let root = tempfile::tempdir().expect("slot root");
        let plane = WorkerDataPlane::builder(
            TrustedOrigins::new(["https://trusted.example"]).expect("trusted origin"),
        )
        .build()
        .expect("fixture URLs are rejected if followed");
        let (_, cap) = watch::channel(
            CapabilityToken::try_from("obsrcap.v1.test-token".to_owned()).expect("capability"),
        );
        let mut info = source_info(pesign::RECIPE);
        let listing = format!(
            "{ALPHA_MD5}  _projectcert.crt\n{OMEGA_MD5}  {}\n",
            pesign::RECIPE
        );
        info.verifymd5 = Some(hex::encode(Md5::digest(listing)).parse().expect("digest"));
        let mut plan = plan(&info);
        plan.mode = pesign::Mode::Followup;
        let manifest = ResolveInputsResponse {
            sources: vec![
                source("_projectcert.crt", ALPHA_MD5, ALPHA_SHA256),
                source(pesign::RECIPE, OMEGA_MD5, OMEGA_SHA256),
            ],
            ..Default::default()
        };
        let result = stage_with_budget(
            &plane,
            None,
            root.path(),
            &plan,
            &manifest,
            &cap,
            StageBudget::Followup(FollowupDisk {
                guest_disk: MIB,
                swap: MIB,
                log: MIB,
            }),
        )
        .await;
        assert!(matches!(
            result,
            Err(InputError::Recipe(error))
                if error.to_string() == "source file collides with _projectcert.crt"
        ));
        assert_eq!(fs::read_dir(root.path()).expect("slot entries").count(), 0);
    }

    #[test]
    fn followup_checks_combined_or_separate_disk_budgets_at_the_space_boundary() {
        const BLOCK: u64 = 4096;
        let budget = FollowupDisk {
            guest_disk: 10 * BLOCK,
            swap: 4 * BLOCK,
            log: BLOCK + 1,
        };
        let rpm = SourceInput {
            name: "kernel-default.x86_64.rpm".to_owned(),
            size: BLOCK + 1,
            ..Default::default()
        };
        let manifest = ResolveInputsResponse {
            sources: vec![
                rpm,
                SourceInput {
                    name: "pesign-repackage.spec".to_owned(),
                    size: 1,
                    ..Default::default()
                },
            ],
            binaries: vec![BinaryInput {
                size: BLOCK + 1,
                ..Default::default()
            }],
        };
        let space = |device, available| DiskSpace {
            device,
            available,
            block: BLOCK,
        };
        // Slot: 10 guest + 4 swap + 6 results + 2 log + 8 metadata
        //       + 5 staged sources + 3 staged binaries.
        let slot_bytes = 38 * BLOCK;
        let cache_bytes = 3 * BLOCK;
        let shared_bytes = slot_bytes + cache_bytes;
        budget
            .check(
                space(1, shared_bytes),
                Some(space(1, shared_bytes)),
                &manifest,
            )
            .expect("shared filesystem fits both copies exactly");
        budget
            .check(space(1, slot_bytes), Some(space(2, cache_bytes)), &manifest)
            .expect("separate filesystems each fit their copy exactly");
        for (slot, cache) in [
            (space(1, shared_bytes - 1), space(1, shared_bytes - 1)),
            (space(1, slot_bytes - 1), space(2, cache_bytes)),
            (space(1, slot_bytes), space(2, cache_bytes - 1)),
        ] {
            let error = budget
                .check(slot, Some(cache), &manifest)
                .expect_err("one byte short on either relevant filesystem");
            assert!(matches!(
                &error,
                InputError::Storage(DataPlaneError::Io(error))
                    if error.kind() == io::ErrorKind::StorageFull
            ));
            assert_eq!(error.outcome(), Some(JobOutcome::Badhost));
        }

        let mut oversized = manifest;
        oversized.sources[0].size = u64::MAX;
        assert!(matches!(
            budget.check(space(1, u64::MAX), None, &oversized),
            Err(InputError::Manifest(FOLLOWUP_DISK_OVERFLOW))
        ));
    }

    #[test]
    fn rejects_a_source_revision_that_does_not_contain_its_build_recipe() {
        let mut info = source_info("");
        info.verifymd5 = Some(SOURCE_LIST_MD5.try_into().expect("valid source list"));
        info.specfile = Some("a.spec".to_owned());
        let entries = [
            source("z.tar", OMEGA_MD5, OMEGA_SHA256),
            source("a.spec", ALPHA_MD5, ALPHA_SHA256),
        ];
        assert!(Source::check_manifest(&plan(&info), &entries).is_ok());
        info.file = Some("missing.spec".to_owned());
        assert!(matches!(
            Source::check_manifest(&plan(&info), &entries),
            Err(InputError::Manifest(
                "build recipe is missing from the source manifest"
            ))
        ));
    }

    #[test]
    fn debian_control_requires_an_archive_for_the_source_tree() {
        let mut info = source_info("_service:gen:debian.control");
        let control = source("_service:gen:debian.control", ALPHA_MD5, ALPHA_SHA256);
        let archive = source("source.obscpio", OMEGA_MD5, OMEGA_SHA256);
        let listing = format!(
            "{}  {}\n{}  {}\n",
            control.md5, control.name, archive.md5, archive.name
        );
        let digest = u128::from_be_bytes(Md5::digest(listing).into());
        info.verifymd5 = Some(format!("{digest:032x}").try_into().unwrap());
        assert!(matches!(
            Source::check_manifest(&plan(&info), std::slice::from_ref(&control)),
            Err(InputError::Manifest(
                "debian.control requires a nonempty .obscpio source archive"
            ))
        ));
        assert!(Source::check_manifest(&plan(&info), &[control, archive]).is_ok());
    }

    #[test]
    fn verifies_apk_service_sources_under_their_original_names() {
        let mut info = source_info("_service:tar_scm:APKBUILD");
        info.config = Some(APK_CONFIG.into());
        let entries = [
            source("_service:tar_scm:demo-1.2.tar.gz", OMEGA_MD5, OMEGA_SHA256),
            source("_service:tar_scm:APKBUILD", ALPHA_MD5, ALPHA_SHA256),
        ];
        let listing = format!(
            "{}  _service:tar_scm:APKBUILD\n{}  _service:tar_scm:demo-1.2.tar.gz\n",
            ALPHA_MD5, OMEGA_MD5
        );
        let digest = u128::from_be_bytes(Md5::digest(listing).into());
        info.verifymd5 = Some(format!("{digest:032x}").try_into().unwrap());
        let plan = plan(&info);
        assert!(Source::check_manifest(&plan, &entries).is_ok());
        let [archive, mut recipe] = entries;
        recipe.name = "APKBUILD".into();
        assert!(matches!(
            Source::check_manifest(&plan, &[archive, recipe]),
            Err(InputError::Manifest(
                "build recipe is missing from the source manifest"
            ))
        ));
    }

    #[tokio::test]
    async fn source_md5_is_checked_against_the_actual_bytes() {
        let directory = tempfile::tempdir().expect("source staging directory");
        let downloaded = directory.path().join("a.spec");
        fs::write(&downloaded, b"alpha").expect("source bytes");
        verify_source(&downloaded, ALPHA_MD5)
            .await
            .expect("correct MD5");
        let error = verify_source(&downloaded, OMEGA_MD5)
            .await
            .expect_err("wrong MD5");
        assert_eq!(error.outcome(), Some(JobOutcome::Failed));
    }

    fn binary_fixture(recipe: &str, config: &str, filename: &str) -> (BuildInfo, BinaryInput) {
        let mut info = source_info(recipe);
        info.config = Some(config.to_owned());
        let mut dependency = BuildDependency::default();
        dependency.name = Some("example".to_owned());
        dependency.hdrmd5 = Some(ALPHA_MD5.try_into().expect("pinned header digest"));
        info.build_dependencies.push(dependency);
        let resolved = BinaryInput {
            project: "Base".to_owned(),
            repository: "standard".to_owned(),
            arch: "x86_64".to_owned(),
            package: "example-source".to_owned(),
            name: "example".to_owned(),
            filename: filename.to_owned(),
            hdrmd5: ALPHA_MD5.to_owned(),
            sha256: ALPHA_SHA256.to_owned(),
            size: 5,
            url: "https://storage.example/opaque".to_owned(),
        };
        (info, resolved)
    }

    #[test]
    fn publishes_dependency_provenance_in_build_order_for_repository_uploads() {
        let (mut info, first) = binary_fixture("demo.spec", "Type: spec", "example.rpm");
        info.build_dependencies[0].preinstall = Some(true);
        let mut second_dep = info.build_dependencies[0].clone();
        second_dep.name = Some("second".to_owned());
        second_dep.preinstall = None;
        info.build_dependencies.push(second_dep);
        let manifest = ResolveInputsResponse {
            sources: Vec::new(),
            binaries: vec![
                BinaryInput {
                    package: Producer::VOLATILE.to_owned(),
                    name: "second".to_owned(),
                    filename: "second.rpm".to_owned(),
                    ..first.clone()
                },
                first,
            ],
        };
        let actual = binaries(&plan(&info), &manifest).expect("valid resolved inputs");
        let (_, first) = &actual[0];
        let (_, second) = &actual[1];
        assert_eq!(first.dependency.name.as_deref(), Some("example"));
        assert_eq!(first.dependency.preinstall, Some(true));
        assert_eq!(second.dependency.name.as_deref(), Some("second"));
        assert_eq!(second.dependency.package, None);
        assert_eq!(
            second.dependency.project.as_ref().map(|p| p.as_str()),
            Some("Base")
        );
        assert_eq!(
            second.dependency.hdrmd5.as_ref().map(|md5| md5.as_str()),
            Some(ALPHA_MD5)
        );
    }

    #[test]
    fn matches_binary_names_and_header_digests_one_to_one() {
        let (info, resolved) = binary_fixture("example.spec", "Type: spec", "example.rpm");
        let mut manifest = ResolveInputsResponse {
            sources: Vec::new(),
            binaries: vec![resolved.clone()],
        };
        let plan = plan(&info);
        assert!(binaries(&plan, &manifest).is_ok());
        manifest.binaries[0].hdrmd5 = OMEGA_MD5.to_owned();
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Manifest(
                "resolved binary header MD5 differs from buildinfo"
            ))
        ));
        manifest.binaries = vec![resolved.clone(), resolved];
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Manifest(
                "unexpected or duplicate resolved binary"
            ))
        ));
        manifest.binaries.clear();
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Manifest(
                "resolved inputs are missing a build dependency"
            ))
        ));
    }

    #[test]
    fn rpm_source_name_is_not_a_remote_producer_pin() {
        let (mut info, mut resolved) = binary_fixture("demo.spec", "Type: spec", "toolchain.rpm");
        info.project = Some("Test".parse().unwrap());
        info.repository = Some("standard".parse().unwrap());
        let dep = &mut info.build_dependencies[0];
        dep.project = info.project.clone();
        dep.repository = info.repository.clone();
        dep.package = Some("toolchain".parse().unwrap());
        dep.binary = Some("toolchain.rpm".parse().unwrap());
        resolved.project = "Test".into();
        resolved.repository = "standard".into();
        resolved.package = "toolchain:bootstrap".into();
        let mut manifest = ResolveInputsResponse {
            binaries: vec![resolved],
            ..Default::default()
        };
        assert!(matches!(
            binaries(&plan(&info), &manifest),
            Err(InputError::Manifest(
                "resolved binary producer differs from buildinfo"
            ))
        ));
        for (project, repository, arch) in [
            ("Base", "standard", "x86_64"),
            ("Test", "bootstrap", "x86_64"),
            ("Test", "standard", "aarch64"),
        ] {
            let dep = &mut info.build_dependencies[0];
            dep.project = Some(project.parse().unwrap());
            dep.repository = Some(repository.parse().unwrap());
            dep.repoarch = Some(arch.parse().unwrap());
            let binary = &mut manifest.binaries[0];
            binary.project = project.into();
            binary.repository = repository.into();
            binary.arch = arch.into();
            binary.hdrmd5 = ALPHA_MD5.into();
            assert!(binaries(&plan(&info), &manifest).is_ok());
            manifest.binaries[0].hdrmd5 = OMEGA_MD5.into();
            assert!(matches!(
                binaries(&plan(&info), &manifest),
                Err(InputError::Manifest(
                    "resolved binary header MD5 differs from buildinfo"
                ))
            ));
        }
    }

    #[test]
    fn matches_pinned_binary_location_not_package_header_architecture() {
        let (mut info, mut resolved) =
            binary_fixture("example.dsc", "Type: dsc", "example_1_all.deb");
        let dep = &mut info.build_dependencies[0];
        dep.project = Some("Base:Debian".parse().unwrap());
        dep.repository = Some("standard".parse().unwrap());
        dep.repoarch = Some("aarch64".parse().unwrap());
        dep.arch = Some("all".parse().unwrap());
        dep.package = Some("source:flavor".parse().unwrap());
        dep.binary = Some(resolved.filename.as_str().parse().unwrap());
        resolved.project = "Base:Debian".into();
        resolved.repository = "standard".into();
        resolved.arch = "aarch64".into();
        resolved.package = "source:flavor".into();

        let mut manifest = ResolveInputsResponse {
            sources: Vec::new(),
            binaries: vec![resolved.clone()],
        };
        let plan = plan(&info);
        assert!(binaries(&plan, &manifest).is_ok());

        type Field = fn(&mut BinaryInput) -> &mut String;
        let mismatches: [(Field, &str, &str); 5] = [
            (
                |binary| &mut binary.project,
                "Other",
                "resolved binary project differs from buildinfo",
            ),
            (
                |binary| &mut binary.repository,
                "other",
                "resolved binary repository differs from buildinfo",
            ),
            (
                |binary| &mut binary.arch,
                "all",
                "resolved binary repository architecture differs from buildinfo",
            ),
            (
                |binary| &mut binary.package,
                "source:other",
                "resolved binary producer differs from buildinfo",
            ),
            (
                |binary| &mut binary.filename,
                "replacement.deb",
                "resolved binary filename differs from buildinfo",
            ),
        ];
        for (field, replacement, error) in mismatches {
            manifest.binaries[0] = resolved.clone();
            *field(&mut manifest.binaries[0]) = replacement.into();
            assert!(matches!(
                binaries(&plan, &manifest),
                Err(InputError::Manifest(message)) if message == error
            ));
        }
    }

    #[test]
    fn apk_inputs_preserve_version_and_require_repository_arch_and_header_pin() {
        let (mut info, mut abuild) = binary_fixture("APKBUILD", APK_CONFIG, "abuild-3.15.0-r1.apk");
        info.arch = Some("i586".parse().unwrap());
        abuild.name = "abuild".into();
        abuild.package = "abuild".into();
        abuild.arch = "i586".into();
        let dep = &mut info.build_dependencies[0];
        dep.name = Some(abuild.name.clone());
        dep.version = Some("3.15.0".into());
        dep.release = Some("r1".into());
        dep.arch = Some("noarch".parse().unwrap());
        let mut busybox_dep = dep.clone();
        busybox_dep.name = Some("busybox".into());
        busybox_dep.arch = Some("x86".parse().unwrap());
        busybox_dep.preinstall = Some(true);
        busybox_dep.version = Some("1.37.0".into());
        busybox_dep.release = Some("r19".into());
        info.build_dependencies.insert(0, busybox_dep);

        let mut manifest = ResolveInputsResponse {
            binaries: vec![
                abuild.clone(),
                BinaryInput {
                    name: "busybox".into(),
                    package: "busybox".into(),
                    filename: "busybox-1.37.0-r19.apk".into(),
                    ..abuild
                },
            ],
            ..Default::default()
        };
        let plan = plan(&info);
        let actual = binaries(&plan, &manifest).expect("resolved APK inputs, including Support");
        let [(first_index, busybox), (second_index, abuild)] = actual.as_slice() else {
            panic!("expected both APK dependencies");
        };
        assert_eq!((*first_index, *second_index), (0, 1));
        for (binary, (name, version, release, arch)) in [busybox, abuild].into_iter().zip([
            ("busybox", "1.37.0", "r19", "x86"),
            ("abuild", "3.15.0", "r1", "noarch"),
        ]) {
            let dep = &binary.dependency;
            assert_eq!(dep.name.as_deref(), Some(name));
            assert_eq!(dep.version.as_deref(), Some(version));
            assert_eq!(dep.release.as_deref(), Some(release));
            assert_eq!(dep.arch.as_ref().map(|arch| arch.as_str()), Some(arch));
            assert_eq!(
                dep.repoarch.as_ref().map(|arch| arch.as_str()),
                Some("i586")
            );
            assert_eq!(dep.hdrmd5.as_ref().map(|pin| pin.as_str()), Some(ALPHA_MD5));
        }
        for header_arch in ["x86", "noarch"] {
            manifest.binaries[0].arch = header_arch.into();
            assert!(matches!(
                binaries(&plan, &manifest),
                Err(InputError::Manifest(
                    "resolved binary repository architecture differs from buildinfo"
                ))
            ));
        }
        manifest.binaries[0].arch = "i586".into();
        manifest.binaries[0].hdrmd5 = OMEGA_MD5.into();
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Manifest(
                "resolved binary header MD5 differs from buildinfo"
            ))
        ));
        manifest.binaries.remove(0);
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Manifest(
                "resolved inputs are missing a build dependency"
            ))
        ));
    }

    #[tokio::test]
    async fn apk_inputs_reuse_verified_cache_bytes_and_reject_a_corrupt_entry() {
        let dir = tempfile::tempdir().expect("cache and sibling slot directories");
        let cache_dir = dir.path().join("cache");
        for sha in [ALPHA_SHA256, OMEGA_SHA256] {
            let bucket = cache_dir.join(&sha[..2]);
            fs::create_dir_all(&bucket).expect("create cache shard");
            let path = bucket.join(sha);
            fs::write(&path, b"alpha").expect("seed bytes matching only the first key");
            fs::set_permissions(path, Permissions::from_mode(0o444)).expect("protect cache entry");
        }
        let cache = BinaryCache::open(&Cache {
            dir: cache_dir.clone(),
            size: 10,
        })
        .await
        .expect("open cache");
        let first = tempfile::tempdir_in(dir.path()).expect("first slot");
        let second = tempfile::tempdir_in(dir.path()).expect("second slot");
        let plane = WorkerDataPlane::builder(
            TrustedOrigins::new(["https://trusted.example"]).expect("trusted origin"),
        )
        .build()
        .expect("cache misses reject the fixture URL before networking");
        let (_, cap) = watch::channel(
            CapabilityToken::try_from("obsrcap.v1.test-token".to_owned()).expect("capability"),
        );
        let (info, resolved) = binary_fixture("APKBUILD", APK_CONFIG, "example-1.2-r0.apk");
        let plan = plan(&info);
        let mut manifest = ResolveInputsResponse {
            binaries: vec![resolved],
            ..Default::default()
        };
        let valid = binaries(&plan, &manifest).expect("valid APK input");
        let file = &valid[0].1.file;
        let first_dest = first.path().join(file.filename());
        let second_dest = second.path().join(file.filename());
        let (one, two) = tokio::join!(
            cache.materialize(&plane, &cap, file, &first_dest),
            cache.materialize(&plane, &cap, file, &second_dest),
        );
        one.expect("first slot reuses verified APK bytes");
        two.expect("second slot reuses verified APK bytes");
        for path in [first_dest, second_dest] {
            assert_eq!(fs::read(path).expect("materialized APK bytes"), b"alpha");
        }
        manifest.binaries[0].sha256 = OMEGA_SHA256.into();
        let corrupt = binaries(&plan, &manifest).expect("well-formed APK input");
        let dest = second.path().join("corrupt.apk");
        assert!(matches!(
            cache
                .materialize(&plane, &cap, &corrupt[0].1.file, &dest)
                .await,
            Err(DataPlaneError::UntrustedUrl)
        ));
        assert!(!dest.exists(), "the corrupt APK cannot reach the executor");
        let corrupt_cache_path = cache_dir.join(&OMEGA_SHA256[..2]).join(OMEGA_SHA256);
        assert!(!corrupt_cache_path.exists(), "evicted the corrupt entry");
    }

    #[test]
    fn validates_the_dependency_suffix_for_the_effective_recipe() {
        for (recipe, config, filenames, wrong) in [
            (
                "example.spec",
                "Type: spec",
                &["example.rpm"][..],
                "example.src.rpm",
            ),
            (
                "example.spec",
                "Type: spec\nBinaryType: deb\nBuildEngine: debbuild",
                &["example.deb"],
                "example.rpm",
            ),
            (
                "example.spec",
                "Type: spec\nBinaryType: deb\nBuildFlags: buildengine.spec:debbuild",
                &["example.deb"],
                "example.rpm",
            ),
            ("example.dsc", "Type: dsc", &["example.deb"], "example.rpm"),
            (
                "_service:gen:debian.control",
                "Type: dsc",
                &["example.deb"],
                "example.apk",
            ),
            (
                "_service:gen:PKGBUILD",
                "Type: arch",
                &[
                    "example.pkg.tar.gz",
                    "example.pkg.tar.xz",
                    "example.pkg.tar.zst",
                ],
                "example.pkg.tar.zst.sig",
            ),
            (
                "APKBUILD",
                APK_CONFIG,
                &["example-1.2.3-r0.apk", "example-dbg-1.2.3-r0.apk"],
                "example-1.2.3-r0.apk.sig",
            ),
        ] {
            let (info, resolved) = binary_fixture(recipe, config, wrong);
            let plan = plan(&info);
            let mut manifest = ResolveInputsResponse {
                sources: Vec::new(),
                binaries: vec![resolved],
            };
            assert!(matches!(
                binaries(&plan, &manifest),
                Err(InputError::Manifest(
                    "resolved binary filename has the wrong package format"
                ))
            ));
            for &filename in filenames {
                manifest.binaries[0].filename = filename.to_owned();
                assert!(binaries(&plan, &manifest).is_ok(), "{recipe}: {filename}");
            }
        }
    }

    #[test]
    fn rejects_binary_inputs_with_no_bytes_or_invalid_sha256() {
        let (info, mut resolved) = binary_fixture("PKGBUILD", "Type: arch", "example.pkg.tar.zst");
        let plan = plan(&info);
        resolved.size = 0;
        let mut manifest = ResolveInputsResponse {
            sources: Vec::new(),
            binaries: vec![resolved],
        };
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Manifest("resolved binary is empty"))
        ));
        manifest.binaries[0].size = 5;
        manifest.binaries[0].sha256 = ALPHA_MD5.to_owned();
        assert!(matches!(
            binaries(&plan, &manifest),
            Err(InputError::Storage(DataPlaneError::Protocol))
        ));
    }

    #[test]
    fn maps_data_plane_errors_to_lease_handling_or_job_outcomes() {
        use DataPlaneError as Error;
        for (error, outcome) in [
            (Error::Unauthorized, None),
            (Error::Conflict(ConflictKind::Fenced), None),
            (Error::Transport, Some(JobOutcome::Badhost)),
            (Error::Timeout, Some(JobOutcome::Badhost)),
            (Error::Unstable, Some(JobOutcome::Badhost)),
            (
                Error::Status {
                    status: reqwest::StatusCode::SERVICE_UNAVAILABLE,
                    retry_after: None,
                },
                Some(JobOutcome::Badhost),
            ),
            (
                Error::Status {
                    status: reqwest::StatusCode::BAD_REQUEST,
                    retry_after: None,
                },
                Some(JobOutcome::Failed),
            ),
            (Error::DigestMismatch, Some(JobOutcome::Badhost)),
            (
                Error::Io(io::ErrorKind::StorageFull.into()),
                Some(JobOutcome::Badhost),
            ),
            (Error::Configuration, Some(JobOutcome::Badhost)),
            (Error::UntrustedUrl, Some(JobOutcome::Badhost)),
            (Error::NotFound, Some(JobOutcome::Failed)),
            (Error::Forbidden, Some(JobOutcome::Failed)),
            (Error::TooLarge, Some(JobOutcome::Failed)),
            (Error::InvalidName, Some(JobOutcome::Failed)),
            (Error::Protocol, Some(JobOutcome::Failed)),
        ] {
            assert_eq!(classify(&error), outcome, "{error}");
        }
        assert!(InputError::from(Error::Unauthorized).unauthorized());
        assert!(!InputError::from(Error::Conflict(ConflictKind::Fenced)).unauthorized());
    }
}
