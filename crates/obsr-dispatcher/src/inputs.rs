//! Resolves the source tree and binary inputs for a worker attempt.

use std::collections::{BTreeSet, HashMap};

use obsr_buildrecipe::prjconf::{self, RepositoryFormat};
use obsr_db::build::binaries::{BinaryKind, BinaryRepository, PgBinaries};
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobState, DispatchInputs, JobLease, PgBuildJobs,
};
use obsr_db::build::resolve_target;
use obsr_db::build::scc::{SccError, ledger, roots, views};
use obsr_db::build::workers::WorkerHello;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{PgSources, SourceRepository, TreeEntry};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShard, StorageShardRepository};
use obsr_model::types::{
    Arch, ExecutionClass, FileName, Md5, PackageName, Producer, Prp, Prpa, Sha256,
};
use obsr_model::xml::{self, BuildInfo, buildinfo::BuildDependency};
use obsr_proto::recipe_check::{RecipeCheckFormat, supports_ordinary};
use obsr_proto::worker::v1::{BinaryInput, ResolveInputsResponse, SourceInput};
use obsr_storage_client::ShardId;
use obsr_storage_client::routes::{worker_binary_url, worker_followup_url, worker_source_url};
use obsr_storage_client::scc::FixedInput;
use tonic::Status;
use url::Url;

use crate::capability::{self, Authorized};
use crate::{Gateway, pesign, unavailable};

const RPM_SHA256_ANNOTATION: &str = "obsr-buildtime-rpm-sha256:";
const BOOTSTRAP_SHA256_ANNOTATION: &str = "obsr-bootstrap-sha256:";
const REBUILD_SHA256_ANNOTATION: &str = "obsr-rebuild-sha256:";
const BOOTSTRAP_PACKAGE: &str = "kernel-obs-build";

fn rpm_sha256_annotation(dep: &BuildDependency) -> Option<&str> {
    dep.annotation
        .as_deref()?
        .strip_prefix(RPM_SHA256_ANNOTATION)
}

fn is_pinned_rpm_dependency(dep: &BuildDependency) -> bool {
    capability::is_binary_dependency(dep) && rpm_sha256_annotation(dep).is_some()
}

fn bootstrap_annotation(dep: &BuildDependency) -> Option<&str> {
    dep.annotation
        .as_deref()?
        .strip_prefix(BOOTSTRAP_SHA256_ANNOTATION)
}

fn rebuild_annotation(dep: &BuildDependency) -> Option<&str> {
    dep.annotation
        .as_deref()?
        .strip_prefix(REBUILD_SHA256_ANNOTATION)
}

fn tracks_rebuild_objects(info: &BuildInfo, arch: &Arch) -> bool {
    arch.as_str() == "x86_64"
        && info
            .package
            .as_ref()
            .is_some_and(|package| package.as_str().split(':').next() == Some(BOOTSTRAP_PACKAGE))
}

pub(crate) fn missing_rebuild_pins(info: &BuildInfo, arch: &Arch) -> bool {
    tracks_rebuild_objects(info, arch)
        && info.build_dependencies.iter().any(|dep| {
            capability::is_binary_dependency(dep)
                && dep.notmeta != Some(true)
                && rebuild_annotation(dep)
                    .or_else(|| rpm_sha256_annotation(dep))
                    .is_none()
        })
}

pub(crate) fn bootstrap_evidence(
    info: &BuildInfo,
    arch: &Arch,
) -> Result<(RepositoryFormat, bool, bool), Status> {
    let (format, declared) = repository_bootstrap(info, arch)?;
    Ok((
        format,
        declared,
        bootstrap_binding(info, arch, format).is_some(),
    ))
}

fn repository_bootstrap(info: &BuildInfo, arch: &Arch) -> Result<(RepositoryFormat, bool), Status> {
    let config = repository_config(info, arch)?;
    let format = config_format(config.as_ref())?;
    let declared = has_bootstrap_pin(info)
        || (arch.as_str() == "x86_64"
            && (info.build_dependencies.iter().any(|dep| {
                dep.name.as_deref() == Some(BOOTSTRAP_PACKAGE) && dep.vminstall == Some(true)
            }) || config.is_some_and(|config| {
                config
                    .vminstall
                    .iter()
                    .any(|name| name.as_slice() == BOOTSTRAP_PACKAGE.as_bytes())
            })));
    Ok((format, declared))
}

fn has_bootstrap_pin(info: &BuildInfo) -> bool {
    info.build_dependencies
        .iter()
        .any(|dep| bootstrap_annotation(dep).is_some())
}

#[derive(Clone, Copy)]
struct DigestPin<'info> {
    hdrmd5: &'info Md5,
    sha256: &'info str,
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

struct BinaryContext<'info> {
    info: &'info BuildInfo,
    arch: &'info Arch,
    format: RepositoryFormat,
    bootstrap: Option<(&'info BuildDependency, DigestPin<'info>)>,
}

impl<'info> BinaryContext<'info> {
    fn for_offer(
        info: &'info BuildInfo,
        require_bootstrap: bool,
        followup: bool,
    ) -> Result<Self, Status> {
        let arch = capability::build_arch(info)?;
        let (format, declared) = repository_bootstrap(info, arch)?;
        let required = if followup {
            has_bootstrap_pin(info)
        } else {
            require_bootstrap || declared
        };
        Self::new(info, arch, format, required)
    }

    fn new(
        info: &'info BuildInfo,
        arch: &'info Arch,
        format: RepositoryFormat,
        required: bool,
    ) -> Result<Self, Status> {
        if missing_rebuild_pins(info, arch) {
            return Err(Status::failed_precondition(
                "kernel-obs-build has unfrozen build dependencies",
            ));
        }
        let bootstrap = if required {
            Some(bootstrap_binding(info, arch, format).ok_or_else(|| {
                Status::failed_precondition(
                    "kernel-obs-build requires one native VMinstall binary with frozen provenance and digest",
                )
            })?)
        } else {
            None
        };
        Ok(Self {
            info,
            arch,
            format,
            bootstrap,
        })
    }

    fn bootstrap_pin(&self, dep: &BuildDependency) -> Option<DigestPin<'info>> {
        self.bootstrap
            .filter(|(boot, _)| std::ptr::eq(*boot, dep))
            .map(|(_, pin)| pin)
    }
}

fn bootstrap_binding<'info>(
    info: &'info BuildInfo,
    arch: &Arch,
    format: RepositoryFormat,
) -> Option<(&'info BuildDependency, DigestPin<'info>)> {
    let mut matching = info
        .build_dependencies
        .iter()
        .filter(|dep| dep.name.as_deref() == Some(BOOTSTRAP_PACKAGE));
    let dep = matching.next()?;
    let (project, repository) = (dep.project.as_ref()?, dep.repository.as_ref()?);
    let binary_arch = match (format, arch.as_str()) {
        (RepositoryFormat::Debian, "x86_64") => "amd64",
        (_, arch) => arch,
    };
    if dep.vminstall != Some(true)
        || !capability::is_binary_dependency(dep)
        || dep.arch.as_ref().map(Arch::as_str) != Some(binary_arch)
        || dep.repoarch.as_ref() != Some(arch)
        || !((info.project.as_ref() == Some(project)
            && info.repository.as_ref() == Some(repository))
            || info.paths.iter().any(|path| {
                path.project.as_deref() == Some(project.as_str())
                    && path.repository.as_deref() == Some(repository.as_str())
            }))
        || dep.version.as_deref().is_none_or(str::is_empty)
        || dep.epoch.as_deref().unwrap_or("0").parse::<u32>().is_err()
        || dep
            .package
            .as_ref()
            .is_none_or(|package| package.as_str() == Producer::VOLATILE)
        || dep
            .binary
            .as_ref()
            .is_none_or(|file| !binary_suffix_matches(format, file))
        || matching.next().is_some()
        || info
            .build_dependencies
            .iter()
            .any(|entry| !std::ptr::eq(dep, entry) && bootstrap_annotation(entry).is_some())
    {
        return None;
    }
    let sha256 = match format {
        RepositoryFormat::Rpm => rpm_sha256_annotation(dep),
        _ => bootstrap_annotation(dep),
    }
    .filter(|value| is_sha256(value))?;
    let hdrmd5 = dep.hdrmd5.as_ref()?;
    Some((dep, DigestPin { hdrmd5, sha256 }))
}

pub(crate) fn buildinfo_for_session(
    buildinfo: &str,
    worker: &WorkerHello,
) -> Result<BuildInfo, Status> {
    let info = BuildInfo::from_job_xml(buildinfo).map_err(invalid_buildinfo)?;
    if info.check == Some(false) {
        let format = match repository_format(&info, capability::build_arch(&info)?)? {
            RepositoryFormat::Rpm => RecipeCheckFormat::Rpm,
            RepositoryFormat::Debian => RecipeCheckFormat::Debian,
            RepositoryFormat::Arch => RecipeCheckFormat::Arch,
            RepositoryFormat::Apk => RecipeCheckFormat::Alpine,
        };
        if !supports_ordinary(format, info.check, |cap| worker.capabilities.contains(cap)) {
            return Err(Status::failed_precondition(
                "worker cannot disable recipe checks for this format",
            ));
        }
    }
    Ok(info)
}

pub(crate) async fn prepare_offer(
    g: &Gateway,
    lease: JobLease,
    buildinfo: &mut String,
    info: &mut BuildInfo,
    require_bootstrap: bool,
    followup: bool,
) -> Result<(), Status> {
    let context = BinaryContext::for_offer(info, require_bootstrap, followup)?;
    let fixed = fixed_inputs(g, lease, None).await?;
    let rpm = context.format == RepositoryFormat::Rpm;
    let has_offer_pin = |dep: &BuildDependency| {
        (rpm && is_pinned_rpm_dependency(dep))
            || bootstrap_annotation(dep).is_some()
            || rebuild_annotation(dep).is_some()
    };
    let has_pins = info.build_dependencies.iter().any(has_offer_pin);
    if let Some(fixed) = fixed {
        match_fixed_binaries(&context, &fixed, |_, _, _| Ok(()))?;
    } else if has_pins {
        let shards = shards(g).await?;
        resolve_binary_dependencies(
            g,
            &shards,
            &context,
            info.build_dependencies
                .iter()
                .filter(|dep| has_offer_pin(dep)),
            |_, _, _| Ok(()),
        )
        .await?;
    }
    if !has_pins {
        return Ok(());
    }
    for dep in &mut info.build_dependencies {
        if has_offer_pin(dep) {
            dep.annotation = None;
        }
    }
    // Only the worker-facing copy is rewritten; ResolveInputs reads the
    // queued BuildInfo and must see the pin again.
    *buildinfo = xml::to_string(info).map_err(unavailable)?;
    Ok(())
}

pub(crate) async fn resolve(g: &Gateway, a: &Authorized) -> Result<ResolveInputsResponse, Status> {
    let info: BuildInfo = xml::from_str(&a.inputs.buildinfo).map_err(invalid_buildinfo)?;
    let arch = capability::build_arch(&info)?;
    let (format, declared) = repository_bootstrap(&info, arch)?;
    let followup = pesign::for_attempt(g, a.inputs.job).await?.is_some();
    let require_bootstrap = if followup {
        has_bootstrap_pin(&info)
    } else if declared {
        true
    } else if format == RepositoryFormat::Rpm {
        // Legacy generic RPM KVM grants predate the native boot contract.
        false
    } else {
        let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
        PgBuildJobs
            .resource_grant(&mut conn, a.inputs.job)
            .await
            .map_err(unavailable)?
            .is_some_and(|grant| grant.execution_class == ExecutionClass::Kvm)
    };
    let context = BinaryContext::new(&info, arch, format, require_bootstrap)?;
    let fixed = fixed_inputs(g, a.live_lease()?, Some(&a.inputs)).await?;
    let shards = shards(g).await?;
    let sources = if followup {
        resolve_followup_sources(g, a, &shards).await?
    } else {
        resolve_sources(g, &shards, &info).await?
    };
    let binaries = if let Some(fixed) = fixed {
        match_fixed_binaries(&context, &fixed, |name, hdrmd5, record| {
            let base = external_url(&shards, ShardKind::Repo, record.shard)?;
            BinaryLocation {
                base: &base,
                target: &record.prpa,
                producer: &record.producer,
                filename: &record.filename,
            }
            .input(name, hdrmd5, &record.sha256, record.size)
        })?
    } else {
        resolve_binaries(g, &shards, &context).await?
    };
    Ok(ResolveInputsResponse { sources, binaries })
}

async fn fixed_inputs(
    g: &Gateway,
    lease: JobLease,
    authorized: Option<&DispatchInputs>,
) -> Result<Option<Vec<FixedInput>>, Status> {
    let mut tx = g.0.db.pool().begin().await.map_err(unavailable)?;
    let offer;
    let dispatch = if let Some(dispatch) = authorized {
        dispatch
    } else {
        offer = PgBuildJobs
            .dispatch_inputs(&mut tx, lease.job.id)
            .await
            .map_err(unavailable)?
            .filter(|inputs| {
                inputs.job == lease.job
                    && inputs.lease_id == Some(lease.lease_id)
                    && matches!(
                        inputs.state,
                        BuildJobState::Dispatched | BuildJobState::Building
                    )
            })
            .ok_or_else(stale_fixed_inputs)?;
        &offer
    };
    let Some(inputs) = ledger::inputs_for_lease(&mut tx, &dispatch.target, lease)
        .await
        .map_err(|error| match error {
            SccError::Stale => stale_fixed_inputs(),
            error => unavailable(error),
        })?
    else {
        tx.commit().await.map_err(unavailable)?;
        return Ok(None);
    };
    let shard = ShardId(dispatch.repo_shard_id);
    let actual_pin = roots::pin_reader(&mut tx, &inputs.actual)
        .await
        .map_err(unavailable)?;

    // Commit the reader pin before storage I/O and release it even if the
    // worker disconnects while the snapshot is being read.
    let g = g.clone();
    tokio::spawn(async move {
        let result = async {
            tx.commit().await.map_err(unavailable)?;
            g.0.committer.scc_inputs(shard, &inputs.actual).await
        }
        .await;
        let actual_released = roots::release_reader(g.0.db.pool(), actual_pin)
            .await
            .map_err(unavailable);
        let released = async {
            if let Some((_, pin)) = inputs.input_view {
                let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
                views::release_pin(&mut conn, pin)
                    .await
                    .map_err(unavailable)?;
            }
            actual_released
        }
        .await;
        result.and_then(|fixed| released.map(|_| Some(fixed)))
    })
    .await
    .map_err(unavailable)?
}

fn stale_fixed_inputs() -> Status {
    Status::failed_precondition("fixed binary inputs are no longer available for this lease")
}

async fn resolve_followup_sources(
    g: &Gateway,
    a: &Authorized,
    shards: &[StorageShard],
) -> Result<Vec<SourceInput>, Status> {
    pesign::require_policy(g, &a.inputs)?;
    let shard = a.inputs.repo_shard_id;
    let base = external_url(shards, ShardKind::Repo, shard)?;
    let lease = a.live_lease()?;
    let (followup, mut digests) =
        pesign::read_sources(g, lease, shard, a.capability.worker_id()).await?;
    pesign::source_files(&followup.manifest)
        .map(|(name, file)| {
            let name: FileName = name.try_into().map_err(unavailable)?;
            let md5 = digests.remove(&name).ok_or_else(|| {
                Status::failed_precondition("missing verification digest for pesign source")
            })?;
            let url = worker_followup_url(&base, lease.job.id, lease.job.attempt, &name)
                .map_err(unavailable)?;
            Ok(SourceInput {
                name: name.into(),
                md5: md5.into(),
                sha256: file.sha256.as_str().to_owned(),
                size: file.size,
                url: url.into(),
            })
        })
        .collect()
}

async fn resolve_sources(
    g: &Gateway,
    shards: &[StorageShard],
    info: &BuildInfo,
) -> Result<Vec<SourceInput>, Status> {
    let (project, package, srcmd5) = capability::source(info)?;
    let package: PackageName = package.try_into().map_err(invalid_buildinfo)?;
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let missing = || Status::not_found("build source tree is no longer available");
    let source = PgProjects
        .get_by_name(&mut conn, project)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
    let package_id = PgPackages
        .get_by_name(&mut conn, source.id, &package)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?
        .id;
    let tree = PgSources
        .get_tree(&mut conn, package_id, srcmd5)
        .await
        .map_err(unavailable)?
        .ok_or_else(missing)?;
    drop(conn);

    let base = external_url(shards, ShardKind::Src, source.src_shard_id)?;
    tree.into_iter()
        .filter_map(|entry| {
            let TreeEntry::File {
                name,
                md5,
                sha256,
                size,
            } = entry
            else {
                return None;
            };
            let url =
                worker_source_url(&base, project, &package, srcmd5, &name).map_err(unavailable);
            Some(url.map(|url| SourceInput {
                name: name.into(),
                md5: md5.into(),
                sha256: sha256.into(),
                size,
                url: url.into(),
            }))
        })
        .collect()
}

struct Dependency<'info> {
    info: &'info BuildDependency,
    name: &'info str,
    arch: &'info Arch,
    origin: Option<Prp>,
    producer: Option<&'info str>,
    pin: Option<DigestPin<'info>>,
    exact_object: bool,
    pin_kind: &'static str,
}

impl<'info> Dependency<'info> {
    fn new(info: &'info BuildDependency, context: &BinaryContext<'info>) -> Result<Self, Status> {
        let BinaryContext {
            info: job,
            arch: build_arch,
            format,
            ..
        } = *context;
        let name = info
            .name
            .as_deref()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| Status::internal("build dependency lacks a name"))?;
        if format == RepositoryFormat::Apk && info.hdrmd5.is_none() {
            return Err(Status::internal("APK build dependency lacks a header pin"));
        }
        let bootstrap_pin = context.bootstrap_pin(info);
        let rebuild = tracks_rebuild_objects(job, build_arch) && info.notmeta != Some(true);
        let rebuild_digest = rebuild_annotation(info);
        if rebuild_digest.is_some() && (!rebuild || !capability::is_binary_dependency(info)) {
            return Err(Status::failed_precondition("unexpected rebuild object pin"));
        }
        let exact_object = bootstrap_pin.is_some() || rebuild;
        let pin_kind = if bootstrap_pin.is_some() {
            "project boot"
        } else if rebuild {
            "kernel rebuild"
        } else {
            "RPM"
        };
        let sha256 = rebuild_digest.or_else(|| {
            (format == RepositoryFormat::Rpm)
                .then(|| rpm_sha256_annotation(info))
                .flatten()
        });
        let pin = if bootstrap_pin.is_some() {
            bootstrap_pin
        } else if let Some(sha256) = sha256 {
            let hdrmd5 = info.hdrmd5.as_ref().ok_or_else(|| {
                Status::internal(format!(
                    "pinned {pin_kind} build dependency '{name}' lacks hdrmd5"
                ))
            })?;
            if !is_sha256(sha256) {
                return Err(Status::internal(format!(
                    "pinned {pin_kind} build dependency '{name}' has an invalid SHA-256 pin"
                )));
            }
            Some(DigestPin { hdrmd5, sha256 })
        } else {
            None
        };
        let origin = match (&info.project, &info.repository) {
            (Some(project), Some(repo)) => Some(Prp::new(project.clone(), repo.clone())),
            (None, None) => None,
            _ => return Err(Status::internal("incomplete build dependency origin")),
        };
        let arch = info.repoarch.as_ref().unwrap_or(build_arch);
        // Remote RPM bdeps carry the header source, not the OBS producer.
        if rebuild
            && (pin.is_none()
                || origin.is_none()
                || info.repoarch.is_none()
                || info.binary.is_none()
                || info.arch.is_none()
                || info.version.as_deref().is_none_or(str::is_empty))
        {
            return Err(Status::failed_precondition(format!(
                "kernel rebuild input '{name}' lacks frozen binary identity"
            )));
        }
        let remote_rpm = !exact_object
            && format == RepositoryFormat::Rpm
            && (arch != build_arch
                || origin.as_ref().is_some_and(|prp| {
                    Some(prp.project()) != job.project.as_ref().or(job.legacy_project.as_ref())
                        || Some(prp.repository()) != job.repository.as_ref()
                }));
        let producer = if remote_rpm {
            None
        } else {
            info.package
                .as_ref()
                .map(|package| package.as_str())
                .or_else(|| {
                    // A catalogued upload has a filename but no source package.
                    info.binary.as_ref().map(|_| Producer::VOLATILE)
                })
        };
        Ok(Self {
            info,
            name,
            arch,
            origin,
            producer,
            pin,
            exact_object,
            pin_kind,
        })
    }

    fn repositories<'repo>(&'repo self, path: &'repo [Prp]) -> &'repo [Prp] {
        self.origin.as_ref().map_or(path, std::slice::from_ref)
    }

    fn best<'index>(&self, candidates: &'index [Candidate]) -> Option<&'index Candidate> {
        // `min_by_key` preserves catalog order on ties. A mismatch must
        // report the selected :full entry, not masquerade as the pinned input.
        candidates
            .iter()
            .filter(|candidate| {
                // Boot uses the exact current object, not a :full alias
                // read earlier than the catalog snapshot.
                (!self.exact_object || !candidate.selected)
                    && self
                        .producer
                        .is_none_or(|producer| producer == candidate.package.as_str())
                    && self
                        .info
                        .binary
                        .as_ref()
                        .is_none_or(|file| *file == candidate.filename)
            })
            .min_by_key(|candidate| (!self.digest_matches(candidate), !candidate.selected))
    }

    fn digest_matches(&self, candidate: &Candidate) -> bool {
        if let Some(pin) = self.pin {
            return pin.hdrmd5 == &candidate.hdrmd5
                && pin.sha256 == candidate.sha256.as_str()
                && (!self.exact_object
                    || (Some(&candidate.arch) == self.info.arch.as_ref()
                        && candidate.size > 0
                        && candidate.version.matches(self.info)));
        }
        // Without a pin, keep normal repository path precedence.
        self.info
            .hdrmd5
            .as_ref()
            .is_none_or(|digest| *digest == candidate.hdrmd5)
    }
}

struct Candidate {
    package: Producer,
    filename: FileName,
    arch: Arch,
    version: BinaryVersion,
    hdrmd5: Md5,
    sha256: Sha256,
    size: u64,
    selected: bool,
}

struct BinaryVersion {
    epoch: u32,
    version: String,
    release: String,
}

impl BinaryVersion {
    fn matches(&self, dep: &BuildDependency) -> bool {
        dep.version.as_deref() == Some(self.version.as_str())
            && dep.release.as_deref().unwrap_or_default() == self.release
            && dep.epoch.as_deref().unwrap_or("0").parse() == Ok(self.epoch)
    }
}

struct Repository<'info> {
    target: Prpa,
    external_url: Url,
    by_name: HashMap<&'info str, Vec<Candidate>>,
}

fn match_fixed_binaries<T>(
    context: &BinaryContext<'_>,
    fixed: &[FixedInput],
    mut input: impl FnMut(&str, &Md5, &FixedInput) -> Result<T, Status>,
) -> Result<Vec<T>, Status> {
    let mut by_name = HashMap::with_capacity(fixed.len());
    for record in fixed {
        if by_name.insert(record.name.as_str(), record).is_some() {
            return Err(Status::failed_precondition(
                "duplicate fixed binary input name",
            ));
        }
    }
    let path: Vec<_> = capability::path(context.info).collect();
    let mut binaries = Vec::with_capacity(fixed.len());
    for dep in context
        .info
        .build_dependencies
        .iter()
        .filter(|dep| capability::is_binary_dependency(dep))
    {
        let dep = Dependency::new(dep, context)?;
        let missing = || {
            Status::failed_precondition(format!(
                "fixed binary input for '{}' is missing or does not match buildinfo",
                dep.name,
            ))
        };
        let hdrmd5 = dep.info.hdrmd5.as_ref().ok_or_else(missing)?;
        let record = by_name.remove(dep.name).ok_or_else(missing)?;
        if record.prpa.arch() != dep.arch
            || !dep.repositories(&path).contains(record.prpa.prp())
            || dep
                .producer
                .is_some_and(|producer| producer != record.producer.as_str())
            || dep
                .info
                .binary
                .as_ref()
                .is_some_and(|filename| filename != &record.filename)
            || !binary_suffix_matches(context.format, &record.filename)
            || record.size == 0
            || dep
                .pin
                .is_some_and(|pin| pin.sha256 != record.sha256.as_str())
            || (dep.exact_object && !record.is_valid())
        {
            return Err(missing());
        }
        // The fixed snapshot identifies the entire file by SHA-256. The
        // worker protocol still carries the queued header pin separately.
        binaries.push(input(dep.name, hdrmd5, record)?);
    }
    if !by_name.is_empty() {
        return Err(Status::failed_precondition("unexpected fixed binary input"));
    }
    Ok(binaries)
}

async fn resolve_binaries(
    g: &Gateway,
    shards: &[StorageShard],
    context: &BinaryContext<'_>,
) -> Result<Vec<BinaryInput>, Status> {
    resolve_binary_dependencies(
        g,
        shards,
        context,
        context
            .info
            .build_dependencies
            .iter()
            .filter(|dep| capability::is_binary_dependency(dep)),
        |name, repo, candidate| {
            BinaryLocation {
                base: &repo.external_url,
                target: &repo.target,
                producer: &candidate.package,
                filename: &candidate.filename,
            }
            .input(name, &candidate.hdrmd5, &candidate.sha256, candidate.size)
        },
    )
    .await
}

fn repository_format(info: &BuildInfo, arch: &Arch) -> Result<RepositoryFormat, Status> {
    config_format(repository_config(info, arch)?.as_ref())
}

fn repository_config(
    info: &BuildInfo,
    arch: &Arch,
) -> Result<Option<prjconf::BuildConfig>, Status> {
    let Some(text) = &info.config else {
        return Ok(None);
    };
    let config = prjconf::read_config(arch.as_str().as_bytes(), text.as_bytes());
    if let Some(error) = &config.parse_error {
        return Err(invalid_buildinfo(error));
    }
    Ok(Some(config))
}

fn config_format(config: Option<&prjconf::BuildConfig>) -> Result<RepositoryFormat, Status> {
    // Pre-multiformat jobs did not always persist a config and were RPM-only.
    config.map_or(Ok(RepositoryFormat::Rpm), |config| {
        prjconf::effective_format(config).map_err(invalid_buildinfo)
    })
}

async fn resolve_binary_dependencies<'info, T>(
    g: &Gateway,
    shards: &[StorageShard],
    context: &BinaryContext<'info>,
    deps: impl Iterator<Item = &'info BuildDependency>,
    input: impl Fn(&str, &Repository<'_>, &Candidate) -> Result<T, Status>,
) -> Result<Vec<T>, Status> {
    let deps = deps
        .map(|dep| Dependency::new(dep, context))
        .collect::<Result<Vec<_>, _>>()?;
    let path: Vec<_> = capability::path(context.info).collect();

    // Query each target once for the names that can actually resolve there.
    let mut by_target = HashMap::<_, BTreeSet<_>>::new();
    for dep in &deps {
        for prp in dep.repositories(&path) {
            by_target
                .entry((prp, dep.arch))
                .or_default()
                .insert(dep.name);
        }
    }
    let mut index = HashMap::with_capacity(by_target.len());
    for ((prp, arch), names) in by_target {
        let target = Prpa::new(
            prp.project().clone(),
            prp.repository().clone(),
            arch.clone(),
        );
        if let Some(repo) = load_repository(g, shards, target, names, context.format).await? {
            index.insert((prp, arch), repo);
        }
    }

    deps.iter()
        .map(|dep| {
            let mut fallback = None;
            for prp in dep.repositories(&path) {
                let Some(repo) = index.get(&(prp, dep.arch)) else {
                    continue;
                };
                let Some(candidate) = repo.by_name.get(dep.name).and_then(|items| dep.best(items))
                else {
                    continue;
                };
                if dep.digest_matches(candidate) {
                    return input(dep.name, repo, candidate);
                }
                fallback.get_or_insert((repo, candidate));
            }
            if let Some(DigestPin { hdrmd5, sha256 }) = dep.pin {
                let kind = dep.pin_kind;
                return Err(match fallback {
                    Some((repo, candidate)) if dep.exact_object => {
                        Status::failed_precondition(format!(
                            "pinned {kind} binary {}/{}/{} does not match the frozen \
                         version, architecture, header digest or SHA-256 {}",
                            repo.target, candidate.package, candidate.filename, sha256,
                        ))
                    }
                    Some((repo, candidate)) => Status::failed_precondition(format!(
                        "pinned RPM build dependency '{}' digest mismatch for {}/{}/{}: \
                         expected hdrmd5 {} and SHA-256 {}, found hdrmd5 {} and SHA-256 {}",
                        dep.name,
                        repo.target,
                        candidate.package,
                        candidate.filename,
                        hdrmd5,
                        sha256,
                        candidate.hdrmd5,
                        candidate.sha256,
                    )),
                    None => Status::not_found(format!(
                        "pinned {kind} build dependency '{}' is not indexed (expected SHA-256 {})",
                        dep.name, sha256,
                    )),
                });
            }
            let (repo, candidate) =
                fallback.ok_or_else(|| Status::not_found("build dependency is not indexed"))?;
            if context.format == RepositoryFormat::Apk {
                return Err(Status::failed_precondition(
                    "pinned APK build dependency has changed",
                ));
            }
            input(dep.name, repo, candidate)
        })
        .collect()
}

async fn load_repository<'info>(
    g: &Gateway,
    shards: &[StorageShard],
    target: Prpa,
    names: BTreeSet<&'info str>,
    format: RepositoryFormat,
) -> Result<Option<Repository<'info>>, Status> {
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    let Some(build_target) = resolve_target(&mut conn, &target)
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };
    let Some(project) = PgProjects
        .get_by_name(&mut conn, target.project())
        .await
        .map_err(unavailable)?
    else {
        return Ok(None);
    };

    let suffixes = format.binary_suffixes();
    let mut aliases = Vec::with_capacity(names.len() * suffixes.len());
    for name in &names {
        aliases.extend(
            suffixes
                .iter()
                .filter_map(|suffix| FileName::try_from(format!("{name}{suffix}")).ok()),
        );
    }
    let selected = PgBinaries
        .resolve_full(&mut conn, &build_target, &aliases)
        .await
        .map_err(unavailable)?;
    let requested: Vec<_> = names.iter().copied().collect();
    let binaries = PgBinaries
        .list_by_names(&mut conn, &build_target, &requested)
        .await
        .map_err(unavailable)?;
    drop(conn);

    let mut by_name = HashMap::<_, Vec<_>>::with_capacity(names.len());
    for (binary, selected) in selected
        .into_iter()
        .map(|entry| (entry.binary, true))
        .chain(binaries.into_iter().map(|binary| (binary, false)))
    {
        if let BinaryKind::Package(header) = binary.file.kind
            && let Some(&name) = names.get(header.name.as_str())
            && !matches!(header.arch.as_str(), "src" | "nosrc")
            && binary_suffix_matches(format, &binary.file.filename)
        {
            by_name.entry(name).or_default().push(Candidate {
                package: binary.package,
                filename: binary.file.filename,
                arch: header.arch,
                version: BinaryVersion {
                    epoch: header.epoch,
                    version: header.version,
                    release: header.release,
                },
                hdrmd5: header.hdrmd5,
                sha256: binary.file.sha256,
                size: binary.file.size,
                selected,
            });
        }
    }
    if by_name.is_empty() {
        return Ok(None);
    }

    Ok(Some(Repository {
        external_url: external_url(shards, ShardKind::Repo, project.repo_shard_id)?,
        target,
        by_name,
    }))
}

fn binary_suffix_matches(format: RepositoryFormat, filename: &FileName) -> bool {
    let filename = filename.as_str();
    format
        .binary_suffixes()
        .iter()
        .any(|suffix| filename.ends_with(suffix))
        && ![".src.rpm", ".nosrc.rpm", ".patch.rpm"]
            .iter()
            .any(|suffix| filename.ends_with(suffix))
}

struct BinaryLocation<'a> {
    base: &'a Url,
    target: &'a Prpa,
    producer: &'a Producer,
    filename: &'a FileName,
}

impl BinaryLocation<'_> {
    fn input(
        self,
        name: &str,
        hdrmd5: &Md5,
        sha256: &Sha256,
        size: u64,
    ) -> Result<BinaryInput, Status> {
        let url = worker_binary_url(self.base, self.target, self.producer, self.filename)
            .map_err(unavailable)?;
        Ok(BinaryInput {
            project: self.target.project().as_str().to_owned(),
            repository: self.target.repository().as_str().to_owned(),
            arch: self.target.arch().as_str().to_owned(),
            package: self.producer.as_str().to_owned(),
            name: name.to_owned(),
            filename: self.filename.as_str().to_owned(),
            hdrmd5: hdrmd5.as_str().to_owned(),
            sha256: sha256.as_str().to_owned(),
            size,
            url: url.into(),
        })
    }
}

pub(crate) async fn shards(g: &Gateway) -> Result<Vec<StorageShard>, Status> {
    let mut conn = g.0.db.pool().acquire().await.map_err(unavailable)?;
    PgStorageShards.list(&mut conn).await.map_err(unavailable)
}

pub(crate) fn external_url(
    shards: &[StorageShard],
    kind: ShardKind,
    id: i64,
) -> Result<Url, Status> {
    shards
        .iter()
        .find(|shard| shard.kind == kind && shard.id == id)
        .ok_or_else(|| Status::unavailable("storage shard is not registered"))?
        .external_url
        .parse()
        .map_err(unavailable)
}

fn invalid_buildinfo<E>(_: E) -> Status {
    Status::internal("invalid job buildinfo")
}

#[cfg(test)]
mod tests {
    use obsr_model::scc::ArtifactRef;
    use tonic::Code;

    use super::*;

    const HEADER: &str = "0123456789abcdef0123456789abcdef";
    const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn fixed(sha: &str) -> FixedInput {
        FixedInput {
            name: "binary".into(),
            prpa: Prpa::new(
                "Upstream".parse().expect("project"),
                "standard".parse().expect("repository"),
                "aarch64".parse().expect("repository architecture"),
            ),
            producer: "producer:flavor".parse().expect("producer"),
            filename: "binary-1-2.noarch.rpm".parse().expect("binary filename"),
            sha256: sha.parse().expect("binary digest"),
            size: 17,
            artifact: ArtifactRef {
                key: format!("scc/objects/{sha}"),
                sha256: sha.into(),
                size_bytes: 17,
            },
            shard: 4,
        }
    }

    fn buildinfo() -> BuildInfo {
        xml::from_str(&format!(
            r#"<buildinfo project="Local" repository="standard" arch="x86_64">
                 <bdep name="binary" project="Upstream" repository="standard" repoarch="aarch64"
                       arch="noarch" package="rpm-source" hdrmd5="{HEADER}"
                       annotation="{RPM_SHA256_ANNOTATION}{SHA}" />
               </buildinfo>"#
        ))
        .expect("queued buildinfo")
    }

    #[test]
    fn fixed_remote_rpm_matches_its_repository_arch_and_keeps_its_original_producer() {
        let info = buildinfo();
        let context = BinaryContext::for_offer(&info, false, false).expect("RPM context");
        let record = fixed(SHA);
        let inputs = match_fixed_binaries(&context, &[record], |name, hdrmd5, record| {
            let base = "https://origin.example/repo-shard-4/"
                .parse()
                .expect("origin shard URL");
            BinaryLocation {
                base: &base,
                target: &record.prpa,
                producer: &record.producer,
                filename: &record.filename,
            }
            .input(name, hdrmd5, &record.sha256, record.size)
        })
        .expect("matching fixed binary");
        let [input] = inputs.as_slice() else {
            panic!("expected one input");
        };
        assert_eq!(input.arch, "aarch64");
        assert_eq!(input.package, "producer:flavor");
        assert_eq!(input.hdrmd5, HEADER);
        assert_eq!(input.sha256, SHA);
        assert_eq!(
            input.url,
            "https://origin.example/repo-shard-4/v1/worker/repo/Upstream/standard/aarch64/producer:flavor/binary-1-2.noarch.rpm"
        );
    }

    #[test]
    fn fixed_inputs_reject_missing_duplicate_or_shifted_binary() {
        let info = buildinfo();
        let context = BinaryContext::for_offer(&info, false, false).expect("RPM context");
        let check = |records: &[FixedInput]| {
            match_fixed_binaries(&context, records, |_, _, _| Ok(()))
                .expect_err("mismatched fixed inputs")
                .code()
        };
        assert_eq!(check(&[]), Code::FailedPrecondition);
        assert_eq!(check(&[fixed(SHA), fixed(SHA)]), Code::FailedPrecondition);
        assert_eq!(check(&[fixed(OTHER_SHA)]), Code::FailedPrecondition);

        let mut unexpected = fixed(SHA);
        unexpected.name = "not-in-buildinfo".into();
        assert_eq!(check(&[fixed(SHA), unexpected]), Code::FailedPrecondition);

        let mut record = fixed(SHA);
        record.prpa = "Different/standard/aarch64".parse().expect("wrong origin");
        assert_eq!(check(&[record]), Code::FailedPrecondition);

        let mut record = fixed(SHA);
        record.prpa = Prpa::new(
            "Upstream".parse().expect("project"),
            "standard".parse().expect("repository"),
            context.arch.clone(),
        );
        assert_eq!(check(&[record]), Code::FailedPrecondition);

        let mut record = fixed(SHA);
        record.filename = "binary-1-2.src.rpm".parse().expect("source filename");
        assert_eq!(check(&[record]), Code::FailedPrecondition);
    }

    #[test]
    fn fixed_input_does_not_substitute_another_filename_for_the_pin() {
        let mut info = buildinfo();
        info.build_dependencies[0].binary =
            Some("pinned-1-2.noarch.rpm".parse().expect("pinned filename"));
        let context = BinaryContext::for_offer(&info, false, false).expect("RPM context");
        let result = match_fixed_binaries(&context, &[fixed(SHA)], |_, _, _| Ok(()));
        assert_eq!(
            result.expect_err("wrong filename for pin").code(),
            Code::FailedPrecondition
        );
    }

    #[test]
    fn fixed_bootstrap_rejects_replaced_objects_and_producers() {
        let info: BuildInfo = xml::from_str(&format!(
            r#"<buildinfo project="Local" repository="standard" arch="x86_64">
                 <config>Type: dsc</config>
                 <path project="Upstream" repository="standard"/>
                 <bdep name="{BOOTSTRAP_PACKAGE}" vminstall="1" project="Upstream"
                       repository="standard" repoarch="x86_64" arch="amd64"
                       version="1" release="1"
                       package="producer:flavor" binary="kernel-obs-build_1-1_amd64.deb"
                       hdrmd5="{HEADER}" annotation="{BOOTSTRAP_SHA256_ANNOTATION}{SHA}"/>
               </buildinfo>"#
        ))
        .expect("queued Debian buildinfo");
        let context =
            BinaryContext::for_offer(&info, true, false).expect("Debian bootstrap context");
        let fixture = |sha| FixedInput {
            name: BOOTSTRAP_PACKAGE.into(),
            prpa: "Upstream/standard/x86_64".parse().expect("boot repository"),
            filename: "kernel-obs-build_1-1_amd64.deb"
                .parse()
                .expect("boot filename"),
            ..fixed(sha)
        };
        let resolve = |record| {
            match_fixed_binaries(&context, &[record], |_, _, input| {
                Ok(input.sha256.to_string())
            })
        };

        assert_eq!(
            resolve(fixture(SHA)).expect("exact fixed boot object"),
            [SHA]
        );
        assert_eq!(
            resolve(fixture(OTHER_SHA))
                .expect_err("object changed")
                .code(),
            Code::FailedPrecondition
        );
        let mut wrong_producer = fixture(SHA);
        wrong_producer.producer = "another-producer".parse().expect("valid producer");
        assert_eq!(
            resolve(wrong_producer)
                .expect_err("producer changed")
                .code(),
            Code::FailedPrecondition
        );
        let mut wrong_object = fixture(SHA);
        wrong_object.artifact = fixed(OTHER_SHA).artifact;
        assert_eq!(
            resolve(wrong_object)
                .expect_err("wrong object reference")
                .code(),
            Code::FailedPrecondition
        );

        let mut outside_path = info.clone();
        outside_path.paths.clear();
        assert!(BinaryContext::for_offer(&outside_path, true, false).is_err());

        let mut missing_pin = info;
        missing_pin.build_dependencies[0].annotation = None;
        let Err(error) = BinaryContext::for_offer(&missing_pin, true, false) else {
            panic!("missing boot pin");
        };
        assert_eq!(error.code(), Code::FailedPrecondition);
    }

    #[test]
    fn effective_declaration_cannot_be_satisfied_by_a_virtual_provider() {
        let info: BuildInfo = xml::from_str(
            r#"<buildinfo arch="x86_64">
                 <config>Type: dsc
%define boot kernel-obs-build
VMinstall: %{boot}</config>
                 <bdep name="virtual-provider" vminstall="1"/>
               </buildinfo>"#,
        )
        .expect("buildinfo with a virtual provider");
        let Err(error) = BinaryContext::for_offer(&info, false, false) else {
            panic!("a declared bootstrap must not accept a virtual provider");
        };
        assert_eq!(error.code(), Code::FailedPrecondition);
    }
}
