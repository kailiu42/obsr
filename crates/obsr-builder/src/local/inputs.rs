// SPDX-License-Identifier: GPL-2.0-or-later

use std::{collections::HashMap, fs::File, io::Write, os::unix::fs::FileExt, path::Path};

use anyhow::{Context, Result, ensure};
use obsr_proto::builder::v1;
use prost::Message;
use sha2::{Digest, Sha256};
use tempfile::{NamedTempFile, TempPath};

use super::{LocalBudget, LocalCancellation, LocalMode, Session, root};
use crate::core::{self, TrustedProfile};

/// Checked size and digest of one opened regular input object.
#[derive(Debug)]
pub struct InputObject {
    /// File opened by the caller for reading without a mutable path lookup.
    pub file: File,
    /// Exact expected size in bytes.
    pub size_bytes: u64,
    /// Expected SHA-256 of the entire file.
    pub sha256: [u8; 32],
}

/// Source inside the caller's checkout or materialized source snapshot.
#[derive(Debug)]
pub struct Source {
    /// OBS source basename.
    pub name: String,
    /// Immutable opened source and its expected digest.
    pub object: InputObject,
    /// Optional OBS source fingerprint, in addition to SHA-256.
    pub md5: Option<[u8; 16]>,
}

/// Logical public dependency provenance, not download credentials or URLs.
#[derive(Debug, Default)]
pub struct PublicOrigin {
    /// OBS project.
    pub project: Option<String>,
    /// OBS repository.
    pub repository: Option<String>,
    /// OBS package.
    pub package: Option<String>,
    /// Repository architecture, if exposed by the public API.
    pub architecture: Option<String>,
}

/// Selection flags from public build information.
#[derive(Debug, Default)]
pub struct InstallFlags {
    /// Unpack the package during the bootstrap phase.
    pub preinstall: bool,
    /// Unpack in KVM during the bootstrap phase.
    pub vminstall: bool,
    /// Keep as metadata only; do not install.
    pub noinstall: bool,
    /// Install without exposing as a recipe dependency.
    pub installonly: bool,
    /// Omit from result dependency metadata.
    pub notmeta: bool,
}

/// One resolved dependency in public solver order.
#[derive(Debug)]
pub struct Dependency {
    /// Binary package name.
    pub name: String,
    /// Optional package epoch.
    pub epoch: Option<String>,
    /// Optional package version pin.
    pub version: Option<String>,
    /// Optional RPM release or Debian revision pin.
    pub release: Option<String>,
    /// Optional package architecture pin.
    pub arch: Option<String>,
    /// Optional binary basename.
    pub binary: Option<String>,
    /// Optional public OBS header fingerprint.
    pub hdrmd5: Option<[u8; 16]>,
    /// Public package provenance.
    pub origin: PublicOrigin,
    /// Offline installation flags.
    pub flags: InstallFlags,
    /// Opened package file and its verified content digest.
    pub object: InputObject,
}

/// Local checkout and public resolver outputs, without lease or publication authority.
#[derive(Debug)]
pub struct PublicInputs {
    /// Independent local caller identity.
    pub local_id: String,
    /// OBS target project.
    pub project: String,
    /// OBS target repository.
    pub repository: String,
    /// OBS target package.
    pub package: String,
    /// Optional multibuild flavor.
    pub flavor: Option<String>,
    /// Native target architecture.
    pub architecture: String,
    /// Native recipe basename present in `sources`.
    pub recipe: String,
    /// Expanded public build configuration, if available.
    pub config: Option<InputObject>,
    /// Materialized local sources.
    pub sources: Vec<Source>,
    /// Publicly resolved dependencies in their original order.
    pub dependencies: Vec<Dependency>,
    /// Early scriptlet selection by dependency name. `None` defaults to
    /// preinstall; `Some(vec![])` runs no scriptlets in the early transaction.
    pub runscripts: Option<Vec<String>>,
}

#[derive(Debug)]
pub(super) struct Inputs {
    pub(super) key: [u8; 32],
    pub(super) format: v1::RecipeFormat,
    install: Vec<u8>,
    build: Vec<u8>,
    objects: Vec<InputObject>,
    install_objects: usize,
}

#[derive(Debug)]
pub(super) struct Prepared {
    pub(super) spec: LaunchSpec,
    pub(super) disk: ObjectDisk,
}

#[derive(Clone, Debug)]
pub(super) struct LaunchSpec {
    pub(super) run_id: String,
    pub(super) start: v1::Start,
}

#[derive(Debug)]
pub(super) struct ObjectDisk {
    pub(super) file: File,
    pub(super) path: TempPath,
}

#[derive(Default)]
struct Table {
    blobs: Vec<v1::Blob>,
    inputs: Vec<InputObject>,
    len: u64,
}

impl Table {
    fn push(&mut self, object: InputObject) -> Result<u64> {
        let size = object.size_bytes;
        let meta = object.file.metadata()?;
        ensure!(
            meta.is_file() && size == meta.len(),
            "invalid local input object size or type"
        );
        let end = self
            .len
            .checked_add(size)
            .context("local object table size overflow")?;
        let id = self.blobs.len() as u64 + 1;
        self.blobs.push(v1::Blob {
            id,
            disk_offset: self.len,
            size_bytes: size,
            sha256: object.sha256.to_vec(),
        });
        self.inputs.push(object);
        self.len = end;
        Ok(id)
    }
}

fn script_selection(
    dependencies: &[v1::Dependency],
    names: &[String],
) -> Result<v1::BootstrapList> {
    if names.is_empty() {
        return Ok(v1::BootstrapList::default());
    }
    let ids: HashMap<_, _> = dependencies
        .iter()
        .filter_map(|dep| Some((dep.nevra.as_ref()?.name.as_str(), dep.object_id)))
        .collect();
    let object_ids = names
        .iter()
        .map(|name| {
            ids.get(name.as_str())
                .copied()
                .with_context(|| format!("unknown local runscripts dependency {name:?}"))
        })
        .collect::<Result<_>>()?;
    Ok(v1::BootstrapList { object_ids })
}

fn start(body: &[u8], run_id: &String) -> v1::Start {
    // BuildSpec field 1 is the per-launch ID; the cached body omits it.
    let mut spec = Vec::with_capacity(body.len() + prost::encoding::string::encoded_len(1, run_id));
    prost::encoding::string::encode(1, run_id, &mut spec);
    spec.extend_from_slice(body);
    v1::Start {
        spec_sha256: Sha256::digest(&spec).to_vec(),
        spec,
    }
}

impl Inputs {
    pub(super) fn new<T>(
        inputs: PublicInputs,
        trusted: &TrustedProfile,
        budget: LocalBudget,
        recipe_checks: bool,
        resolve_profile: impl FnOnce(&[u8], &[InputObject]) -> Result<([u8; 32], T)>,
    ) -> Result<(Self, T)> {
        let format = core::recipe_format(&inputs.recipe).context("unsupported local recipe")?;
        let run_id = format!("local-{}", hex::encode(root::nonce()?));
        let mut table = Table::default();
        let mut dependencies = Vec::with_capacity(inputs.dependencies.len());
        for dependency in inputs.dependencies {
            let object_id = table.push(dependency.object)?;
            let flags = dependency.flags;
            let arch = dependency.arch.map(|mut arch| {
                if format == v1::RecipeFormat::Debian {
                    let canonical = core::debian_arch(&arch);
                    if canonical != arch {
                        arch = canonical.to_owned();
                    }
                }
                arch
            });
            dependencies.push(v1::Dependency {
                object_id,
                nevra: Some(v1::Nevra {
                    name: dependency.name,
                    epoch: dependency.epoch,
                    version: dependency.version,
                    release: dependency.release,
                    arch,
                }),
                binary: dependency.binary,
                hdrmd5: dependency.hdrmd5.map(|value| value.to_vec()),
                origin: Some(v1::InputOrigin {
                    kind: v1::InputOriginKind::PublicObs as i32,
                    project: dependency.origin.project,
                    repository: dependency.origin.repository,
                    package: dependency.origin.package,
                    repository_arch: dependency.origin.architecture,
                    ..Default::default()
                }),
                flags: Some(v1::DependencyFlags {
                    preinstall: flags.preinstall.then_some(true),
                    vminstall: flags.vminstall.then_some(true),
                    noinstall: flags.noinstall.then_some(true),
                    installonly: flags.installonly.then_some(true),
                    notmeta: flags.notmeta.then_some(true),
                    ..Default::default()
                }),
                ..Default::default()
            });
        }
        let runscripts = inputs
            .runscripts
            .map(|names| script_selection(&dependencies, &names))
            .transpose()?;
        let config = inputs.config.map(|config| table.push(config)).transpose()?;
        let install_objects = table.inputs.len();
        let mut wire = spec(
            trusted,
            budget,
            format,
            inputs.architecture,
            v1::BuildTarget {
                project: inputs.project,
                repository: inputs.repository,
                package: inputs.package,
                flavor: inputs.flavor,
            },
        );
        let mut build_inputs = v1::BuildInputs {
            expanded_config_object_id: config,
            dependencies: Some(v1::DependencyList {
                entries: dependencies,
            }),
            objects: std::mem::take(&mut table.blobs),
            install: Some(v1::InstallPlan {
                order_basis: v1::InstallOrderBasis::PackageMetadata as i32,
                bootstrap_profile: Some(v1::BootstrapProfile {
                    profile_id: trusted.bootstrap_id.clone(),
                    sha256: trusted.bootstrap_sha256.to_vec(),
                }),
                runscripts,
                ..Default::default()
            }),
            source_origin: Some(v1::InputOrigin {
                kind: v1::InputOriginKind::Local as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        wire.identity = Some(v1::build_spec::Identity::Local(v1::LocalIdentity {
            local_id: inputs.local_id,
        }));
        wire.inputs = Some(build_inputs);
        let install = wire.encode_to_vec();
        core::validate_install_start(&start(&install, &run_id), &run_id, trusted, table.len)?;
        build_inputs = wire.inputs.take().context("missing local inputs")?;
        let install_key_inputs = build_inputs.encode_to_vec();
        table.blobs = std::mem::take(&mut build_inputs.objects);

        let mut sources = Vec::with_capacity(inputs.sources.len());
        for source in inputs.sources {
            sources.push(v1::Source {
                object_id: table.push(source.object)?,
                name: source.name,
                md5: source.md5.map(|hash| hash.to_vec()),
                origin: None,
            });
        }
        ensure!(
            table.len <= budget.disk_bytes,
            "local inputs exceed the usable disk budget"
        );
        build_inputs.sources = Some(v1::SourceList { entries: sources });
        build_inputs.objects = table.blobs;
        wire.inputs = Some(build_inputs);
        wire.recipe = inputs.recipe;
        wire.checks = Some(v1::CheckPolicy {
            recipe_checks: Some(recipe_checks),
            ..Default::default()
        });
        let build = wire.encode_to_vec();
        core::validate(&start(&build, &run_id), &run_id, trusted, table.len)?;

        let (fingerprint, selection) = resolve_profile(&install, &table.inputs[..install_objects])?;
        let mut digest = Sha256::new();
        if format == v1::RecipeFormat::Rpm {
            digest.update(b"obsr-install-key-v1\0");
        } else {
            digest.update(b"obsr-install-key-v2\0");
            digest.update(wire.format.to_le_bytes());
        }
        digest.update(fingerprint);
        digest.update(budget.root_bytes.to_le_bytes());
        digest.update(install_key_inputs);
        Ok((
            Self {
                key: digest.finalize().into(),
                format,
                install,
                build,
                objects: table.inputs,
                install_objects,
            },
            selection,
        ))
    }

    pub(super) fn prepare(&self, mode: LocalMode, session: &Session<'_>) -> Result<Prepared> {
        let (objects, body) = if mode == LocalMode::Install {
            (&self.objects[..self.install_objects], &self.install)
        } else {
            (self.objects.as_slice(), &self.build)
        };
        Prepared::freeze(body, objects, session.staging, session.cancellation)
    }
}

impl Prepared {
    pub(super) fn freeze(
        body: &[u8],
        objects: &[InputObject],
        staging: &Path,
        cancel: &LocalCancellation,
    ) -> Result<Self> {
        cancel.check()?;
        let mut spool = NamedTempFile::new_in(staging)?;
        let mut total = 0;
        let mut buffer = [0; 32 * 1024];
        for object in objects {
            let mut hash = Sha256::new();
            let mut offset = 0;
            while offset < object.size_bytes {
                cancel.check()?;
                let count = (object.size_bytes - offset).min(buffer.len() as u64) as usize;
                object.file.read_exact_at(&mut buffer[..count], offset)?;
                spool.write_all(&buffer[..count])?;
                hash.update(&buffer[..count]);
                offset += count as u64;
            }
            ensure!(
                object.file.metadata()?.len() == object.size_bytes
                    && <[u8; 32]>::from(hash.finalize()) == object.sha256,
                "local input size or SHA-256 changed"
            );
            total += offset;
        }
        // KVM requires a nonempty, whole-sector, read-only object disk.
        let padded = total
            .checked_next_multiple_of(512)
            .context("object disk size overflow")?;
        spool.as_file().set_len(padded.max(512))?;
        let (file, unlink) = spool.into_parts();
        let readonly = File::open(&unlink)?;
        drop(file);
        let run_id = format!("local-{}", hex::encode(root::nonce()?));
        Ok(Prepared {
            spec: LaunchSpec {
                start: start(body, &run_id),
                run_id,
            },
            disk: ObjectDisk {
                file: readonly,
                path: unlink,
            },
        })
    }
}

fn spec(
    profile: &TrustedProfile,
    budget: LocalBudget,
    format: v1::RecipeFormat,
    arch: String,
    target: v1::BuildTarget,
) -> v1::BuildSpec {
    v1::BuildSpec {
        format: format.into(),
        target: Some(target),
        build_arch: arch.clone(),
        target_arch: arch,
        profile: Some(v1::ExecutionProfile {
            profile_id: profile.id.clone(),
            isolation: profile.isolation as i32,
        }),
        required_features: vec!["input-v1".into()],
        limits: Some(v1::BuildLimits {
            budget: Some(v1::build_limits::Budget::StaticBudget(v1::StaticBudget {
                cpu_limit_millis: budget.cpu_millis,
                disk_bytes: budget.disk_bytes,
                memory_bytes: budget.memory_bytes,
                jobs: budget.jobs,
            })),
            wall_timeout_ms: budget.wall_timeout.as_millis() as u64,
            handshake_timeout_ms: budget.handshake_timeout.as_millis() as u64,
            heartbeat_timeout_ms: budget.heartbeat_timeout.as_millis() as u64,
            log_idle_timeout_ms: budget.log_idle_timeout.as_millis() as u64,
            max_log_bytes: budget.max_log_bytes,
            max_output_bytes: budget.max_output_bytes,
            max_output_files: budget.max_output_files,
        }),
        ..Default::default()
    }
}
