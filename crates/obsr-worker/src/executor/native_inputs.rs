//! Adapt verified worker inputs to the native builder's private wire format.

use std::{
    collections::{HashMap, hash_map::Entry},
    fs::{self, File, Permissions},
    io::{self, BufRead as _, BufReader, Read as _, Seek as _, Write as _},
    os::unix::fs::{FileExt as _, PermissionsExt as _},
    path::Path,
    sync::LazyLock,
};

use anyhow::{Context as _, Result, bail, ensure};
use md5::Md5;
use obsr_builder::{
    core::{PESIGN_HANDOFF_FEATURE, PESIGN_REPACKAGE_FEATURE, TrustedProfile, debian_arch},
    driver::Cancellation,
};
use obsr_buildrecipe::prjconf::BuildConfig;
use obsr_model::xml::{BuildInfo, buildinfo::BuildDependency};
use obsr_proto::builder::{MAX_FRAME_BYTES, PROTOCOL_MAJOR, PROTOCOL_MINOR, v1};
use obsr_storage_client::worker::DataPlaneError;
use prost::Message as _;
use rustix::fs::{Mode, OFlags, open};
use sha2::{Digest as _, Sha256};
use tempfile::NamedTempFile;

use super::{
    args::{BuildPlan, effective_engine},
    recipe::{MAX_RECIPE_BYTES, RecipeFeatures},
};
use crate::{
    cache::{digest_eq, digest_reader},
    inputs::{PreparedInputs, SOURCES},
    project_certificate::{
        FILE_NAME as PROJECT_CERTIFICATE_NAME, source_name_conflicts as certificate_name_conflicts,
    },
    project_public_key::{
        FILE_NAME as PROJECT_PUBLIC_KEY_NAME, source_name_conflicts as public_key_name_conflicts,
    },
};

const SECTOR: u64 = 512;
const MAX_OBJECTS: usize = 8_192;

pub(crate) struct NativeInputs {
    pub(crate) start: v1::Start,
    pub(crate) objects: NamedTempFile,
}

/// Checks assignment data before any source or package is downloaded.
pub(crate) fn validate(plan: &BuildPlan<'_>, arch: &str, project_boot: bool) -> Result<()> {
    let info = plan.info;
    let format = native_format(plan, arch)?;
    ensure!(
        info.project.is_some() && info.repository.is_some() && info.package.is_some(),
        "buildinfo lacks a build target"
    );
    ensure!(
        info.srcmd5.is_some() || info.verifymd5.is_some(),
        "buildinfo has no source checksum"
    );
    ensure!(
        info.reprorepoid.is_none() && info.reprojobid.is_none(),
        "_reproduciblecheck builds are not supported"
    );
    ensure!(
        info.system_paths.is_empty()
            && !info.build_dependencies.iter().any(|dep| {
                [dep.sysroot, dep.cbpreinstall, dep.cbinstall].contains(&Some(true))
            }),
        "cross builds are not supported"
    );
    ensure!(
        info.modules.is_empty()
            && info.modularity_package.is_none()
            && info.modularity_srcmd5.is_none()
            && info.modularity_macros.is_none()
            && info.modularity_label.is_none()
            && info.modularity_platform.is_none()
            && info.modularity_meta.is_none()
            && info.modularity_yaml.is_none(),
        "modularity is not supported"
    );
    ensure!(
        info.slsaprovenance != Some(true),
        "slsaprovenance is not supported"
    );
    ensure!(info.obsgendiff.is_none(), "obsgendiff is not supported");
    ensure!(
        info.preinstallimage.is_none(),
        "preinstallimage is not supported"
    );
    ensure!(
        info.image_types.is_empty()
            && info.container_paths.is_empty()
            && info.containerannotation.is_none(),
        "image mode is not supported"
    );
    if let Some(error) = info.error.as_deref().filter(|error| !error.is_empty()) {
        bail!("buildinfo reports an error: {error}");
    }
    ensure!(
        info.build_dependencies.len() <= MAX_OBJECTS - 2,
        "too many native build dependencies"
    );
    let mut names = HashMap::with_capacity(info.build_dependencies.len());
    for dep in &info.build_dependencies {
        let name = dep
            .name
            .as_deref()
            .context("build dependency has no name")?;
        ensure!(
            !name.is_empty()
                && !name.starts_with("__sysroot__")
                && !name.contains(['/', ':', '\\'])
                && !name.chars().any(|ch| ch.is_whitespace() || ch.is_control()),
            "invalid build dependency name {name:?}"
        );
        match names.entry(name) {
            Entry::Vacant(entry) => {
                entry.insert(dep);
            }
            Entry::Occupied(entry) => {
                ensure!(
                    project_boot && *entry.get() == dep && crate::inputs::frozen_startup(plan, dep),
                    "duplicate build dependency name"
                );
            }
        }
        ensure!(dep.hdrmd5.is_some(), "build dependency lacks a header MD5");
        ensure!(
            dep.repoarch
                .as_ref()
                .is_none_or(|arch| arch.as_str() != "src"),
            "additional source dependencies are not supported"
        );
        let binary = dep.binary.as_ref().map(|binary| binary.as_str());
        ensure!(
            binary.is_none_or(|name| crate::inputs::matches_binary_suffix(plan.dependencies, name)),
            "build dependency has the wrong native package format"
        );
        let dep_arch = dependency_arch(dep, name, binary, format)?;
        ensure!(
            dep_arch.is_none_or(|value| {
                !matches!(value, "src" | "nosrc")
                    && match format {
                        v1::RecipeFormat::Debian => value == "all" || value == debian_arch(arch),
                        v1::RecipeFormat::Arch => value == "any" || value == arch,
                        v1::RecipeFormat::Alpine => value == "noarch" || value == arch,
                        _ => true,
                    }
            }),
            "build dependency has an unsupported native architecture"
        );
        ensure!(
            dep.noinstall != Some(true)
                || ![dep.preinstall, dep.vminstall, dep.runscripts].contains(&Some(true)),
            "noinstall dependency requests native bootstrap"
        );
    }
    options(info, &plan.config, arch, format)?;
    Ok(())
}

fn native_format(plan: &BuildPlan<'_>, arch: &str) -> Result<v1::RecipeFormat> {
    let info = plan.info;
    ensure!(
        info.arch
            .as_ref()
            .is_some_and(|target| target.as_str() == arch)
            && info.crossarch.is_none()
            && info
                .hostarch
                .as_ref()
                .is_none_or(|host| host.as_str() == arch),
        "native build requires the trusted native architecture"
    );
    let format = plan.format();
    ensure!(
        matches!(
            effective_engine(plan.dependencies, &plan.config),
            None | Some(b"build")
        ) && (format != v1::RecipeFormat::Arch
            || plan.config.buildengine.as_deref().is_none_or(|name| {
                matches!(name.as_slice(), b"" | b"0" | b"UNDEFINED" | b"build")
            })),
        "unsupported native build engine; use the default build engine"
    );
    Ok(format)
}

/// Pack one verified server assignment into an immutable, sector-aligned disk and a Start frame.
pub(crate) fn build(
    root: &Path,
    plan: &BuildPlan<'_>,
    prepared: &PreparedInputs,
    run: (&str, v1::ServerIdentity, &Cancellation),
    profile: &TrustedProfile,
    limits: v1::BuildLimits,
    max_input_bytes: u64,
) -> Result<NativeInputs> {
    check_cancellation(run.2)?;
    let info = plan.info;
    let arch = profile.architecture.as_str();
    let format = native_format(plan, arch)?;
    let mut options = options(info, &plan.config, arch, format)?;
    if plan.mode.is_followup() {
        options.baselibs = Some(false);
    }
    for dep in &prepared.dependencies {
        let binary = dep.binary.as_ref().map(|value| value.as_str());
        ensure!(
            binary.map_or(format == v1::RecipeFormat::Rpm, |binary| {
                crate::inputs::matches_binary_suffix(plan.dependencies, binary)
            }),
            "verified dependency has the wrong native package format"
        );
    }
    let target = target(info)?;
    let pesign = if plan.mode.is_followup() {
        Some(PESIGN_REPACKAGE_FEATURE)
    } else if prepared.recipe.needs_project_certificate {
        Some(PESIGN_HANDOFF_FEATURE)
    } else {
        None
    };
    if pesign.is_some() {
        ensure!(
            format == v1::RecipeFormat::Rpm
                && profile.isolation == v1::IsolationClass::Kvm
                && run.1.lane == v1::BuildLane::Primary as i32,
            "native runner does not support project certificate or pesign requests for this build"
        );
    }
    let expanded_config = plan.effective_config();
    let mut project_sources = [None; 2];
    for ((role, name, conflicts, needed, bytes), entry) in [
        (
            "project certificate",
            PROJECT_CERTIFICATE_NAME,
            certificate_name_conflicts as fn(&str) -> bool,
            !plan.mode.is_followup() && prepared.recipe.needs_project_certificate,
            prepared
                .project_certificate
                .as_ref()
                .map(|cert| cert.as_bytes()),
        ),
        (
            "project public key",
            PROJECT_PUBLIC_KEY_NAME,
            public_key_name_conflicts,
            prepared.recipe.needs_project_public_key,
            prepared
                .project_public_key
                .as_ref()
                .map(|key| key.as_bytes()),
        ),
    ]
    .into_iter()
    .zip(&mut project_sources)
    {
        if !needed {
            continue;
        }
        ensure!(
            format == v1::RecipeFormat::Rpm && profile.isolation == v1::IsolationClass::Kvm,
            "native runner does not support {role} requests for this build"
        );
        let bytes = bytes.with_context(|| format!("required native {role} is missing"))?;
        check_project_source_name(root, prepared, role, name, conflicts)?;
        *entry = Some((name, bytes));
    }
    let source_count = prepared.sources.len() + project_sources.iter().flatten().count();
    let object_count = source_count
        .saturating_add(prepared.dependencies.len())
        .saturating_add(1);
    ensure!(
        object_count <= MAX_OBJECTS,
        "too many native build input objects"
    );
    let root_capacity = match limits
        .budget
        .as_ref()
        .context("missing native build budget")?
    {
        v1::build_limits::Budget::Grant(grant) => {
            grant
                .charged
                .as_ref()
                .context("missing native resource charge")?
                .disk_bytes
        }
        v1::build_limits::Budget::StaticBudget(budget) => budget.disk_bytes,
    };
    let mut pack = ObjectDisk::new(root, max_input_bytes, root_capacity, object_count, run.2)?;
    let input_size = prepared
        .sources
        .iter()
        .map(|source| source.size)
        .chain(prepared.package_pins.values().map(|(size, _)| *size))
        .chain(
            project_sources
                .iter()
                .flatten()
                .map(|(_, bytes)| bytes.len() as u64),
        )
        .try_fold(expanded_config.len() as u64, u64::checked_add)
        .context("native input size overflows")?;
    pack.check_size(input_size)?;
    let mut sources = Vec::with_capacity(source_count);
    let mut packed_recipe = None;
    for source in &prepared.sources {
        let object_id = pack.file(&source.path, source.size, &source.sha256)?;
        sources.push(v1::Source {
            object_id,
            name: source.name.clone(),
            md5: Some(md5(&source.md5)?),
            origin: None,
        });
        if source.name == plan.name {
            packed_recipe = Some(pack.inspect_recipe(source.size)?);
        }
    }
    let packed_recipe = packed_recipe.context("native recipe is missing")?;
    ensure!(
        packed_recipe.needs_project_certificate == prepared.recipe.needs_project_certificate,
        "native recipe project certificate requirement changed"
    );
    ensure!(
        packed_recipe.needs_project_public_key == prepared.recipe.needs_project_public_key,
        "native recipe project public key requirement changed"
    );
    for (name, bytes) in project_sources.into_iter().flatten() {
        sources.push(v1::Source {
            object_id: pack.bytes(bytes)?,
            name: name.to_owned(),
            md5: Some(Md5::digest(bytes).to_vec()),
            // Distinguish the worker-supplied file from the pinned OBS source listing.
            origin: Some(v1::InputOrigin {
                kind: v1::InputOriginKind::InternalObs.into(),
                ..Default::default()
            }),
        });
    }
    let expanded_config_object_id = pack.bytes(&expanded_config)?;
    let mut dependencies = Vec::with_capacity(prepared.dependencies.len());
    for dep in &prepared.dependencies {
        let name = dep
            .name
            .as_deref()
            .context("verified dependency has no name")?;
        let path = prepared
            .packages
            .get(name)
            .context("missing verified package file")?;
        let (size, sha256) = prepared
            .package_pins
            .get(name)
            .context("missing verified package pin")?;
        let object_id = pack.file(path, *size, sha256)?;
        if format == v1::RecipeFormat::Debian
            && !(profile.isolation == v1::IsolationClass::Kvm
                && crate::inputs::startup_reference(dep))
        {
            // KVM checks boot packages during project selection so malformed
            // startup material is reported at the project boot input stage.
            pack.check_debian_archive(*size)?;
        }
        dependencies.push(dependency(info, dep, format, object_id)?);
    }
    let install = install(&dependencies, profile)?;
    let (objects, disk) = pack.finish()?;
    let source_origin = v1::InputOrigin {
        kind: v1::InputOriginKind::InternalObs.into(),
        project: Some(target.project.clone()),
        repository: None,
        package: Some(target.package.clone()),
        flavor: target.flavor.clone(),
        repository_arch: None,
    };
    let spec = v1::BuildSpec {
        run_id: run.0.to_owned(),
        identity: Some(v1::build_spec::Identity::Server(run.1)),
        target: Some(target),
        build_arch: arch.to_owned(),
        target_arch: arch.to_owned(),
        format: format.into(),
        recipe: plan.name.to_owned(),
        inputs: Some(v1::BuildInputs {
            sources: Some(v1::SourceList { entries: sources }),
            expanded_config_object_id: Some(expanded_config_object_id),
            dependencies: Some(v1::DependencyList {
                entries: dependencies,
            }),
            objects,
            srcmd5: info.srcmd5.as_ref().map(ToString::to_string),
            verifymd5: info.verifymd5.as_ref().map(ToString::to_string),
            install: Some(install),
            source_origin: Some(source_origin),
        }),
        options: Some(options),
        checks: Some(v1::CheckPolicy {
            recipe_checks: Some(info.check.unwrap_or(true)),
            ..Default::default()
        }),
        profile: Some(v1::ExecutionProfile {
            profile_id: profile.id.clone(),
            isolation: profile.isolation.into(),
        }),
        limits: Some(limits),
        required_features: std::iter::once("input-v1")
            .chain(pesign)
            .map(str::to_owned)
            .collect(),
    };
    Ok(NativeInputs {
        start: encode(spec)?,
        objects: disk,
    })
}

fn check_project_source_name(
    root: &Path,
    prepared: &PreparedInputs,
    role: &str,
    name: &str,
    conflicts: fn(&str) -> bool,
) -> Result<()> {
    ensure!(
        !prepared
            .sources
            .iter()
            .any(|source| conflicts(&source.name)),
        "native source conflicts with reserved {role} {name}"
    );
    let path = root.join(SOURCES).join(name);
    match fs::symlink_metadata(path) {
        Ok(_) => bail!("native source conflicts with reserved {role} {name}"),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("checking native {role} source path")),
    }
}

fn encode(mut spec: v1::BuildSpec) -> Result<v1::Start> {
    // The frame cap covers the outer envelope, not just BuildSpec's bytes.
    ensure!(
        spec.encoded_len() <= MAX_FRAME_BYTES,
        "native build specification exceeds the frame limit"
    );
    let bytes = spec.encode_to_vec();
    let envelope = v1::Envelope {
        major: PROTOCOL_MAJOR,
        minor: PROTOCOL_MINOR,
        run_id: std::mem::take(&mut spec.run_id),
        seq: 1,
        body: Some(v1::envelope::Body::Start(v1::Start {
            spec_sha256: Sha256::digest(&bytes).to_vec(),
            spec: bytes,
        })),
    };
    ensure!(
        envelope.encoded_len() <= MAX_FRAME_BYTES,
        "native build Start exceeds the frame limit"
    );
    let Some(v1::envelope::Body::Start(start)) = envelope.body else {
        unreachable!("the envelope was constructed with Start");
    };
    Ok(start)
}

fn target(info: &BuildInfo) -> Result<v1::BuildTarget> {
    let package = info.package.as_ref().context("buildinfo has no package")?;
    let (package, flavor) = split_package(package.as_str());
    Ok(v1::BuildTarget {
        project: info
            .project
            .as_ref()
            .context("buildinfo has no project")?
            .to_string(),
        repository: info
            .repository
            .as_ref()
            .context("buildinfo has no repository")?
            .to_string(),
        package: package.to_owned(),
        flavor: flavor.map(str::to_owned),
    })
}

fn split_package(package: &str) -> (&str, Option<&str>) {
    package
        .rsplit_once(':')
        .filter(|(package, _)| !matches!(*package, "_product" | "_patchinfo"))
        .map_or((package, None), |(package, flavor)| (package, Some(flavor)))
}

fn md5(value: &str) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 16];
    hex::decode_to_slice(value, &mut bytes).context("invalid verified input MD5")?;
    Ok(bytes)
}

fn dependency(
    info: &BuildInfo,
    dep: &BuildDependency,
    format: v1::RecipeFormat,
    object_id: u64,
) -> Result<v1::Dependency> {
    let name = dep
        .name
        .as_deref()
        .context("verified dependency has no name")?;
    let binary = dep.binary.as_ref().map(|binary| binary.as_str());
    let arch = dependency_arch(dep, name, binary, format)?;
    let (package, flavor) = dep.package.as_ref().map_or((None, None), |name| {
        let (package, flavor) = split_package(name.as_str());
        (Some(package.to_owned()), flavor.map(str::to_owned))
    });
    let project = dep.project.as_ref().map(ToString::to_string);
    let repository = dep.repository.as_ref().map(ToString::to_string);
    let public = info.paths.iter().any(|path| {
        path.project == project
            && path.repository == repository
            && path.url.as_ref().is_some_and(|url| !url.is_empty())
    });
    Ok(v1::Dependency {
        object_id,
        nevra: Some(v1::Nevra {
            name: name.to_owned(),
            epoch: dep.epoch.clone(),
            version: dep.version.clone(),
            release: dep.release.clone(),
            arch: arch.map(str::to_owned),
        }),
        binary: binary.map(str::to_owned),
        hdrmd5: dep
            .hdrmd5
            .as_ref()
            .map(|value| md5(value.as_str()))
            .transpose()?,
        origin: Some(v1::InputOrigin {
            kind: if public {
                v1::InputOriginKind::PublicObs
            } else {
                v1::InputOriginKind::InternalObs
            }
            .into(),
            project,
            repository,
            package,
            flavor,
            repository_arch: dep.repoarch.as_ref().map(ToString::to_string),
        }),
        flags: Some(v1::DependencyFlags {
            preinstall: dep.preinstall,
            vminstall: dep.vminstall,
            runscripts: dep.runscripts,
            noinstall: dep.noinstall,
            installonly: dep.installonly,
            notmeta: dep.notmeta,
            sysroot: dep.sysroot,
            cbpreinstall: dep.cbpreinstall,
            cbinstall: dep.cbinstall,
        }),
        srcmd5: dep.srcmd5.as_ref().map(ToString::to_string),
    })
}

fn dependency_arch<'a>(
    dep: &'a BuildDependency,
    name: &str,
    binary: Option<&'a str>,
    format: v1::RecipeFormat,
) -> Result<Option<&'a str>> {
    let arch = dep.arch.as_ref().map(|arch| arch.as_str());
    if format != v1::RecipeFormat::Debian {
        return Ok(arch);
    }
    let file_arch = binary.and_then(|file| debian_file_arch(file, name));
    let pinned_arch = arch.map(debian_arch);
    ensure!(
        pinned_arch
            .zip(file_arch)
            .is_none_or(|(pin, actual)| pin == actual),
        "verified Debian dependency filename conflicts with the buildinfo architecture"
    );
    Ok(pinned_arch.or(file_arch))
}

fn debian_file_arch<'a>(binary: &'a str, package: &str) -> Option<&'a str> {
    let rest = binary
        .strip_suffix(".deb")?
        .strip_prefix(package)?
        .strip_prefix('_')?;
    let (version, arch) = rest.split_once('_')?;
    if version.is_empty() || arch.is_empty() {
        return None;
    }
    Some(debian_arch(arch))
}

fn install(dependencies: &[v1::Dependency], profile: &TrustedProfile) -> Result<v1::InstallPlan> {
    let mut preinstall = v1::BootstrapList::default();
    let mut vminstall = v1::BootstrapList::default();
    let mut runscripts = v1::BootstrapList::default();
    for dep in dependencies {
        if let Some(flags) = &dep.flags {
            for (flag, list) in [
                (flags.preinstall, &mut preinstall),
                (flags.vminstall, &mut vminstall),
                (flags.runscripts, &mut runscripts),
            ] {
                if flag == Some(true) {
                    ensure!(
                        flags.noinstall != Some(true),
                        "noinstall dependency requests native bootstrap"
                    );
                    list.object_ids.push(dep.object_id);
                }
            }
        }
    }
    // An explicit empty runscripts list must not inherit preinstall.
    Ok(v1::InstallPlan {
        order_basis: v1::InstallOrderBasis::PackageMetadata.into(),
        bootstrap_profile: Some(v1::BootstrapProfile {
            profile_id: profile.bootstrap_id.clone(),
            sha256: profile.bootstrap_sha256.to_vec(),
        }),
        preinstall: Some(preinstall),
        vminstall: Some(vminstall),
        runscripts: Some(runscripts),
    })
}

fn options(
    info: &BuildInfo,
    config: &BuildConfig,
    arch: &str,
    format: v1::RecipeFormat,
) -> Result<v1::BuildOptions> {
    let active = |name| config.buildflag(name).filter(|flag| flag.is_truthy());
    let engine_flag: &[u8] = match format {
        v1::RecipeFormat::Rpm => b"buildengine.spec",
        v1::RecipeFormat::Debian => b"buildengine.dsc",
        v1::RecipeFormat::Arch => b"buildengine.arch",
        v1::RecipeFormat::Alpine => b"buildengine.apk",
        _ => bail!("unsupported native recipe format"),
    };
    if let Some(warning) = config.warnings.first() {
        bail!("unsupported native project configuration: {warning}");
    }
    for flag in &config.buildflags {
        let name = flag
            .as_slice()
            .split(|&byte| byte == b':')
            .next()
            .unwrap_or_default();
        ensure!(
            matches!(name, b"maxjobs" | b"nodisturl" | b"setvcs") || name == engine_flag,
            "unsupported native project build flag: {}",
            String::from_utf8_lossy(name)
        );
    }
    ensure!(
        info.ccache
            .as_deref()
            .is_none_or(|value| matches!(value, "" | "0"))
            && info.nodbgpkgs != Some(true)
            && info.nosrcpkgs != Some(true)
            && info.preinstall_dependencies.is_empty()
            && !info
                .build_dependencies
                .iter()
                .any(|dep| dep.annotation.is_some())
            && config.target.is_none()
            && config.hostarch.is_none()
            && config.order.is_empty()
            && config
                .singleexport
                .as_ref()
                .is_none_or(|value| value.is_empty()),
        "unsupported native build options"
    );
    let max_jobs = active(b"maxjobs")
        .map(|flag| {
            std::str::from_utf8(flag.as_bytes())?
                .parse::<u32>()
                .context("invalid native maxjobs")
        })
        .transpose()?;
    let macros = macros(config, arch)?;
    if format != v1::RecipeFormat::Rpm {
        ensure!(
            macros.is_empty()
                && info.debuginfo != Some(true)
                && active(b"setvcs").is_none()
                && config.release_templates.is_none()
                && config.releaseprg.is_none()
                && config.releasesuffix.is_none()
                && (format != v1::RecipeFormat::Arch
                    || config.buildflag(engine_flag).is_none_or(|flag| {
                        matches!(flag.as_bytes(), b"" | b"0" | b"UNDEFINED" | b"build")
                    })),
            "unsupported native non-RPM build options or engine; use the default build engine"
        );
        return Ok(v1::BuildOptions {
            release: info.release.clone(),
            buildtime: info.buildtime.filter(|&time| time != 0),
            reason: info.reason.clone(),
            tools: max_jobs.map(|max_jobs| v1::BuildToolConfig {
                max_jobs: Some(max_jobs),
                debian: None,
            }),
            ..Default::default()
        });
    }
    Ok(v1::BuildOptions {
        release: info.release.clone(),
        buildtime: info.buildtime.filter(|&time| time != 0),
        disturl: info
            .disturl
            .as_ref()
            .filter(|value| !value.is_empty() && active(b"nodisturl").is_none())
            .cloned(),
        vcs: info
            .vcs
            .as_ref()
            .filter(|value| !value.is_empty() && active(b"setvcs").is_some())
            .cloned(),
        reason: info.reason.clone(),
        macros,
        debug: info.debuginfo,
        changelog: Some(true),
        baselibs: Some(true),
        tools: max_jobs.map(|max_jobs| v1::BuildToolConfig {
            max_jobs: Some(max_jobs),
            debian: None,
        }),
    })
}

fn macros(config: &BuildConfig, arch: &str) -> Result<Vec<v1::MacroDefinition>> {
    // Do not pass the parser's built-in preprocessing definitions as project options.
    static DEFAULT_COUNT: LazyLock<usize> = LazyLock::new(|| BuildConfig::default().macros.len());
    let mut definitions: Vec<v1::MacroDefinition> = Vec::new();
    let mut by_name: HashMap<&str, usize> = HashMap::new();
    if let Some(value) = config.optflags.get(arch.as_bytes()) {
        record_macro(
            &mut definitions,
            &mut by_name,
            "optflags",
            std::str::from_utf8(value.as_slice())?,
        )?;
    }
    for line in &config.macros[*DEFAULT_COUNT..] {
        let line = std::str::from_utf8(line.as_slice())?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let (name, value) = line
            .strip_prefix("%define ")
            .and_then(|definition| definition.trim_start().split_once(char::is_whitespace))
            .context("unsupported native RPM project macro directive")?;
        record_macro(&mut definitions, &mut by_name, name, value.trim_start())?;
    }
    Ok(definitions)
}

fn record_macro<'a>(
    definitions: &mut Vec<v1::MacroDefinition>,
    by_name: &mut HashMap<&'a str, usize>,
    name: &'a str,
    value: &str,
) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            && !matches!(
                name,
                "_target_cpu"
                    | "_target_os"
                    | "_topdir"
                    | "_sourcedir"
                    | "_rpmdir"
                    | "_srcrpmdir"
                    | "_disable_source_fetch"
                    | "_srcdefattr"
                    | "_smp_build_ncpus"
                    | "jobs"
                    | "_smp_mflags"
                    | "disturl"
            ),
        "unsupported native RPM project macro name: {name}"
    );
    ensure!(
        !value.is_empty() && !value.contains(['\n', '\r', '\0']),
        "unsupported native RPM project macro value"
    );
    if let Some(&index) = by_name.get(name) {
        value.clone_into(&mut definitions[index].value);
    } else {
        by_name.insert(name, definitions.len());
        definitions.push(v1::MacroDefinition {
            name: name.to_owned(),
            value: value.to_owned(),
        });
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
#[error("native input packing stopped: {0:?}")]
struct PackingStopped(v1::StopReason);

fn check_cancellation(cancellation: &Cancellation) -> std::result::Result<(), PackingStopped> {
    cancellation
        .reason()
        .map_or(Ok(()), |reason| Err(PackingStopped(reason)))
}

struct ObjectDisk<'a> {
    file: NamedTempFile,
    objects: Vec<v1::Blob>,
    len: u64,
    cap: u64,
    root_capacity: u64,
    cancellation: &'a Cancellation,
}

impl<'a> ObjectDisk<'a> {
    fn new(
        root: &Path,
        cap: u64,
        root_capacity: u64,
        count: usize,
        cancellation: &'a Cancellation,
    ) -> Result<Self> {
        ensure!(
            cap >= SECTOR,
            "native object disk limit is smaller than one sector"
        );
        Ok(Self {
            file: tempfile::Builder::new()
                .prefix(".native-objects-")
                .tempfile_in(root)?,
            objects: Vec::with_capacity(count),
            len: 0,
            cap,
            root_capacity,
            cancellation,
        })
    }

    fn check_size(&self, size: u64) -> Result<u64> {
        let end = self
            .len
            .checked_add(size)
            .context("native input size overflows")?;
        ensure!(
            end <= self.root_capacity,
            "native inputs exceed the guest writable root"
        );
        ensure!(
            aligned_disk_size(end).is_some_and(|len| len <= self.cap),
            "native object disk exceeds its byte limit"
        );
        Ok(end)
    }

    fn file(&mut self, path: &Path, size: u64, expected: &str) -> Result<u64> {
        check_cancellation(self.cancellation)?;
        let end = self.check_size(size)?;
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let source = File::from(fd);
        let meta = source.metadata()?;
        if !meta.is_file() || meta.len() != size {
            return Err(DataPlaneError::DigestMismatch)
                .context("verified input is not a regular file of the pinned size");
        }
        let mut remaining = size;
        let copied = digest_reader::<Sha256>(source, |bytes| {
            check_cancellation(self.cancellation).map_err(io::Error::other)?;
            remaining = remaining
                .checked_sub(bytes.len() as u64)
                .ok_or_else(|| io::Error::other("verified input grew during native packing"))?;
            self.file.write_all(bytes)
        });
        // Keep the typed reason at the adapter boundary, rather than nesting
        // it inside the digest reader's I/O error.
        check_cancellation(self.cancellation)?;
        let (digest, read) = copied?;
        if read != size || !digest_eq(&digest, expected) {
            return Err(DataPlaneError::DigestMismatch)
                .context("verified input changed during native packing");
        }
        Ok(self.append(end, digest.to_vec()))
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<u64> {
        let end = self.check_size(bytes.len() as u64)?;
        let mut digest = Sha256::new();
        for chunk in bytes.chunks(64 * 1024) {
            check_cancellation(self.cancellation)?;
            self.file.write_all(chunk)?;
            digest.update(chunk);
        }
        Ok(self.append(end, digest.finalize().to_vec()))
    }

    fn append(&mut self, end: u64, sha256: Vec<u8>) -> u64 {
        let id = self.objects.len() as u64 + 1;
        self.objects.push(v1::Blob {
            id,
            disk_offset: self.len,
            size_bytes: end - self.len,
            sha256,
        });
        self.len = end;
        id
    }

    fn check_debian_archive(&self, size: u64) -> Result<()> {
        let mut magic = [0; b"!<arch>\n".len()];
        ensure!(
            size >= magic.len() as u64,
            "verified Debian dependency is not an ar archive"
        );
        self.file
            .as_file()
            .read_exact_at(&mut magic, self.len - size)?;
        ensure!(
            &magic == b"!<arch>\n",
            "verified Debian dependency is not an ar archive"
        );
        Ok(())
    }

    fn inspect_recipe(&mut self, size: u64) -> Result<RecipeFeatures> {
        ensure!(
            size != 0 && size <= MAX_RECIPE_BYTES,
            "native recipe is empty or exceeds the builder size limit"
        );
        self.file.seek(io::SeekFrom::Start(self.len - size))?;
        let mut recipe = BufReader::new((&mut self.file).take(size));
        let mut line = Vec::new();
        let mut features = RecipeFeatures::default();
        while recipe.read_until(b'\n', &mut line)? != 0 {
            check_cancellation(self.cancellation)?;
            std::str::from_utf8(&line).context("native recipe is not UTF-8")?;
            features.inspect_line(&line)?;
            ensure!(
                !features.needs_binaries,
                "native builder does not support requested OBS recipe inputs"
            );
            line.clear();
        }
        Ok(features)
    }

    fn finish(self) -> Result<(Vec<v1::Blob>, NamedTempFile)> {
        check_cancellation(self.cancellation)?;
        self.file
            .as_file()
            .set_len(aligned_disk_size(self.len).context("native object disk size overflows")?)?;
        self.file
            .as_file()
            .set_permissions(Permissions::from_mode(0o400))?;
        let (writer, path) = self.file.into_parts();
        drop(writer);
        let reader = File::open(&path)?;
        Ok((self.objects, NamedTempFile::from_parts(reader, path)))
    }
}

fn aligned_disk_size(len: u64) -> Option<u64> {
    len.max(1).div_ceil(SECTOR).checked_mul(SECTOR)
}

#[cfg(test)]
mod tests;
