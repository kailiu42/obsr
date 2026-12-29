//! Resolve public native inputs and pin verified bytes for offline builds.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use obsr_builder::core::is_arch_binary;
use obsr_builder::local::{
    Dependency, InputObject, InstallFlags, PublicInputs, PublicOrigin, Source,
};
use obsr_model::types::IsolationPolicy;
use obsr_model::xml::{BuildInfo, buildinfo::BuildDependency};
use obsr_osc_core::auth::Authenticator;
use obsr_osc_core::local_build::{deps, recipe};
use obsr_osc_core::remote::build::LogTarget;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, open, openat, statat};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

const LOCK_MAGIC: &[u8] = b"OSCNATIVE\0\x02";
const MAX_LOCK_BYTES: u64 = 32 * 1024 * 1024;
const MAX_UPLOAD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_INPUTS: usize = 8_192;
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK);
const DIR_FLAGS: OFlags = FILE_FLAGS.union(OFlags::DIRECTORY);

pub(super) const fn format(kind: recipe::Kind) -> &'static str {
    match kind {
        recipe::Kind::Rpm => "rpm",
        recipe::Kind::Debian => "deb",
        recipe::Kind::Arch => "arch",
        recipe::Kind::Alpine => "apk",
    }
}

pub(super) fn kind(format: &str) -> Result<recipe::Kind> {
    match format {
        "rpm" => Ok(recipe::Kind::Rpm),
        "deb" => Ok(recipe::Kind::Debian),
        "arch" => Ok(recipe::Kind::Arch),
        "apk" => Ok(recipe::Kind::Alpine),
        _ => bail!("unsupported native build format {format:?}"),
    }
}

/// Translate repository architecture aliases to the native executor's host name.
pub(super) fn architecture(kind: recipe::Kind, arch: &str) -> &str {
    match (kind, arch) {
        (recipe::Kind::Debian, "amd64") => "x86_64",
        (recipe::Kind::Debian, "arm64") => "aarch64",
        (recipe::Kind::Debian, "ppc64el") => "ppc64le",
        (_, arch) => arch,
    }
}

fn compatible_arch(kind: recipe::Kind, reported: &str, arch: &str) -> bool {
    architecture(kind, reported) == arch
        || reported == "noarch"
        || matches!(
            (kind, reported),
            (recipe::Kind::Debian, "all") | (recipe::Kind::Arch, "any")
        )
}

fn matches_binary(kind: recipe::Kind, name: &str) -> bool {
    match kind {
        recipe::Kind::Rpm => {
            name.ends_with(".rpm")
                && ![".src.rpm", ".nosrc.rpm", ".patch.rpm"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
        }
        recipe::Kind::Debian => name.ends_with(".deb"),
        recipe::Kind::Arch => is_arch_binary(name),
        recipe::Kind::Alpine => name.ends_with(".apk"),
    }
}

pub(super) struct InputRequest<'a> {
    pub target: LogTarget<'a>,
    pub checkout: &'a Path,
    pub recipe: &'a recipe::Recipe,
    pub config: &'a [u8],
    pub options: deps::DependencyOptions<'a>,
    pub snapshot: &'a Path,
    pub local_id: &'a str,
    pub policy: IsolationPolicy,
    pub profile_id: &'a str,
    pub package: &'a str,
    pub flavor: Option<&'a str>,
    pub authenticator: &'a Authenticator,
    pub auth_scope: &'a str,
}

#[derive(Debug, Serialize, Deserialize)]
struct Snapshot {
    identity: [u8; 32],
    config: String,
    policy: IsolationPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check: Option<bool>,
    profile_id: String,
    recipe: String,
    sources: Vec<SourcePin>,
    packages: Vec<PackagePin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    boot_composition: Option<[u8; 32]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Content {
    size: u64,
    sha256: [u8; 32],
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SourcePin {
    name: String,
    content: Content,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PackagePin {
    name: String,
    epoch: Option<String>,
    version: Option<String>,
    release: Option<String>,
    arch: String,
    binary: String,
    hdrmd5: Option<[u8; 16]>,
    project: String,
    repository: String,
    package: String,
    repository_arch: String,
    preinstall: bool,
    vminstall: bool,
    noinstall: bool,
    installonly: bool,
    notmeta: bool,
    runscripts: bool,
    content: Content,
}

/// Metadata needed to select an offline recipe and executor before revalidating the inputs.
#[derive(Debug)]
pub(super) struct OfflineMetadata {
    pub(super) config: Vec<u8>,
    pub(super) policy: IsolationPolicy,
    pub(super) profile_id: String,
}

/// Read the pinned metadata without resolving sources or cached packages.
pub(super) fn offline_metadata(path: &Path) -> Result<OfflineMetadata> {
    let snapshot = load_lock(path)?;
    Ok(OfflineMetadata {
        config: snapshot.config.into_bytes(),
        policy: snapshot.policy,
        profile_id: snapshot.profile_id,
    })
}

#[derive(Default, Debug)]
pub(super) struct BootLock {
    pending: Option<Snapshot>,
    expected: Option<[u8; 32]>,
}

impl BootLock {
    pub(super) fn verify(&self, actual: [u8; 32]) -> Result<()> {
        ensure!(
            self.expected.is_none_or(|expected| expected == actual),
            "--offline: project KVM boot composition differs from the trusted lock"
        );
        Ok(())
    }

    pub(super) async fn publish(
        self,
        path: &Path,
        composition: [u8; 32],
        authenticator: &Authenticator,
        scope: &str,
    ) -> Result<()> {
        if let Some(mut snapshot) = self.pending {
            snapshot.boot_composition = Some(composition);
            check_auth_scope(authenticator, scope).await?;
            save_lock(path, &snapshot)?;
        }
        Ok(())
    }
}

/// Resolve ordered, public build inputs without granting remote execution authority.
pub(super) async fn inputs(
    request: InputRequest<'_>,
) -> Result<(PublicInputs, BootLock, Option<bool>)> {
    let target = request.target;
    let kind = request.recipe.kind();
    let arch = architecture(kind, target.arch);
    ensure!(
        arch == super::host_arch() && arch == architecture(kind, request.options.build_arch),
        "native architecture {} does not match host architecture {}",
        target.arch,
        super::host_arch()
    );
    let config = str::from_utf8(request.config).context("native buildconfig is not UTF-8")?;
    ensure!(!config.trim().is_empty(), "native buildconfig is empty");
    let identity = identity(&request);
    let (recipe_name, sources) = collect_sources(request.checkout, request.recipe.path())?;
    let objects = request
        .options
        .cache_dir
        .join("native-objects")
        .join(deps::api_cache_key(request.options.api_url))
        .join("sha256");
    let mut config_file = tempfile::tempfile()?;
    config_file.write_all(request.config)?;
    let config_object = Content {
        size: request.config.len() as u64,
        sha256: Sha256::digest(request.config).into(),
    }
    .object(config_file);

    let kvm = request.profile_id == super::KVM_CACHE_PROFILE;
    let mut boot_lock = BootLock::default();
    let (dependencies, runscripts, check) = if let Some(remote) = request.options.remote {
        let upload = recipe_upload(kind, target, &recipe_name, &sources)?;
        let info = remote.build_info(target, Some(upload)).await?;
        check_auth_scope(request.authenticator, request.auth_scope).await?;
        let resolved = deps::BuildDependencies::parse(&info)?;
        validate_buildinfo(resolved.info(), kind, arch)?;
        let check = resolved.info().check;
        ensure!(
            resolved.info().build_dependencies.len() < MAX_INPUTS - sources.len(),
            "too many native input objects"
        );
        // Only RPM has an optional signature check. Archive formats always use
        // their buildinfo header checksum, including with --no-verify.
        let trusted = kind != recipe::Kind::Rpm || request.options.verify_signatures;
        let prepared = resolved.prepare(request.options, kind).await?;
        check_auth_scope(request.authenticator, request.auth_scope).await?;
        if trusted && !prepared.packages().is_empty() {
            fs::create_dir_all(&objects)
                .with_context(|| format!("create native cache at {}", objects.display()))?;
        }
        let mut pins = Vec::with_capacity(prepared.packages().len());
        let mut dependencies = Vec::with_capacity(prepared.packages().len());
        let mut runscripts = Vec::new();
        for package in prepared.packages() {
            let (pin, file) = stage_package(package, kind, arch, trusted.then_some(&objects))?;
            if pin.runscripts {
                runscripts.push(pin.name.clone());
            }
            if trusted {
                pins.push(pin.clone());
            }
            dependencies.push(pin.into_dependency(file));
        }
        check_auth_scope(request.authenticator, request.auth_scope).await?;
        if trusted {
            if !pins.is_empty() {
                File::open(&objects)?.sync_all()?;
            }
            let snapshot = Snapshot {
                identity,
                config: config.to_owned(),
                policy: request.policy,
                check,
                profile_id: request.profile_id.to_owned(),
                recipe: recipe_name.clone(),
                sources: sources.iter().map(SourcePin::from).collect(),
                packages: pins,
                boot_composition: None,
            };
            if kvm {
                boot_lock.pending = Some(snapshot);
            } else {
                save_lock(request.snapshot, &snapshot)?;
            }
        }
        (dependencies, runscripts, check)
    } else {
        let snapshot = load_lock(request.snapshot)?;
        ensure!(
            snapshot.policy == request.policy,
            "--offline: native input lock isolation policy is {}, expected {}; rerun without --offline",
            snapshot.policy.as_str(),
            request.policy.as_str()
        );
        ensure!(
            snapshot.profile_id == request.profile_id,
            "--offline: native input lock profile is {:?}, expected {:?}; rerun without --offline",
            snapshot.profile_id,
            request.profile_id
        );
        ensure!(
            snapshot.identity == identity
                && snapshot.config.as_bytes() == request.config
                && snapshot.recipe == recipe_name
                && snapshot.sources.len() == sources.len()
                && snapshot.sources.iter().zip(&sources).all(|(pin, source)| {
                    pin.name == source.name && pin.content == Content::from(&source.object)
                }),
            "--offline: native input lock no longer matches this target, recipe or its sources; rerun without --offline"
        );
        ensure!(
            snapshot.packages.len() < MAX_INPUTS - sources.len(),
            "--offline: too many native input objects in the lock; rerun without --offline"
        );
        if kvm {
            boot_lock.expected = Some(
                snapshot
                    .boot_composition
                    .context("--offline: native KVM input lock has no boot composition")?,
            );
        }
        let (dependencies, runscripts) = open_cached_packages(&objects, snapshot.packages)?;
        check_auth_scope(request.authenticator, request.auth_scope).await?;
        (dependencies, runscripts, snapshot.check)
    };

    let inputs = PublicInputs {
        local_id: request.local_id.to_owned(),
        project: target.project.to_owned(),
        repository: target.repository.to_owned(),
        package: request.package.to_owned(),
        flavor: request.flavor.map(str::to_owned),
        architecture: arch.to_owned(),
        recipe: recipe_name,
        config: Some(config_object),
        sources,
        dependencies,
        runscripts: Some(runscripts),
    };
    Ok((inputs, boot_lock, check))
}

async fn check_auth_scope(authenticator: &Authenticator, expected: &str) -> Result<()> {
    ensure!(
        authenticator.build_cache_scope().await? == expected,
        "API login changed while preparing native build inputs; retry with the intended account already authenticated"
    );
    Ok(())
}

fn identity(request: &InputRequest<'_>) -> [u8; 32] {
    let mut digest = Sha256::new();
    for part in [
        request.options.api_url.as_bytes(),
        request.auth_scope.as_bytes(),
        request.checkout.as_os_str().as_encoded_bytes(),
        request.recipe.path().as_os_str().as_encoded_bytes(),
        format(request.recipe.kind()).as_bytes(),
        request.target.project.as_bytes(),
        request.target.repository.as_bytes(),
        request.target.arch.as_bytes(),
        request.target.package.as_bytes(),
        request.local_id.as_bytes(),
        request.policy.as_str().as_bytes(),
        request.profile_id.as_bytes(),
        request.package.as_bytes(),
        request.flavor.unwrap_or_default().as_bytes(),
    ] {
        digest.update((part.len() as u64).to_le_bytes());
        digest.update(part);
    }
    digest.finalize().into()
}

fn validate_buildinfo(info: &BuildInfo, kind: recipe::Kind, arch: &str) -> Result<()> {
    for reported in [&info.arch, &info.legacy_arch, &info.hostarch]
        .into_iter()
        .flatten()
    {
        ensure!(
            architecture(kind, reported.as_str()) == arch,
            "buildinfo architecture {reported} is incompatible with native architecture {arch}"
        );
    }
    ensure!(
        info.crossarch.is_none() && info.system_paths.is_empty(),
        "native builds do not support cross-build inputs"
    );
    ensure!(
        info.container_paths.is_empty()
            && info.containerannotation.is_none()
            && info.image_types.is_empty()
            && info.preinstall_dependencies.is_empty()
            && info.modules.is_empty()
            && info.modularity_package.is_none()
            && info.modularity_macros.is_none()
            && info.modularity_meta.is_none()
            && info.modularity_yaml.is_none()
            && info.followupfile.is_none()
            && info
                .ccache
                .as_deref()
                .is_none_or(|value| matches!(value, "" | "0"))
            && info.debuginfo != Some(true)
            && info.nodbgpkgs != Some(true)
            && info.nosrcpkgs != Some(true),
        "buildinfo requests unsupported native build options"
    );
    let mut names = BTreeSet::new();
    let mut binaries = BTreeSet::new();
    for selection in &info.build_dependencies {
        let name = selection
            .name
            .as_deref()
            .context("buildinfo dependency has no name")?;
        ensure!(names.insert(name), "duplicate native dependency {name}");
        if let Some(binary) = &selection.binary {
            ensure!(
                binaries.insert(binary.as_str()),
                "duplicate native dependency filename {binary}"
            );
        }
        validate_selection(selection, kind, name, arch)?;
    }
    Ok(())
}

fn validate_selection(
    selection: &BuildDependency,
    kind: recipe::Kind,
    name: &str,
    arch: &str,
) -> Result<()> {
    ensure!(
        !name.starts_with("container:")
            && selection.annotation.is_none()
            && selection.srcmd5.is_none()
            && selection
                .repoarch
                .as_ref()
                .is_none_or(|value| value.as_str() != "src")
            && selection
                .binary
                .as_ref()
                .is_none_or(|value| matches_binary(kind, value.as_str())),
        "unsupported {} dependency {name}",
        format(kind)
    );
    ensure!(
        [
            selection.cbinstall,
            selection.cbpreinstall,
            selection.sysroot
        ]
        .into_iter()
        .all(|flag| flag != Some(true))
            && !name.starts_with("__sysroot__"),
        "unsupported cross-build or sysroot dependency flags on {name}"
    );
    ensure!(
        selection.noinstall != Some(true)
            || [
                selection.preinstall,
                selection.vminstall,
                selection.runscripts
            ]
            .into_iter()
            .all(|flag| flag != Some(true)),
        "noinstall dependency {name} requests native bootstrap or scriptlets"
    );
    if let Some(reported) = &selection.arch {
        ensure!(
            compatible_arch(kind, reported.as_str(), arch),
            "dependency {name} architecture {reported} is incompatible with native architecture {arch}"
        );
    }
    Ok(())
}

fn collect_sources(checkout: &Path, recipe_path: &Path) -> Result<(String, Vec<Source>)> {
    let relative = recipe_path
        .strip_prefix(checkout)
        .context("native recipe must be inside the checkout")?;
    let parent = relative.parent().context("native recipe has no parent")?;
    let recipe = relative
        .file_name()
        .and_then(|name| name.to_str())
        .context("native recipe has no UTF-8 basename")?
        .to_owned();
    let mut dir = open(checkout, DIR_FLAGS, Mode::empty())?;
    for component in parent.components() {
        let Component::Normal(name) = component else {
            bail!("native recipe must be inside the checkout");
        };
        dir = openat(&dir, name, DIR_FLAGS, Mode::empty())
            .context("open native recipe directory without following symlinks")?;
    }
    let mut sources = Vec::new();
    for entry in Dir::read_from(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_bytes().starts_with(b".") || entry.file_type() == FileType::Directory {
            continue;
        }
        let file_type =
            FileType::from_raw_mode(statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
        if file_type == FileType::Directory {
            continue;
        }
        let name = name
            .to_str()
            .context("native source filename is not UTF-8")?;
        ensure!(
            file_type == FileType::RegularFile,
            "native source {name:?} is not a regular file"
        );
        source_basename(name)?;
        ensure!(sources.len() < MAX_INPUTS - 1, "too many native sources");
        let file = File::from(
            openat(&dir, name, FILE_FLAGS, Mode::empty()).with_context(|| {
                format!("open native source {name:?} without following symlinks")
            })?,
        );
        let content = hash_file(&file, None, io::sink())
            .with_context(|| format!("check native source {name:?}"))?;
        sources.push(Source {
            name: name.to_owned(),
            object: content.object(file),
            md5: None,
        });
    }
    sources.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    let mut names = BTreeSet::new();
    for source in &sources {
        let name = source_basename(&source.name)?;
        ensure!(
            names.insert(name),
            "duplicate native source basename {name:?}"
        );
    }
    ensure!(
        sources
            .iter()
            .any(|source| source.name == recipe && source.object.size_bytes != 0),
        "native recipe {recipe:?} is missing or empty"
    );
    Ok((recipe, sources))
}

fn source_basename(name: &str) -> Result<&str> {
    fn safe(name: &str) -> bool {
        !matches!(name, "" | "." | "..")
            && !name.contains(['/', '\\'])
            && !name.chars().any(char::is_control)
            && name.len() <= 255
    }
    ensure!(safe(name), "invalid native source filename {name:?}");
    if let Some(output) = name.strip_prefix("_service:") {
        let (prefix, basename) = output
            .rsplit_once(':')
            .with_context(|| format!("invalid native service output name {name:?}"))?;
        ensure!(
            safe(basename)
                && prefix.split(':').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b".-_+".contains(&byte))
                        && !matches!(part, "." | "..")
                }),
            "invalid native service output name {name:?}"
        );
        Ok(basename)
    } else {
        Ok(name)
    }
}

fn recipe_upload(
    kind: recipe::Kind,
    target: LogTarget<'_>,
    recipe_name: &str,
    sources: &[Source],
) -> Result<Vec<u8>> {
    // The legacy archive helper reopens files by path. Give it a private snapshot
    // of only the recipe and its upload sidecars, never mutable checkout paths.
    let dir = tempfile::tempdir()?;
    let target_env = format!("_buildenv.{}.{}", target.repository, target.arch);
    let has_target_env = sources.iter().any(|source| source.name == target_env);
    let mut remaining = MAX_UPLOAD_BYTES;
    let mut stage = |source: &Source| -> Result<()> {
        remaining = remaining
            .checked_sub(source.object.size_bytes)
            .context("native recipe and upload sidecars exceed the upload limit")?;
        let content = hash_file(
            &source.object.file,
            Some(source.object.size_bytes),
            File::create(dir.path().join(&source.name))?,
        )?;
        ensure!(
            content.sha256 == source.object.sha256,
            "native upload source {:?} changed while preparing buildinfo",
            source.name
        );
        Ok(())
    };
    let recipe = sources
        .iter()
        .find(|source| source.name == recipe_name)
        .context("missing native recipe in the upload snapshot")?;
    stage(recipe)?;
    let recipe_path = dir.path().join(recipe_name);
    let debian_sources = if kind == recipe::Kind::Debian {
        recipe::debian_source_names(&recipe_path, &fs::read(&recipe_path)?)?
    } else {
        BTreeSet::new()
    };
    for source in sources {
        if source.name != recipe_name
            && (debian_sources.contains(&source.name)
                || source.name.ends_with(".inc")
                || source.name == "_service"
                || (source.name == "_buildenv" && !has_target_env)
                || source.name == target_env)
        {
            stage(source)?;
        }
    }
    let recipe = recipe::Recipes::explicit(recipe_path)?
        .select("", target.repository, Some(kind))?
        .context("missing native recipe in the upload snapshot")?;
    Ok(recipe.upload(target.repository, target.arch)?)
}

fn stage_package(
    package: &deps::PreparedDependency<'_>,
    kind: recipe::Kind,
    arch: &str,
    cache: Option<&Path>,
) -> Result<(PackagePin, File)> {
    let selection = package.selection;
    let binary = package
        .path
        .file_name()
        .and_then(|name| name.to_str())
        .context("native dependency cache entry has no filename")?;
    ensure!(
        cache.is_none()
            || kind != recipe::Kind::Rpm
            || package.rpm_signature == deps::RpmSignature::Verified,
        "refusing to cache an unverified RPM: {binary}"
    );
    let staging = match cache {
        Some(cache) => tempfile::tempdir_in(cache)?,
        None => tempfile::tempdir()?,
    };
    // Archive verifiers need the original basename and compression suffix.
    let staged = staging.path().join(binary);
    let file = open_regular(&package.path)?;
    let content = hash_file(&file, None, File::create(&staged)?)
        .with_context(|| format!("stage native dependency {binary}"))?;
    let verify = || -> Result<String> {
        if kind != recipe::Kind::Rpm {
            return Ok(package.verify_archived_copy(kind, &staged, arch, &content.sha256)?);
        }
        let binary_arch = binary
            .strip_suffix(".rpm")
            .and_then(|stem| stem.rsplit_once('.').map(|(_, arch)| arch))
            .context("native dependency filename has no RPM architecture")?;
        ensure!(
            selection
                .arch
                .as_ref()
                .is_none_or(|declared| declared.as_str() == binary_arch),
            "RPM filename and buildinfo architecture disagree"
        );
        package.verify_copy(&staged)?;
        Ok(binary_arch.to_owned())
    };
    let declared_arch =
        verify().with_context(|| format!("verify staged native dependency {binary}"))?;
    ensure!(
        compatible_arch(kind, &declared_arch, arch),
        "dependency {binary} is incompatible with native architecture {arch}"
    );
    let file = open_regular(&staged)?;
    if let Some(cache) = cache {
        file.sync_all()?;
        fs::rename(&staged, content.path(cache))
            .with_context(|| format!("publish native dependency {binary}"))?;
    }
    Ok((
        PackagePin {
            name: package.name.to_owned(),
            epoch: selection.epoch.clone(),
            version: selection.version.clone(),
            release: selection.release.clone(),
            arch: declared_arch,
            binary: binary.to_owned(),
            hdrmd5: selection
                .hdrmd5
                .as_ref()
                .map(|digest| decode_md5(digest.as_str()))
                .transpose()?,
            project: package.source.project.to_owned(),
            repository: package.source.repository.to_owned(),
            package: package.source.package.to_owned(),
            repository_arch: package.source.arch.to_owned(),
            preinstall: selection.preinstall == Some(true),
            vminstall: selection.vminstall == Some(true),
            noinstall: selection.noinstall == Some(true),
            installonly: selection.installonly == Some(true),
            notmeta: selection.notmeta == Some(true),
            runscripts: selection.runscripts == Some(true),
            content,
        },
        file,
    ))
}

fn decode_md5(text: &str) -> Result<[u8; 16]> {
    let chunks = text.as_bytes().as_chunks::<2>();
    ensure!(
        chunks.0.len() == 16 && chunks.1.is_empty(),
        "invalid dependency hdrmd5 length"
    );
    let mut digest = [0; 16];
    for (byte, pair) in digest.iter_mut().zip(chunks.0) {
        *byte = u8::from_str_radix(str::from_utf8(pair)?, 16)?;
    }
    Ok(digest)
}

fn open_cached_packages(
    cache: &Path,
    pins: Vec<PackagePin>,
) -> Result<(Vec<Dependency>, Vec<String>)> {
    let mut dependencies = Vec::with_capacity(pins.len());
    let mut runscripts = Vec::new();
    let mut failures = String::new();
    for pin in pins {
        let result = (|| -> Result<File> {
            let file = open_regular(&pin.content.path(cache))?;
            ensure!(
                hash_file(&file, Some(pin.content.size), io::sink())? == pin.content,
                "SHA-256 mismatch"
            );
            Ok(file)
        })();
        match result {
            Ok(file) => {
                if pin.runscripts {
                    runscripts.push(pin.name.clone());
                }
                dependencies.push(pin.into_dependency(file));
            }
            Err(error) => {
                writeln!(failures, "  {}: {error:#}", pin.binary)?;
            }
        }
    }
    ensure!(
        failures.is_empty(),
        "--offline cannot use these pinned native dependencies; rerun without --offline:\n{failures}"
    );
    Ok((dependencies, runscripts))
}

fn open_regular(path: &Path) -> Result<File> {
    let file = File::from(
        open(path, FILE_FLAGS, Mode::empty())
            .with_context(|| format!("open {} without following symlinks", path.display()))?,
    );
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    Ok(file)
}

fn hash_file(mut file: &File, expected_size: Option<u64>, mut copy: impl Write) -> Result<Content> {
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "input is not a regular file");
    let size = meta.len();
    ensure!(
        expected_size.is_none_or(|expected| expected == size),
        "size mismatch"
    );
    file.rewind()?;
    let mut hash = Sha256::new();
    let mut limit = file.take(size);
    let mut buffer = [0; 32 * 1024];
    loop {
        let read = limit.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hash.update(&buffer[..read]);
        copy.write_all(&buffer[..read])?;
    }
    ensure!(
        limit.limit() == 0 && limit.get_ref().metadata()?.len() == size,
        "input size changed while reading"
    );
    Ok(Content {
        size,
        sha256: hash.finalize().into(),
    })
}

impl Content {
    fn object(self, file: File) -> InputObject {
        InputObject {
            file,
            size_bytes: self.size,
            sha256: self.sha256,
        }
    }

    fn path(self, cache: &Path) -> PathBuf {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut name = String::with_capacity(self.sha256.len() * 2);
        for byte in self.sha256 {
            name.push(char::from(HEX[usize::from(byte >> 4)]));
            name.push(char::from(HEX[usize::from(byte & 15)]));
        }
        cache.join(name)
    }
}

impl From<&InputObject> for Content {
    fn from(object: &InputObject) -> Self {
        Self {
            size: object.size_bytes,
            sha256: object.sha256,
        }
    }
}

impl From<&Source> for SourcePin {
    fn from(source: &Source) -> Self {
        Self {
            name: source.name.clone(),
            content: Content::from(&source.object),
        }
    }
}

impl PackagePin {
    fn into_dependency(self, file: File) -> Dependency {
        Dependency {
            name: self.name,
            epoch: self.epoch,
            version: self.version,
            release: self.release,
            arch: Some(self.arch),
            binary: Some(self.binary),
            hdrmd5: self.hdrmd5,
            origin: PublicOrigin {
                project: Some(self.project),
                repository: Some(self.repository),
                package: Some(self.package),
                architecture: Some(self.repository_arch),
            },
            flags: InstallFlags {
                preinstall: self.preinstall,
                vminstall: self.vminstall,
                noinstall: self.noinstall,
                installonly: self.installonly,
                notmeta: self.notmeta,
            },
            object: self.content.object(file),
        }
    }
}

fn load_lock(path: &Path) -> Result<Snapshot> {
    (|| -> Result<Snapshot> {
        let file = open_regular(path)?;
        let length = file.metadata()?.len();
        ensure!(
            length <= MAX_LOCK_BYTES,
            "native input lock exceeds the size limit"
        );
        let mut buffer = Vec::with_capacity(usize::try_from(length)?);
        file.take(MAX_LOCK_BYTES + 1).read_to_end(&mut buffer)?;
        ensure!(
            buffer.len() as u64 == length,
            "native input lock changed size"
        );
        let (expected, data) = buffer
            .strip_prefix(LOCK_MAGIC)
            .and_then(|bytes| bytes.split_first_chunk::<32>())
            .context("incompatible native input lock format")?;
        ensure!(
            &<[u8; 32]>::from(Sha256::digest(data)) == expected,
            "native input lock SHA-256 mismatch"
        );
        Ok(serde_json::from_slice(data)?)
    })()
    .with_context(|| {
        format!(
            "--offline: cannot use native input lock {}; rerun without --offline",
            path.display()
        )
    })
}

fn save_lock(path: &Path, snapshot: &Snapshot) -> Result<()> {
    let parent = path
        .parent()
        .context("native input lock has no parent directory")?;
    let data = serde_json::to_vec(snapshot)?;
    ensure!(
        (LOCK_MAGIC.len() + 32 + data.len()) as u64 <= MAX_LOCK_BYTES,
        "native input lock exceeds the size limit"
    );
    fs::create_dir_all(parent)?;
    let mut staged = NamedTempFile::new_in(parent)?;
    staged.write_all(LOCK_MAGIC)?;
    staged.write_all(&Sha256::digest(&data))?;
    staged.write_all(&data)?;
    staged.as_file().sync_all()?;
    staged
        .persist(path)
        .with_context(|| format!("publish native input lock {}", path.display()))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use obsr_osc_core::{
        api::ApiClient,
        config::Config,
        remote::Remote,
        testing::{ScriptedServer, ScriptedStep},
    };

    use super::*;

    #[tokio::test]
    async fn recipe_checks_use_only_current_buildinfo_or_matching_offline_lock() -> Result<()> {
        const SPEC: &[u8] = b"Name: pkg\n";
        let arch = super::super::host_arch();
        let endpoint = format!("/build/P/standard/{arch}/pkg/_buildinfo");
        let buildinfo = |check: &str| {
            ScriptedStep::new(
                "POST",
                &endpoint,
                200,
                format!("<buildinfo>{check}</buildinfo>"),
            )
            .with_body(SPEC, false)
        };
        let server = ScriptedServer::start([
            buildinfo("<check>0</check>"),
            buildinfo("<check>1</check>"),
            buildinfo(""),
            buildinfo("<check>2</check>"),
            ScriptedStep::new("POST", &endpoint, 500, "buildinfo unavailable")
                .with_body(SPEC, false),
        ])
        .await;
        let work = tempfile::tempdir()?;
        let checkout = work.path().join("checkout");
        fs::create_dir(&checkout)?;
        let spec = checkout.join("pkg.spec");
        fs::write(&spec, SPEC)?;
        let recipe = recipe::Recipes::explicit(spec.clone())?
            .select("pkg", "standard", Some(recipe::Kind::Rpm))?
            .context("fixture recipe missing")?;
        let api = server.uri();
        let config_path = work.path().join("oscrc");
        fs::write(
            &config_path,
            format!("[general]\napiurl={api}\n[{api}]\nallow_http=1\noidc_token_store=file\n"),
        )?;
        let host = Config::load_with_env(Some(&config_path), None, &[], None, |_| None)?.active;
        let client = ApiClient::secondary(host.clone(), work.path().join("tokens"))?;
        let remote = Remote::new(&client, &host.apiurl)?;
        let authenticator = client.authenticator().context("missing authenticator")?;
        let auth_scope = authenticator.build_cache_scope().await?;
        let cache = work.path().join("cache");
        let snapshot = cache.join("input.lock");
        let request = |online: bool| InputRequest {
            target: LogTarget {
                project: "P",
                repository: "standard",
                arch,
                package: "pkg",
            },
            checkout: &checkout,
            recipe: &recipe,
            config: b"Type: spec\n",
            options: deps::DependencyOptions {
                remote: online.then_some(&remote),
                api_url: host.apiurl.as_str(),
                cache_dir: &cache,
                build_arch: arch,
                verify_signatures: true,
            },
            snapshot: &snapshot,
            local_id: "local",
            policy: IsolationPolicy::Any,
            profile_id: "podman:fixture",
            package: "pkg",
            flavor: None,
            authenticator,
            auth_scope: &auth_scope,
        };

        for expected in [Some(false), Some(true), None] {
            assert_eq!(inputs(request(true)).await?.2, expected);
            assert_eq!(inputs(request(false)).await?.2, expected);
        }
        // A snapshot with no check field has the original lock format.
        let original = fs::read(&snapshot)?;
        let data = &original[LOCK_MAGIC.len() + 32..];
        let json: serde_json::Value = serde_json::from_slice(data)?;
        assert!(json.get("check").is_none());

        for expected in ["invalid buildinfo", "500"] {
            let error = inputs(request(true))
                .await
                .expect_err("online errors must not fall back to the existing lock");
            assert!(format!("{error:#}").contains(expected), "{error:#}");
            assert_eq!(fs::read(&snapshot)?, original);
        }
        fs::write(spec, "Name: pkg\nVersion: 2\n")?;
        let error = inputs(request(false))
            .await
            .expect_err("changed source bytes must invalidate the lock");
        assert!(error.to_string().contains("no longer matches"), "{error:#}");
        server.verify().expect("offline must not contact the API");
        Ok(())
    }

    #[test]
    fn offline_preserves_each_profile_independently_of_write_order() -> Result<()> {
        use super::super::{offline_locks, profile_snapshot};

        let checkout = tempfile::tempdir()?;
        let spec = checkout.path().join("pkg.spec");
        fs::write(&spec, "Name: pkg\n")?;
        let recipes = recipe::Recipes::explicit(spec)?;
        let profiles = ["podman:fixture", "kvm:fixture"];
        for order in [[0, 1], [1, 0]] {
            let target = tempfile::tempdir()?;
            for index in order {
                let profile = profiles[index];
                save_lock(
                    &profile_snapshot(target.path(), "rpm", profile),
                    &Snapshot {
                        identity: [0; 32],
                        config: format!("Type: spec\n# {profile}"),
                        policy: IsolationPolicy::Any,
                        check: None,
                        profile_id: profile.into(),
                        recipe: "pkg.spec".into(),
                        sources: Vec::new(),
                        packages: Vec::new(),
                        boot_composition: None,
                    },
                )?;
            }
            let (_, locks) = offline_locks(target.path(), &recipes, "x86_64")?;
            for profile in profiles {
                let locked = locks
                    .iter()
                    .find(|lock| lock.profile_id == profile)
                    .context("the other backend's write replaced this profile")?;
                assert_eq!(locked.config, format!("Type: spec\n# {profile}").as_bytes());
            }
        }
        Ok(())
    }

    fn pin(name: &str, bytes: &[u8]) -> PackagePin {
        PackagePin {
            name: name.to_owned(),
            epoch: None,
            version: Some("1".into()),
            release: Some("1".into()),
            arch: "noarch".into(),
            binary: format!("{name}-1-1.noarch.rpm"),
            hdrmd5: None,
            project: "Deps".into(),
            repository: "standard".into(),
            package: name.to_owned(),
            repository_arch: "x86_64".into(),
            preinstall: false,
            vminstall: false,
            noinstall: false,
            installonly: false,
            notmeta: false,
            runscripts: false,
            content: Content {
                size: bytes.len() as u64,
                sha256: Sha256::digest(bytes).into(),
            },
        }
    }

    #[test]
    fn offline_reports_every_missing_or_modified_rpm() -> Result<()> {
        let cache = tempfile::tempdir()?;
        let missing = pin("missing", b"first");
        let corrupt = pin("corrupt", b"right");
        fs::write(corrupt.content.path(cache.path()), b"wrong")?;
        let error = open_cached_packages(cache.path(), vec![missing, corrupt])
            .expect_err("both cache objects are unusable")
            .to_string();
        assert!(error.contains("missing-1-1.noarch.rpm"), "{error}");
        assert!(
            error.contains("corrupt-1-1.noarch.rpm: SHA-256 mismatch"),
            "{error}"
        );
        Ok(())
    }

    #[test]
    fn checkout_cannot_materialize_sources_through_symlinks() -> Result<()> {
        let checkout = tempfile::tempdir()?;
        let outside = tempfile::NamedTempFile::new()?;
        let recipe = checkout.path().join("pkg.spec");
        fs::write(&recipe, b"Name: pkg")?;
        symlink(outside.path(), checkout.path().join("source.tar"))?;
        let error = collect_sources(checkout.path(), &recipe)
            .expect_err("symlink would expose a file outside the checkout")
            .to_string();
        assert!(error.contains("source.tar"), "{error}");
        Ok(())
    }

    #[test]
    fn offline_rejects_missing_policy_and_version_one_locks() -> Result<()> {
        let workspace = tempfile::tempdir()?;
        let lock = workspace.path().join("native.lock");
        let snapshot = Snapshot {
            identity: [0; 32],
            config: "BinaryType: rpm\n".into(),
            policy: IsolationPolicy::Any,
            check: None,
            profile_id: "test-profile".into(),
            recipe: "pkg.spec".into(),
            sources: Vec::new(),
            packages: Vec::new(),
            boot_composition: None,
        };
        let mut value = serde_json::to_value(snapshot)?;
        let fields = value.as_object_mut().context("lock must be an object")?;
        fields.remove("policy");
        let write_lock = |magic: &[u8], value: &serde_json::Value| -> Result<()> {
            let data = serde_json::to_vec(value)?;
            let mut file = File::create(&lock)?;
            file.write_all(magic)?;
            file.write_all(&Sha256::digest(&data))?;
            file.write_all(&data)?;
            Ok(())
        };

        write_lock(LOCK_MAGIC, &value)?;
        let error = offline_metadata(&lock).expect_err("a v2 lock must contain a policy");
        let error = format!("{error:#}");
        assert!(error.contains("missing field `policy`"), "{error}");
        assert!(error.contains("rerun without --offline"), "{error}");

        value
            .as_object_mut()
            .context("lock must be an object")?
            .remove("profile_id");
        write_lock(b"OSCNATIVE\0\x01", &value)?;
        let error = offline_metadata(&lock).expect_err("a v1 lock has no isolation metadata");
        let error = format!("{error:#}");
        assert!(
            error.contains("incompatible native input lock format"),
            "{error}"
        );
        assert!(error.contains("rerun without --offline"), "{error}");
        Ok(())
    }

    #[tokio::test]
    async fn offline_rejects_changed_policy_profile_or_materialized_source() -> Result<()> {
        use obsr_osc_core::config::Config;

        let workspace = tempfile::tempdir()?;
        let checkout = workspace.path().join("checkout");
        fs::create_dir(&checkout)?;
        let recipe_path = checkout.join("pkg.spec");
        let patch = checkout.join("fix.patch");
        fs::write(&recipe_path, b"Name: pkg")?;
        fs::write(&patch, b"original")?;
        let recipe = recipe::Recipes::explicit(recipe_path.clone())?
            .select("pkg", "standard", Some(recipe::Kind::Rpm))?
            .context("select test recipe")?;
        let lock = workspace.path().join("native.lock");
        let config = b"BinaryType: rpm\n";
        let arch = super::super::host_arch();
        let api_url = "https://obs.example";
        let host = Config::load_with_env(
            None,
            Some(api_url),
            &["oidc_token_store=file".into()],
            None,
            |_| None,
        )?
        .active;
        let authenticator = Authenticator::new(
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            host,
            workspace.path().join("auth"),
        )
        .without_ci_env();
        let auth_scope = authenticator.build_cache_scope().await?;
        let request = || InputRequest {
            target: LogTarget {
                project: "Project",
                repository: "standard",
                package: "pkg",
                arch,
            },
            checkout: &checkout,
            recipe: &recipe,
            config,
            options: deps::DependencyOptions {
                remote: None,
                api_url,
                cache_dir: workspace.path(),
                build_arch: arch,
                verify_signatures: true,
            },
            snapshot: &lock,
            local_id: "test",
            policy: IsolationPolicy::Vm,
            profile_id: "test-profile",
            package: "pkg",
            flavor: None,
            authenticator: &authenticator,
            auth_scope: &auth_scope,
        };
        let (name, sources) = collect_sources(&checkout, &recipe_path)?;
        let mut snapshot = Snapshot {
            identity: identity(&request()),
            config: str::from_utf8(config)?.to_owned(),
            policy: IsolationPolicy::Vm,
            check: Some(false),
            profile_id: "test-profile".into(),
            recipe: name,
            sources: sources.iter().map(SourcePin::from).collect(),
            packages: Vec::new(),
            boot_composition: None,
        };
        save_lock(&lock, &snapshot)?;
        let metadata = offline_metadata(&lock)?;
        assert_eq!(metadata.config.as_slice(), config);
        assert_eq!(metadata.policy, IsolationPolicy::Vm);
        assert_eq!(metadata.profile_id, "test-profile");
        let (input, _, checks) = inputs(request()).await?;
        assert_eq!(input.recipe, "pkg.spec");
        assert_eq!(checks, Some(false));

        let kvm_request = || InputRequest {
            profile_id: super::super::KVM_CACHE_PROFILE,
            ..request()
        };
        let mut kvm_snapshot = load_lock(&lock)?;
        kvm_snapshot.profile_id = kvm_request().profile_id.into();
        kvm_snapshot.identity = identity(&kvm_request());
        save_lock(&lock, &kvm_snapshot)?;
        let error = inputs(kvm_request())
            .await
            .expect_err("legacy KVM locks have no trusted composition");
        assert!(error.to_string().contains("has no boot composition"));

        let composition = [42; 32];
        BootLock {
            pending: Some(kvm_snapshot),
            expected: None,
        }
        .publish(&lock, composition, &authenticator, &auth_scope)
        .await?;
        let (_, boot_lock, checks) = inputs(kvm_request()).await?;
        assert_eq!(checks, Some(false));
        boot_lock.verify(composition)?;
        let error = boot_lock
            .verify([43; 32])
            .expect_err("a different KVM composition cannot use the lock");
        assert!(error.to_string().contains("differs from the trusted lock"));

        snapshot.policy = IsolationPolicy::Any;
        save_lock(&lock, &snapshot)?;
        let error = inputs(request())
            .await
            .expect_err("different policy must be rejected even with the original identity")
            .to_string();
        assert!(
            error.contains("isolation policy is any, expected vm"),
            "{error}"
        );
        let error = inputs(InputRequest {
            policy: IsolationPolicy::Any,
            ..request()
        })
        .await
        .expect_err("even a matching policy field must be covered by the lock identity")
        .to_string();
        assert!(error.contains("no longer matches this target"), "{error}");

        snapshot.policy = IsolationPolicy::Vm;
        snapshot.profile_id.push_str("-other");
        save_lock(&lock, &snapshot)?;
        let error = inputs(request())
            .await
            .expect_err("profile must match exactly even with the original identity")
            .to_string();
        assert!(
            error.contains(r#"profile is "test-profile-other", expected "test-profile""#),
            "{error}"
        );

        snapshot.profile_id.truncate("test-profile".len());
        save_lock(&lock, &snapshot)?;
        fs::write(&patch, b"modified")?;
        let error = inputs(request())
            .await
            .expect_err("same-length patch change must invalidate the lock")
            .to_string();
        assert!(error.contains("recipe or its sources"), "{error}");
        Ok(())
    }
}
