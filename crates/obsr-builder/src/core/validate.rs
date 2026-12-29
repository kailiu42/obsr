// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{HashMap, HashSet};

use obsr_proto::{
    MAX_PROJECT_CERTIFICATE_PEM_BYTES, MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES,
    builder::{MAX_FRAME_BYTES, v1},
    dataplane::validate_result_name,
};
use sha2::{Digest, Sha256};

use super::{
    Bootstrap, Budget, MAX_INPUT_COUNT, ValidationError, checked_span,
    limits::validate_budget,
    manifest::{ProjectMaterial, has_project_material_origin, verify_source_manifest},
    order,
};

/// Required-feature names understood by this builder.
pub const SUPPORTED_FEATURES: &[&str] = &[
    INPUT_FEATURE,
    PESIGN_HANDOFF_FEATURE,
    PESIGN_REPACKAGE_FEATURE,
];
const INPUT_FEATURE: &str = "input-v1";

/// Collect upstream RPM BRP signing requests and their follow-up recipe.
pub const PESIGN_HANDOFF_FEATURE: &str = "pesign-handoff-v1";
/// Run an authenticated RPM signing follow-up without creating a new handoff.
pub const PESIGN_REPACKAGE_FEATURE: &str = "pesign-repackage-v1";

#[cfg(target_os = "linux")]
pub(crate) const BASE_FEATURES: &[&str] = &[INPUT_FEATURE];
pub(crate) const PESIGN_RECIPE: &str = "pesign-repackage.spec";
pub(crate) const PESIGN_REQUEST_SUFFIX: &str = ".cpio.rsasign";
const PESIGN_SIGNATURE_SUFFIX: &str = ".cpio.rsasign.sig";

const MAX_IDENTIFIER_BYTES: usize = 255;
const MAX_TEXT_BYTES: usize = 4_096;

/// Execution and bootstrap identities supplied by the trusted caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProfile {
    /// Expected execution profile identifier.
    pub id: String,
    /// Expected bootstrap profile identifier.
    pub bootstrap_id: String,
    /// Trusted bootstrap profile digest.
    pub bootstrap_sha256: [u8; 32],
    /// Required isolation class, never chosen by recipe options.
    pub isolation: v1::IsolationClass,
    /// Native architecture of the isolated executor.
    pub architecture: String,
}

/// A source object ready to be verified and materialized.
#[derive(Debug, PartialEq, Eq)]
pub struct ValidatedSource {
    /// Reference to the SHA-256-pinned object.
    pub object_id: u64,
    /// Safe staging basename after OBS service prefix removal.
    pub name: String,
    /// OBS compatibility digest, in addition to the object's SHA-256.
    pub md5: Option<[u8; 16]>,
}

/// Native inputs with checked references, limits, and execution selectors.
#[derive(Debug)]
pub struct ValidatedSpec {
    spec: v1::BuildSpec,
    budget: Budget,
    sources: Vec<ValidatedSource>,
    recipe_index: Option<usize>,
    bootstrap: Bootstrap,
}

impl ValidatedSpec {
    /// Return the decoded spec with its wire-level optional fields intact.
    #[must_use]
    pub const fn spec(&self) -> &v1::BuildSpec {
        &self.spec
    }

    pub(crate) fn pesign_handoff(&self) -> bool {
        self.spec
            .required_features
            .iter()
            .any(|name| name == PESIGN_HANDOFF_FEATURE)
    }

    /// Return resource ceilings and project-capped jobs.
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }

    /// Return staging source names in the order supplied in the spec.
    #[must_use]
    pub fn sources(&self) -> &[ValidatedSource] {
        &self.sources
    }

    /// Return the recipe's staging basename, not its prefixed OBS name.
    #[must_use]
    pub fn recipe(&self) -> &str {
        &self.sources[self
            .recipe_index
            .expect("build validation requires a recipe")]
        .name
    }

    /// Return the effective bootstrap directive values.
    #[must_use]
    pub const fn bootstrap(&self) -> &Bootstrap {
        &self.bootstrap
    }

    /// Derive install order without changing the selected dependencies.
    ///
    /// Prerequisites and returned indices refer to the original dependency
    /// list. Equal-priority entries retain input order; an unresolved cycle
    /// tail is left in input order for the native transaction.
    ///
    /// # Errors
    /// Rejects a graph of the wrong size or an out-of-range prerequisite.
    pub fn order(&self, prerequisites: &[Vec<usize>]) -> Result<Vec<usize>, ValidationError> {
        order::stable_order(self.dependencies(), prerequisites)
    }

    /// Return the validated source listing's OBS compatibility verification.
    ///
    /// This verifies the source metadata, not the files themselves; the driver
    /// must still verify every object's SHA-256 and any individual source MD5.
    ///
    /// # Errors
    /// Rejects an invalid listing when the spec supplies a manifest digest.
    pub fn verify_source_manifest(&self) -> Result<(), ValidationError> {
        verify_source_manifest(self.inputs())
    }

    /// Return dependencies listed as available to the recipe, in original order.
    pub fn recipe_dependencies(&self) -> impl Iterator<Item = (usize, &v1::Dependency)> {
        self.dependencies().iter().enumerate().filter(|(_, dep)| {
            order::installable(dep)
                && !dep
                    .flags
                    .as_ref()
                    .is_some_and(|flags| flags.installonly == Some(true))
        })
    }

    /// Return dependencies tracked in result metadata, independently of installation.
    pub fn metadata_dependencies(&self) -> impl Iterator<Item = (usize, &v1::Dependency)> {
        self.dependencies().iter().enumerate().filter(|(_, dep)| {
            !dep.flags
                .as_ref()
                .is_some_and(|flags| flags.notmeta == Some(true))
        })
    }

    fn inputs(&self) -> &v1::BuildInputs {
        self.spec
            .inputs
            .as_ref()
            .expect("validated BuildSpec always has inputs")
    }

    fn dependencies(&self) -> &[v1::Dependency] {
        dependencies(self.inputs())
    }
}

/// Infer the native recipe format from a safe OBS source basename.
///
/// OBS service prefixes are stripped before interpreting the basename.
#[must_use]
pub fn recipe_format(recipe: &str) -> Option<v1::RecipeFormat> {
    let basename = source_basename(recipe).ok()?;
    if basename == "PKGBUILD" {
        return Some(v1::RecipeFormat::Arch);
    }
    if basename == "APKBUILD" {
        return Some(v1::RecipeFormat::Alpine);
    }
    let (name, extension) = basename.rsplit_once('.')?;
    if name.is_empty() {
        return None;
    }
    match extension {
        "spec" => Some(v1::RecipeFormat::Rpm),
        "dsc" => Some(v1::RecipeFormat::Debian),
        _ => None,
    }
}

/// Identify compressed Arch binary packages accepted by OBS.
#[must_use]
pub fn is_arch_binary(name: &str) -> bool {
    name.rsplit_once(".pkg.tar.")
        .is_some_and(|(stem, suffix)| !stem.is_empty() && matches!(suffix, "gz" | "xz" | "zst"))
}

/// Translate an OBS architecture alias to its Debian package architecture.
#[must_use]
pub fn debian_arch(architecture: &str) -> &str {
    match architecture {
        "noarch" => "all",
        "x86_64" => "amd64",
        "i486" | "i586" | "i686" => "i386",
        "aarch64" => "arm64",
        "armv4l" | "armv5l" | "armv6l" | "armv7el" => "armel",
        "armv7hl" | "armv7l" => "armhf",
        "ppc" => "powerpc",
        "ppc64le" => "ppc64el",
        _ => architecture,
    }
}

/// Verify the exact Start bytes, then validate the decoded native snapshot.
///
/// # Errors
/// Rejects a bad digest, malformed spec, missing or unsupported inputs, invalid
/// limits, and profiles not matching the trusted configuration. This does not
/// read any object bytes or confer authority over a scheduler lease.
pub fn validate(
    start: &v1::Start,
    run_id: &str,
    profile: &TrustedProfile,
    object_len: u64,
) -> Result<ValidatedSpec, ValidationError> {
    validate_start(start, run_id, profile, object_len, false)
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_install_start(
    start: &v1::Start,
    run_id: &str,
    profile: &TrustedProfile,
    object_len: u64,
) -> Result<ValidatedSpec, ValidationError> {
    validate_start(start, run_id, profile, object_len, true)
}

fn validate_start(
    start: &v1::Start,
    run_id: &str,
    profile: &TrustedProfile,
    object_len: u64,
    install_only: bool,
) -> Result<ValidatedSpec, ValidationError> {
    if !frame_len_allowed(start.spec.len()) {
        return Err(ValidationError::SpecTooLarge);
    }
    let expected: [u8; 32] = start
        .spec_sha256
        .as_slice()
        .try_into()
        .map_err(|_| ValidationError::SpecDigest)?;
    let actual: [u8; 32] = Sha256::digest(&start.spec).into();
    if expected != actual {
        return Err(ValidationError::SpecDigest);
    }
    let spec = start.decode_spec(run_id, SUPPORTED_FEATURES)?;
    let local = validate_identity(&spec)?;
    let format = match v1::RecipeFormat::try_from(spec.format) {
        Ok(
            format @ (v1::RecipeFormat::Rpm
            | v1::RecipeFormat::Debian
            | v1::RecipeFormat::Arch
            | v1::RecipeFormat::Alpine),
        ) => format,
        _ => return Err(ValidationError::Unsupported("recipe format")),
    };
    if !install_only && recipe_format(&spec.recipe) != Some(format) {
        return Err(ValidationError::Invalid("recipe filename or format"));
    }
    validate_profile(&spec, profile, format)?;
    validate_options(spec.options.as_ref(), spec.checks.as_ref(), format)?;
    let budget = validate_budget(
        required(spec.limits.as_ref(), "limits")?,
        spec.options.as_ref(),
    )?;
    let inputs = required(spec.inputs.as_ref(), "inputs")?;
    let objects = object_table(&inputs.objects, object_len)?;
    if let Some(id) = inputs.expanded_config_object_id {
        object(&objects, id, "expanded config")?;
    }
    validate_origin(
        required(inputs.source_origin.as_ref(), "source origin")?,
        local,
    )?;
    revision(inputs.srcmd5.as_deref())?;
    revision(inputs.verifymd5.as_deref())?;
    let (sources, recipe_index) = if install_only {
        if !local
            || !spec.recipe.is_empty()
            || inputs.sources.is_some()
            || inputs.srcmd5.is_some()
            || inputs.verifymd5.is_some()
        {
            return Err(ValidationError::Invalid(
                "local dependency-only installation",
            ));
        }
        (Vec::new(), None)
    } else {
        let (sources, recipe_index) = validate_sources(
            inputs,
            &spec.recipe,
            format,
            profile.isolation,
            local,
            &objects,
        )?;
        (sources, Some(recipe_index))
    };
    validate_pesign(&spec, profile, inputs, &objects)?;
    verify_source_manifest(inputs)?;
    let bootstrap = validate_install(inputs, profile, format, local, &objects)?;
    Ok(ValidatedSpec {
        spec,
        budget,
        sources,
        recipe_index,
        bootstrap,
    })
}

fn validate_pesign(
    spec: &v1::BuildSpec,
    profile: &TrustedProfile,
    inputs: &v1::BuildInputs,
    objects: &HashMap<u64, &v1::Blob>,
) -> Result<(), ValidationError> {
    let requires = |feature: &str| spec.required_features.iter().any(|name| name == feature);
    let handoff = requires(PESIGN_HANDOFF_FEATURE);
    let repackage = requires(PESIGN_REPACKAGE_FEATURE);
    if !handoff && !repackage {
        return Ok(());
    }
    if handoff == repackage
        || profile.isolation != v1::IsolationClass::Kvm
        || spec.format() != v1::RecipeFormat::Rpm
        || !matches!(
            &spec.identity,
            Some(v1::build_spec::Identity::Server(id)) if id.lane == v1::BuildLane::Primary as i32
        )
    {
        return Err(ValidationError::Unsupported(
            "pesign requires a primary KVM RPM build",
        ));
    }
    let sources = &required(inputs.sources.as_ref(), "pesign sources")?.entries;
    if handoff {
        if source_basename(&spec.recipe)? == PESIGN_RECIPE
            || !sources.iter().any(|source| {
                source.name == "_projectcert.crt" && has_project_material_origin(source)
            })
        {
            return Err(ValidationError::Invalid(
                "pesign handoff recipe or certificate",
            ));
        }
        return Ok(());
    }
    if spec.recipe != PESIGN_RECIPE
        || spec
            .options
            .as_ref()
            .is_some_and(|options| options.baselibs == Some(true))
    {
        return Err(ValidationError::Invalid(
            "pesign repackage recipe or options",
        ));
    }
    let mut requests = HashSet::new();
    let mut signatures = HashSet::new();
    let mut binary = false;
    for source in sources {
        let name = source_basename(&source.name)?;
        if name.chars().any(char::is_whitespace)
            || [
                ".key", ".p12", ".pfx", ".pkcs8", ".deb", ".ddeb", ".udeb", ".apk",
            ]
            .iter()
            .any(|suffix| name.ends_with(suffix))
            || name.contains(".pkg.tar.")
        {
            return Err(ValidationError::Invalid("pesign repackage source name"));
        }
        let archive = name.strip_suffix(".sig").unwrap_or(name);
        if let Some(stem) = archive.strip_suffix(PESIGN_REQUEST_SUFFIX) {
            if stem.is_empty()
                || source.name != name
                || validate_result_name(archive).is_err()
                || object(objects, source.object_id, "pesign archive")?.size_bytes == 0
            {
                return Err(ValidationError::Invalid("pesign repackage archive"));
            }
            let set = if name.ends_with(PESIGN_SIGNATURE_SUFFIX) {
                &mut signatures
            } else {
                &mut requests
            };
            unique(set, stem, "pesign repackage archive")?;
        } else if name.ends_with(".rpm") {
            if source.name != name
                || validate_result_name(name).is_err()
                || object(objects, source.object_id, "pesign RPM")?.size_bytes == 0
            {
                return Err(ValidationError::Invalid("pesign repackage RPM"));
            }
            binary |= !name.ends_with(".src.rpm") && !name.ends_with(".nosrc.rpm");
        } else if name.ends_with(".rsasign")
            || name.ends_with(".rsasign.sig")
            || (name.ends_with(".spec") && source.name != PESIGN_RECIPE)
            || (name == "_projectcert.crt" && !has_project_material_origin(source))
        {
            return Err(ValidationError::Invalid(
                "unexpected pesign repackage source",
            ));
        }
    }
    if !binary || requests.is_empty() || requests != signatures {
        return Err(ValidationError::Invalid(
            "pesign repackage RPM or archive inventory",
        ));
    }
    Ok(())
}

pub(super) const fn frame_len_allowed(len: usize) -> bool {
    len <= MAX_FRAME_BYTES
}

fn required<'a, T>(value: Option<&'a T>, field: &'static str) -> Result<&'a T, ValidationError> {
    value.ok_or(ValidationError::Invalid(field))
}

fn unique<T: Eq + std::hash::Hash>(
    set: &mut HashSet<T>,
    value: T,
    field: &'static str,
) -> Result<(), ValidationError> {
    if !set.insert(value) {
        return Err(ValidationError::Duplicate(field));
    }
    Ok(())
}

fn validate_identity(spec: &v1::BuildSpec) -> Result<bool, ValidationError> {
    use v1::build_spec::Identity;
    identifier(&spec.run_id, "run ID")?;
    let local = match required(spec.identity.as_ref(), "identity")? {
        Identity::Local(identity) => {
            identifier(&identity.local_id, "local build ID")?;
            true
        }
        Identity::Server(identity)
            if identity.job_id > 0
                && identity.attempt > 0
                && identity.lease_generation > 0
                && matches!(
                    v1::BuildLane::try_from(identity.lane),
                    Ok(v1::BuildLane::Primary | v1::BuildLane::Shadow)
                ) =>
        {
            false
        }
        Identity::Server(_) => return Err(ValidationError::Invalid("server identity")),
    };
    let target = required(spec.target.as_ref(), "target")?;
    identifier(&target.project, "target project")?;
    identifier(&target.repository, "target repository")?;
    identifier(&target.package, "target package")?;
    if let Some(flavor) = target.flavor.as_deref().filter(|flavor| !flavor.is_empty()) {
        identifier(flavor, "target flavor")?;
    }
    let mut features = HashSet::new();
    for feature in &spec.required_features {
        unique(&mut features, feature, "required feature")?;
    }
    Ok(local)
}

fn validate_profile(
    spec: &v1::BuildSpec,
    trusted: &TrustedProfile,
    format: v1::RecipeFormat,
) -> Result<(), ValidationError> {
    architecture(&spec.build_arch, "build architecture")?;
    if spec.build_arch != spec.target_arch
        || spec.build_arch != trusted.architecture
        || matches!(spec.build_arch.as_str(), "noarch" | "src" | "nosrc" | "any")
        || (format == v1::RecipeFormat::Debian && debian_arch(&spec.build_arch) == "all")
    {
        return Err(ValidationError::Unsupported("non-native architecture"));
    }
    let requested = required(spec.profile.as_ref(), "execution profile")?;
    identifier(&requested.profile_id, "execution profile ID")?;
    if requested.profile_id != trusted.id
        || requested.isolation != trusted.isolation as i32
        || trusted.isolation == v1::IsolationClass::Unspecified
    {
        return Err(ValidationError::Profile);
    }
    Ok(())
}

fn architecture(value: &str, field: &'static str) -> Result<(), ValidationError> {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(ValidationError::Invalid(field));
    }
    Ok(())
}

fn identifier(value: &str, field: &'static str) -> Result<(), ValidationError> {
    if value.len() > MAX_IDENTIFIER_BYTES
        || value.contains(['/', '\\'])
        || validate_result_name(value).is_err()
    {
        return Err(ValidationError::Invalid(field));
    }
    Ok(())
}

fn revision(value: Option<&str>) -> Result<(), ValidationError> {
    if value.is_some_and(|value| {
        !matches!(value.len(), 32 | 40 | 64) || !value.bytes().all(|byte| byte.is_ascii_hexdigit())
    }) {
        return Err(ValidationError::Invalid("source revision pin"));
    }
    Ok(())
}

fn validate_origin(origin: &v1::InputOrigin, local: bool) -> Result<(), ValidationError> {
    match v1::InputOriginKind::try_from(origin.kind) {
        Ok(v1::InputOriginKind::InternalObs) if local => {
            return Err(ValidationError::Invalid(
                "local input claims internal OBS origin",
            ));
        }
        Ok(
            v1::InputOriginKind::InternalObs
            | v1::InputOriginKind::PublicObs
            | v1::InputOriginKind::Local,
        ) => {}
        Ok(v1::InputOriginKind::Unspecified) | Err(_) => {
            return Err(ValidationError::Invalid("input origin kind"));
        }
    }
    for (value, field) in [
        (origin.project.as_deref(), "origin project"),
        (origin.repository.as_deref(), "origin repository"),
        (origin.package.as_deref(), "origin package"),
        (
            origin.flavor.as_deref().filter(|value| !value.is_empty()),
            "origin flavor",
        ),
    ] {
        if let Some(value) = value {
            identifier(value, field)?;
        }
    }
    if let Some(arch) = origin.repository_arch.as_deref() {
        architecture(arch, "origin repository architecture")?;
    }
    Ok(())
}

fn object_table(
    blobs: &[v1::Blob],
    object_len: u64,
) -> Result<HashMap<u64, &v1::Blob>, ValidationError> {
    if blobs.len() > MAX_INPUT_COUNT {
        return Err(ValidationError::Invalid("object table length"));
    }
    let mut table = HashMap::with_capacity(blobs.len());
    for blob in blobs {
        if blob.id == 0 || blob.sha256.len() != 32 {
            return Err(ValidationError::Invalid("object ID or SHA-256"));
        }
        if checked_span(blob.disk_offset, blob.size_bytes, object_len).is_none() {
            return Err(ValidationError::ObjectRange);
        }
        if table.insert(blob.id, blob).is_some() {
            return Err(ValidationError::Duplicate("object ID"));
        }
    }
    Ok(table)
}

fn object<'a>(
    table: &HashMap<u64, &'a v1::Blob>,
    id: u64,
    field: &'static str,
) -> Result<&'a v1::Blob, ValidationError> {
    table
        .get(&id)
        .copied()
        .ok_or(ValidationError::Reference(field))
}

pub(super) fn source_basename(name: &str) -> Result<&str, ValidationError> {
    fn check(name: &str) -> Result<(), ValidationError> {
        if name.len() > MAX_IDENTIFIER_BYTES
            || !super::manifest::is_flat_basename(name.as_bytes())
            || name.chars().any(char::is_control)
        {
            return Err(ValidationError::Invalid("source filename"));
        }
        Ok(())
    }

    check(name)?;
    let basename = if let Some(output) = name.strip_prefix("_service:") {
        let (prefix, basename) = output
            .rsplit_once(':')
            .ok_or(ValidationError::Invalid("source service prefix"))?;
        for component in prefix.split(':') {
            identifier(component, "source service prefix")?;
        }
        basename
    } else {
        name
    };
    check(basename)?;
    Ok(basename)
}

fn validate_sources(
    inputs: &v1::BuildInputs,
    recipe: &str,
    format: v1::RecipeFormat,
    isolation: v1::IsolationClass,
    local: bool,
    objects: &HashMap<u64, &v1::Blob>,
) -> Result<(Vec<ValidatedSource>, usize), ValidationError> {
    let raw = &required(inputs.sources.as_ref(), "source list")?.entries;
    if raw.len() > MAX_INPUT_COUNT {
        return Err(ValidationError::Invalid("source list length"));
    }
    let mut sources = Vec::with_capacity(raw.len());
    let mut names = HashSet::with_capacity(raw.len());
    let mut recipe_index = None;
    for source in raw {
        let blob = object(objects, source.object_id, "source")?;
        let name = source_basename(&source.name)?;
        unique(&mut names, name, "materialized source name")?;
        if let Some(origin) = &source.origin {
            validate_origin(origin, local)?;
        }
        let md5 = source
            .md5
            .as_deref()
            .map(<[u8; 16]>::try_from)
            .transpose()
            .map_err(|_| ValidationError::Invalid("source file MD5"))?;
        if let Some(material) = ProjectMaterial::for_name(name)
            && has_project_material_origin(source)
        {
            if source.name != name {
                return Err(ValidationError::Invalid("project material filename alias"));
            }
            let (max_bytes, invalid) = match material {
                ProjectMaterial::Certificate => {
                    if format != v1::RecipeFormat::Rpm {
                        return Err(ValidationError::Unsupported("non-RPM project certificate"));
                    }
                    (
                        MAX_PROJECT_CERTIFICATE_PEM_BYTES,
                        "project certificate object",
                    )
                }
                ProjectMaterial::PublicKey => {
                    if format != v1::RecipeFormat::Rpm || isolation != v1::IsolationClass::Kvm {
                        return Err(ValidationError::Unsupported(
                            "non-KVM RPM project public key",
                        ));
                    }
                    (
                        MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES,
                        "project public key object",
                    )
                }
            };
            if md5.is_none() || !(1..=max_bytes as u64).contains(&blob.size_bytes) {
                return Err(ValidationError::Invalid(invalid));
            }
        }
        if source.name == recipe {
            if blob.size_bytes == 0 {
                return Err(ValidationError::Invalid("empty recipe"));
            }
            recipe_index = Some(sources.len());
        }
        sources.push(ValidatedSource {
            object_id: source.object_id,
            name: name.to_owned(),
            md5,
        });
    }
    Ok((
        sources,
        recipe_index.ok_or(ValidationError::Invalid("recipe missing from sources"))?,
    ))
}

fn dependencies(inputs: &v1::BuildInputs) -> &[v1::Dependency] {
    inputs
        .dependencies
        .as_ref()
        .map_or(&[], |list| list.entries.as_slice())
}

fn validate_install(
    inputs: &v1::BuildInputs,
    profile: &TrustedProfile,
    format: v1::RecipeFormat,
    local: bool,
    objects: &HashMap<u64, &v1::Blob>,
) -> Result<Bootstrap, ValidationError> {
    let plan = required(inputs.install.as_ref(), "install plan")?;
    if plan.order_basis != v1::InstallOrderBasis::PackageMetadata as i32 {
        return Err(ValidationError::Unsupported("install order basis"));
    }
    let bootstrap = required(plan.bootstrap_profile.as_ref(), "bootstrap profile")?;
    identifier(&bootstrap.profile_id, "bootstrap profile ID")?;
    if bootstrap.profile_id != profile.bootstrap_id || bootstrap.sha256 != profile.bootstrap_sha256
    {
        return Err(ValidationError::Profile);
    }
    let original = dependencies(inputs);
    if original.len() > MAX_INPUT_COUNT {
        return Err(ValidationError::Invalid("dependency list length"));
    }
    let mut deps = HashMap::with_capacity(original.len());
    let mut names = HashSet::with_capacity(original.len());
    let mut binaries = HashSet::new();
    for dep in original {
        let name = validate_dependency(dep, format, &profile.architecture, local, objects)?;
        unique(&mut names, name, "dependency NEVRA name")?;
        if let Some(binary) = dep.binary.as_deref() {
            unique(&mut binaries, binary, "dependency filename")?;
        }
        if deps.insert(dep.object_id, dep).is_some() {
            return Err(ValidationError::Duplicate("dependency object ID"));
        }
    }
    order::bootstrap(
        plan,
        &deps,
        original,
        profile.isolation == v1::IsolationClass::Kvm,
    )
}

fn validate_dependency<'a>(
    dep: &'a v1::Dependency,
    format: v1::RecipeFormat,
    target_arch: &str,
    local: bool,
    objects: &HashMap<u64, &v1::Blob>,
) -> Result<&'a str, ValidationError> {
    let nevra = required(dep.nevra.as_ref(), "dependency NEVRA")?;
    if nevra.name.starts_with("__sysroot__")
        || dep.flags.as_ref().is_some_and(|flags| {
            [flags.sysroot, flags.cbpreinstall, flags.cbinstall].contains(&Some(true))
        })
    {
        return Err(ValidationError::Unsupported("CB or sysroot dependency"));
    }
    validate_nevra(nevra, format)?;
    if let Some(arch) = &nevra.arch {
        architecture(arch, "dependency architecture")?;
        if matches!(arch.as_str(), "src" | "nosrc") {
            return Err(ValidationError::Unsupported("source package dependency"));
        }
        if format == v1::RecipeFormat::Debian
            && debian_arch(arch) != "all"
            && debian_arch(arch) != debian_arch(target_arch)
        {
            return Err(ValidationError::Unsupported("non-native Debian dependency"));
        }
        if format == v1::RecipeFormat::Arch && arch != "any" && arch != target_arch {
            return Err(ValidationError::Unsupported("non-native Arch dependency"));
        }
        if format == v1::RecipeFormat::Alpine && arch != "noarch" && arch != target_arch {
            return Err(ValidationError::Unsupported("non-native Alpine dependency"));
        }
    }
    if let Some(binary) = &dep.binary {
        identifier(binary, "dependency filename")?;
        let valid = match format {
            v1::RecipeFormat::Rpm => {
                binary.ends_with(".rpm")
                    && ![".src.rpm", ".nosrc.rpm", ".patch.rpm"]
                        .into_iter()
                        .any(|suffix| binary.ends_with(suffix))
            }
            v1::RecipeFormat::Debian => binary.ends_with(".deb"),
            v1::RecipeFormat::Arch => is_arch_binary(binary),
            v1::RecipeFormat::Alpine => binary.ends_with(".apk"),
            _ => unreachable!("validated recipe format"),
        };
        if !valid {
            return Err(ValidationError::Invalid("dependency filename extension"));
        }
    }
    if dep.hdrmd5.as_ref().is_some_and(|digest| digest.len() != 16) {
        return Err(ValidationError::Invalid("dependency header MD5"));
    }
    let origin = required(dep.origin.as_ref(), "dependency origin")?;
    validate_origin(origin, local)?;
    if origin.repository_arch.as_deref() == Some("src") {
        return Err(ValidationError::Unsupported("extra source dependency"));
    }
    revision(dep.srcmd5.as_deref())?;
    if object(objects, dep.object_id, "dependency")?.size_bytes == 0 {
        return Err(ValidationError::Invalid("empty dependency object"));
    }
    Ok(&nevra.name)
}

fn validate_nevra(nevra: &v1::Nevra, format: v1::RecipeFormat) -> Result<(), ValidationError> {
    identifier(&nevra.name, "dependency NEVRA name")?;
    let debian = format == v1::RecipeFormat::Debian;
    let deb_char = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if nevra.name.contains(':')
        || (debian
            && (!nevra.name.bytes().next().is_some_and(deb_char)
                || !nevra
                    .name
                    .bytes()
                    .all(|byte| deb_char(byte) || matches!(byte, b'+' | b'-' | b'.'))))
    {
        return Err(ValidationError::Invalid("dependency NEVRA name"));
    }
    if nevra.epoch.as_ref().is_some_and(|epoch| {
        epoch.is_empty()
            || epoch.len() > MAX_IDENTIFIER_BYTES
            || !epoch.bytes().all(|byte| byte.is_ascii_digit())
    }) {
        return Err(ValidationError::Invalid("dependency epoch"));
    }
    for (value, field, is_version) in [
        (&nevra.version, "dependency version", true),
        (&nevra.release, "dependency release", false),
    ] {
        if let Some(value) = value {
            let valid = |byte: u8| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'.' | b'+' | b'~')
                    || (!debian && matches!(byte, b'_' | b'^'))
                    || (debian && is_version && matches!(byte, b'-' | b':'))
            };
            if value.is_empty()
                || value.len() > MAX_IDENTIFIER_BYTES
                || (debian && is_version && !value.as_bytes()[0].is_ascii_digit())
                || !value.bytes().all(valid)
            {
                return Err(ValidationError::Invalid(field));
            }
        }
    }
    Ok(())
}

fn validate_options(
    options: Option<&v1::BuildOptions>,
    checks: Option<&v1::CheckPolicy>,
    format: v1::RecipeFormat,
) -> Result<(), ValidationError> {
    if let Some(options) = options {
        validate_build_options(options, format)?;
    }
    if let Some(checks) = checks {
        if format != v1::RecipeFormat::Rpm && !checks.post_checks.is_empty() {
            return Err(ValidationError::Unsupported(
                "non-RPM post-build check policy",
            ));
        }
        let mut kinds = HashSet::new();
        for rule in &checks.post_checks {
            if !matches!(
                v1::CheckKind::try_from(rule.kind),
                Ok(v1::CheckKind::Postcheck
                    | v1::CheckKind::Rpmlint
                    | v1::CheckKind::FileValidation)
            ) || !matches!(
                v1::CheckSeverity::try_from(rule.severity),
                Ok(v1::CheckSeverity::Warn | v1::CheckSeverity::Fatal)
            ) {
                return Err(ValidationError::Unsupported("post-build check policy"));
            }
            unique(&mut kinds, rule.kind, "post-build check kind")?;
        }
    }
    Ok(())
}

fn validate_build_options(
    options: &v1::BuildOptions,
    format: v1::RecipeFormat,
) -> Result<(), ValidationError> {
    if let Some(debian) = options
        .tools
        .as_ref()
        .and_then(|tools| tools.debian.as_ref())
    {
        if format != v1::RecipeFormat::Debian {
            return Err(ValidationError::Unsupported("Debian tool options"));
        }
        validate_debian_tools(debian)?;
    }
    if format != v1::RecipeFormat::Rpm
        && (!options.macros.is_empty()
            || options.disturl.is_some()
            || options.vcs.is_some()
            || options.debug.is_some()
            || options.changelog.is_some()
            || options.baselibs.is_some())
    {
        return Err(ValidationError::Unsupported(
            "RPM options for a non-RPM build",
        ));
    }
    for text in [
        &options.release,
        &options.disturl,
        &options.vcs,
        &options.reason,
    ]
    .into_iter()
    .flatten()
    {
        if text.len() > MAX_TEXT_BYTES || text.chars().any(char::is_control) {
            return Err(ValidationError::Invalid("build option"));
        }
    }
    if options.buildtime.is_some_and(|time| time > i64::MAX as u64) {
        return Err(ValidationError::Invalid("build time"));
    }
    let mut names = HashSet::new();
    for definition in &options.macros {
        if definition.name.is_empty()
            || definition.name.len() > MAX_IDENTIFIER_BYTES
            || !definition
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || definition.value.len() > MAX_TEXT_BYTES
            || definition.value.contains('\0')
        {
            return Err(ValidationError::Invalid("RPM macro definition"));
        }
        unique(&mut names, definition.name.as_str(), "RPM macro name")?;
    }
    Ok(())
}

fn validate_debian_tools(tools: &v1::DebianToolConfig) -> Result<(), ValidationError> {
    let valid_first = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let mut profiles = HashSet::new();
    let mut profile_bytes = 0;
    for profile in &tools.build_profiles {
        if !profile.bytes().next().is_some_and(valid_first)
            || !profile
                .bytes()
                .all(|byte| valid_first(byte) || matches!(byte, b'.' | b'+' | b'-'))
        {
            return Err(ValidationError::Invalid("Debian build profile"));
        }
        profile_bytes = checked_span(
            profile_bytes,
            profile.len() as u64 + 1,
            MAX_TEXT_BYTES as u64,
        )
        .ok_or(ValidationError::Limit("Debian build profiles"))?;
        unique(&mut profiles, profile.as_str(), "Debian build profile")?;
    }
    let mut options = HashSet::new();
    for &option in &tools.build_options {
        if !matches!(
            v1::DebianBuildOption::try_from(option),
            Ok(v1::DebianBuildOption::Noopt | v1::DebianBuildOption::Terse)
        ) {
            return Err(ValidationError::Unsupported("Debian build option"));
        }
        unique(&mut options, option, "Debian build option")?;
    }
    Ok(())
}
