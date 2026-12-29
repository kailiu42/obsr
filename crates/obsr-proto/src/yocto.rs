//! Construction, sizing, and validation of Yocto worker assignments.

use std::collections::HashSet;

use obsr_model::types::{MultibuildName, ProjectName};
use obsr_model::yocto::{
    YoctoExecution as FrozenExecution, YoctoInputKind as ModelInputKind, YoctoJobMode,
    YoctoJobSpec, YoctoRelease as ModelRelease,
};
use prost::Message;
use thiserror::Error;

use crate::capability::{IssueError, encoded_claims_len, valid_claims};
use crate::recipe_check::supports_yocto;
use crate::worker::v1::{
    AssignJob, CacheGrant, CapabilityClaims, LayerGrant, YoctoBitbakeSnapshot, YoctoExecution,
    YoctoInputKind, YoctoInputRef, YoctoLayerSnapshot, YoctoMode, YoctoRelease, YoctoTask,
};
use crate::{MAX_MESSAGE_BYTES, MAX_WORKER_ID_BYTES};

const DEFAULT_CORE_PROJECT: &str = "obsr:oe-core";
const MAX_IDENTIFIER_BYTES: usize = 255;
const MAX_SUBDIR_BYTES: usize = 1024;
const MAX_STORAGE_URL_BYTES: usize = 2048;
const MAX_LOCAL_CONF_BYTES: usize = 65_536;
const MAX_TARGETS: usize = 256;
const MAX_LAYERS: usize = 256;
const MAX_REVISIONS: usize = 4096;
const MAX_DOMAINS: usize = 16;
const TASK_SCHEMA_V1: u32 = 1;
const TASK_SCHEMA_V2: u32 = 2;

// Allow for the capability token, job identity, resource grant, and protobuf framing.
const YOCTO_ASSIGN_RESERVE: usize = 16 * 1024;

/// Maximum estimated protobuf size of a Yocto task before it is queued.
pub const MAX_YOCTO_TASK_BYTES: usize = MAX_MESSAGE_BYTES - YOCTO_ASSIGN_RESERVE;

/// A task estimate or complete assignment exceeded its protobuf size limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("Yocto message encodes to {encoded} bytes, exceeding the {limit}-byte limit")]
pub struct YoctoTaskTooLarge {
    /// Encoded size in bytes.
    pub encoded: usize,
    /// Applicable size limit in bytes.
    pub limit: usize,
}

impl YoctoTaskTooLarge {
    fn check(encoded: usize, limit: usize) -> Result<(), Self> {
        if encoded > limit {
            return Err(Self { encoded, limit });
        }
        Ok(())
    }
}

/// Converts a stored job to the worker payload, resolving each snapshot's own source route.
///
/// # Errors
///
/// Returns an error if the execution context or a snapshot's storage route is missing,
/// or if check exclusions are duplicated or out of order.
/// The caller must still validate the resulting task before sending it.
pub fn task(
    spec: YoctoJobSpec,
    units: impl IntoIterator<Item = String>,
    mut storage_url: impl FnMut(&ProjectName) -> Option<String>,
) -> Result<YoctoTask, YoctoTaskError> {
    validate_check_order(&spec.check_disabled_units)?;
    let schema_version = if spec.check_disabled_units.is_empty() {
        TASK_SCHEMA_V1
    } else {
        TASK_SCHEMA_V2
    };
    let execution = spec.execution.ok_or(YoctoTaskError::MissingExecution)?;
    let bitbake = execution.bitbake;
    let url = storage_url(&bitbake.project).ok_or(YoctoTaskError::BitbakeStorageUrl)?;
    let bitbake = YoctoBitbakeSnapshot {
        project: bitbake.project.into(),
        commit: bitbake.commit.as_str().to_owned(),
        snapshot_id: bitbake.snapshot_id,
        storage_url: url,
    };
    let layers = execution
        .layers
        .into_iter()
        .map(|layer| {
            let url = storage_url(&layer.project).ok_or(YoctoTaskError::LayerStorageUrl)?;
            Ok(YoctoLayerSnapshot {
                project: layer.project.into(),
                commit: layer.commit.as_str().to_owned(),
                snapshot_id: layer.snapshot_id,
                mount: layer.mount,
                subdir: layer
                    .subdir
                    .as_ref()
                    .map_or_else(String::new, |path| path.as_str().to_owned()),
                storage_url: url,
            })
        })
        .collect::<Result<_, YoctoTaskError>>()?;
    Ok(YoctoTask {
        schema_version,
        plan_id: spec.plan_id,
        mode: match spec.mode {
            YoctoJobMode::Batch => YoctoMode::Batch,
            YoctoJobMode::Precise => YoctoMode::Precise,
        }
        .into(),
        units: units.into_iter().collect(),
        layers,
        inputs: spec
            .inputs
            .into_iter()
            .map(|input| YoctoInputRef {
                domain: input.domain,
                kind: match input.kind {
                    ModelInputKind::Sstate => YoctoInputKind::Sstate,
                    ModelInputKind::Download => YoctoInputKind::Download,
                    ModelInputKind::Plan => YoctoInputKind::Plan,
                    ModelInputKind::Attribution => YoctoInputKind::Attribution,
                }
                .into(),
                path: input.path,
                sha256: input.sha256.into(),
            })
            .collect(),
        execution: Some(YoctoExecution {
            release: match execution.release {
                ModelRelease::Kirkstone => YoctoRelease::Kirkstone,
                ModelRelease::Scarthgap => YoctoRelease::Scarthgap,
            }
            .into(),
            executor_image: execution.executor_image,
            context_digest: execution.context_digest.into(),
            bitbake: Some(bitbake),
            machine: execution.machine,
            distro: execution.distro,
            local_conf: execution.local_conf,
            targets: execution.targets,
            revisions: execution
                .revisions
                .into_iter()
                .map(|(pn, commit)| (pn, commit.as_str().to_owned()))
                .collect(),
            core_project: execution.core_project.map(Into::into),
            domain_chain: execution.domain_chain,
        }),
        ignore_sstate: spec.ignore_sstate,
        check_disabled_units: spec
            .check_disabled_units
            .into_iter()
            .map(Into::into)
            .collect(),
    })
}

/// Checks that frozen check exclusions belong to the actual execution closure.
///
/// Call with the full closure, not just the units reported as job results.
///
/// # Errors
///
/// Returns an error if any excluded unit is outside the closure.
pub fn validate_check_disabled_units_in_closure(
    spec: &YoctoJobSpec,
    contains: impl FnMut(&MultibuildName) -> bool,
) -> Result<(), YoctoTaskError> {
    if spec.check_disabled_units.iter().all(contains) {
        Ok(())
    } else {
        Err(YoctoTaskError::CheckDisabledUnitOutsideClosure)
    }
}

/// Checks the task size assuming the largest permitted storage URL for every snapshot.
///
/// This estimates size only; the input spec is expected to be validated.
///
/// # Errors
///
/// Returns an error if the execution context is missing, check exclusions are
/// duplicated or out of order, or the estimated task is too large.
pub fn task_budget<'a>(
    spec: &YoctoJobSpec,
    units: impl IntoIterator<Item = &'a MultibuildName>,
) -> Result<(), YoctoTaskError> {
    let url = "x".repeat(MAX_STORAGE_URL_BYTES);
    let wire = task(
        spec.clone(),
        units.into_iter().map(|unit| unit.as_str().to_owned()),
        |_| Some(url.clone()),
    )?;
    YoctoTaskTooLarge::check(wire.encoded_len(), MAX_YOCTO_TASK_BYTES).map_err(Into::into)
}

/// Checks the exact encoded size of `AssignJob` inside its `SessionResponse`.
///
/// # Errors
///
/// Returns an error if the response exceeds the worker transport limit.
pub fn check_assign(message: &AssignJob) -> Result<(), YoctoTaskTooLarge> {
    // SessionResponse.message.assign_job is protobuf field 2 (session.proto).
    YoctoTaskTooLarge::check(
        prost::encoding::message::encoded_len(2, message),
        MAX_MESSAGE_BYTES,
    )
}

/// Builds the scoped worker claims for a frozen Yocto execution.
///
/// The lease identity grants access to its incoming upload staging. Each
/// pinned snapshot is readable; cache access is read-only except in the first
/// domain. There are no ordinary package, binary, or ProjectBoot grants.
#[must_use]
pub fn grant_claims(
    execution: &FrozenExecution,
    job_id: u64,
    attempt: u32,
    lease_id: u64,
    worker_id: String,
    issued_at: u64,
    not_after: u64,
) -> CapabilityClaims {
    let layers = std::iter::once((&execution.bitbake.project, execution.bitbake.snapshot_id))
        .chain(
            execution
                .layers
                .iter()
                .map(|layer| (&layer.project, layer.snapshot_id)),
        )
        .map(|(project, snapshot_id)| LayerGrant {
            project: project.as_str().to_owned(),
            snapshot_id,
        })
        .collect();
    let caches = execution
        .domain_chain
        .iter()
        .enumerate()
        .map(|(index, &domain)| CacheGrant {
            domain,
            read: true,
            write: index == 0,
        })
        .collect();
    CapabilityClaims {
        job_id,
        attempt,
        lease_id,
        worker_id,
        issued_at,
        not_after,
        layers,
        caches,
        ..CapabilityClaims::default()
    }
}

/// Checks that the longest supported lease identity can fit in a v1 token.
///
/// Uses the issuance encoding, maximum protobuf field widths, and the
/// dispatcher's configured signing key ID limit (64 ASCII bytes).
///
/// # Errors
///
/// Returns [`IssueError`] if the grants or encoded envelope exceed v1 limits.
pub fn grant_budget(execution: &FrozenExecution) -> Result<(), IssueError> {
    let claims = grant_claims(
        execution,
        u64::MAX,
        u32::MAX,
        u64::MAX,
        "a".repeat(MAX_WORKER_ID_BYTES),
        u64::MAX - 1,
        u64::MAX,
    );
    if !valid_claims(&claims) {
        return Err(IssueError::InvalidClaims);
    }
    encoded_claims_len(&claims, 64).map(|_| ())
}

/// A Yocto assignment did not satisfy the worker wire contract.
///
/// Errors identify the violated rule without retaining or displaying task data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum YoctoTaskError {
    /// The task does not use schema version 1.
    #[error("unsupported Yocto task schema version")]
    SchemaVersion,
    /// The plan ID is not positive.
    #[error("Yocto plan ID must be positive")]
    PlanId,
    /// The task mode is unspecified or unknown.
    #[error("invalid Yocto task mode")]
    Mode,
    /// The unit list is empty or contains an empty unit.
    #[error("Yocto task requires nonempty build units")]
    EmptyUnits,
    /// A build unit occurs more than once.
    #[error("duplicate Yocto build unit")]
    DuplicateUnit,
    /// An sstate exclusion is not a valid recipe PN.
    #[error("invalid Yocto sstate exclusion")]
    IgnoreSstatePn,
    /// An sstate exclusion was listed more than once.
    #[error("duplicate Yocto sstate exclusion")]
    DuplicateIgnoreSstate,
    /// The session lacks the revision or capabilities required by the task.
    #[error("worker session does not support this Yocto task")]
    UnsupportedSession,
    /// Check exclusions are present for v1 or absent for v2.
    #[error("Yocto check exclusions do not match the task schema")]
    CheckDisabledUnitsVersion,
    /// A check exclusion is not a valid OBS build unit.
    #[error("invalid Yocto check exclusion unit")]
    CheckDisabledUnit,
    /// Check exclusions are not strictly ascending.
    #[error("Yocto check exclusions must be unique and sorted")]
    CheckDisabledUnitOrder,
    /// A check exclusion is not part of the actual execution closure.
    #[error("Yocto check exclusion is outside the execution closure")]
    CheckDisabledUnitOutsideClosure,
    /// The execution context is absent.
    #[error("missing Yocto execution context")]
    MissingExecution,
    /// The release is unspecified or unknown.
    #[error("invalid Yocto release")]
    Release,
    /// The executor image is not a canonical SHA-256 digest reference.
    #[error("invalid Yocto executor image digest")]
    ExecutorImage,
    /// The context digest is not a lowercase hexadecimal SHA-256.
    #[error("invalid Yocto context digest")]
    ContextDigest,
    /// The BitBake snapshot is absent.
    #[error("missing Yocto BitBake snapshot")]
    MissingBitbake,
    /// The BitBake project identifier is invalid.
    #[error("invalid Yocto BitBake project")]
    BitbakeProject,
    /// The BitBake commit is not a lowercase hexadecimal Git object ID.
    #[error("invalid Yocto BitBake commit")]
    BitbakeCommit,
    /// The BitBake snapshot ID is not positive.
    #[error("Yocto BitBake snapshot ID must be positive")]
    BitbakeSnapshotId,
    /// The BitBake storage URL is missing or does not meet the lexical rules.
    #[error("invalid Yocto BitBake storage URL")]
    BitbakeStorageUrl,
    /// The machine token is invalid.
    #[error("invalid Yocto machine")]
    Machine,
    /// The distro token is invalid.
    #[error("invalid Yocto distro")]
    Distro,
    /// The local configuration exceeds the UTF-8 byte limit.
    #[error("Yocto local configuration exceeds 65536 bytes")]
    LocalConfTooLong,
    /// The target count is outside the permitted range.
    #[error("Yocto execution requires between 1 and 256 targets")]
    TargetCount,
    /// A BitBake target identifier is invalid.
    #[error("invalid Yocto target")]
    Target,
    /// A target occurs more than once.
    #[error("duplicate Yocto target")]
    DuplicateTarget,
    /// The revision map exceeds the permitted number of entries.
    #[error("Yocto revision map exceeds 4096 entries")]
    TooManyRevisions,
    /// A revision map key is not a valid recipe PN.
    #[error("invalid Yocto revision recipe name")]
    RevisionPn,
    /// A revision map value is not a lowercase hexadecimal Git object ID.
    #[error("invalid Yocto revision commit")]
    RevisionCommit,
    /// The configured core project identifier is invalid.
    #[error("invalid Yocto core project")]
    CoreProject,
    /// The domain chain length is outside the permitted range.
    #[error("Yocto domain chain requires between 1 and 16 domains")]
    DomainCount,
    /// The domain chain contains a nonpositive domain.
    #[error("Yocto domain chain requires positive IDs")]
    DomainId,
    /// A domain occurs more than once in the chain.
    #[error("duplicate Yocto domain in chain")]
    DuplicateDomain,
    /// The layer count exceeds the permitted limit.
    #[error("Yocto task exceeds 256 layers")]
    TooManyLayers,
    /// A layer project identifier is invalid.
    #[error("invalid Yocto layer project")]
    LayerProject,
    /// A layer project occurs more than once.
    #[error("duplicate Yocto layer project")]
    DuplicateLayerProject,
    /// A layer project matches the bundled core project.
    #[error("Yocto layer project conflicts with the bundled core project")]
    LayerIsCoreProject,
    /// A layer commit is not a lowercase hexadecimal Git object ID.
    #[error("invalid Yocto layer commit")]
    LayerCommit,
    /// A layer snapshot ID is not positive.
    #[error("Yocto layer snapshot ID must be positive")]
    LayerSnapshotId,
    /// A layer mount token is invalid.
    #[error("invalid Yocto layer mount")]
    LayerMount,
    /// A layer mount occurs more than once.
    #[error("duplicate Yocto layer mount")]
    DuplicateLayerMount,
    /// A layer subdirectory is not a valid relative path.
    #[error("invalid Yocto layer subdirectory")]
    LayerSubdir,
    /// A layer storage URL is missing or does not meet the lexical rules.
    #[error("invalid Yocto layer storage URL")]
    LayerStorageUrl,
    /// A cache input's kind is unspecified or unknown.
    #[error("invalid Yocto cache input kind")]
    InputKind,
    /// A cache input does not name a positive domain in the chain.
    #[error("Yocto cache input must reference a domain in the domain chain")]
    InputDomain,
    /// A cache input does not name a safe relative object path.
    #[error("invalid Yocto cache input path")]
    InputPath,
    /// A cache input digest is not a lowercase hexadecimal SHA-256.
    #[error("invalid Yocto cache input digest")]
    InputDigest,
    /// The scheduler's task size estimate exceeded its budget.
    #[error(transparent)]
    TooLarge(#[from] YoctoTaskTooLarge),
}

/// Validates a decoded schema-1 Yocto task without changing its execution context.
///
/// The absent `core_project` is interpreted as `obsr:oe-core` for layer conflict
/// validation. The domain chain is checked for structure and input membership,
/// not against actual ancestry. Validation does not authorize cache access,
/// verify fetched content, or recompute the context digest.
/// Storage URLs are checked lexically only. The worker must parse them and
/// check its local `TrustedOrigins` before sending a capability.
///
/// # Errors
///
/// Returns [`YoctoTaskError`] for an unsupported schema, missing required data,
/// or a value that violates the task's syntax, bounds, or consistency rules.
pub fn validate_task(task: &YoctoTask) -> Result<(), YoctoTaskError> {
    if task.schema_version != TASK_SCHEMA_V1 {
        return Err(YoctoTaskError::SchemaVersion);
    }
    validate_task_payload(task)
}

/// Validates a decoded Yocto task against the current negotiated session.
///
/// Recheck on resume or reassignment with the session's effective capabilities.
/// This validates structure, not membership in the actual execution closure.
///
/// # Errors
///
/// Returns a structural [`YoctoTaskError`] for malformed tasks, or
/// [`YoctoTaskError::UnsupportedSession`] for a valid task the session cannot run.
pub fn validate_task_for_session(
    task: &YoctoTask,
    revision: u32,
    has_capability: impl Fn(&str) -> bool,
) -> Result<(), YoctoTaskError> {
    validate_task_payload(task)?;
    if supports_yocto(
        revision,
        task.schema_version == TASK_SCHEMA_V2,
        has_capability,
    ) {
        Ok(())
    } else {
        Err(YoctoTaskError::UnsupportedSession)
    }
}

fn validate_check_order(units: &[impl Ord]) -> Result<(), YoctoTaskError> {
    if units.windows(2).any(|pair| pair[0] >= pair[1]) {
        Err(YoctoTaskError::CheckDisabledUnitOrder)
    } else {
        Ok(())
    }
}

fn validate_task_payload(task: &YoctoTask) -> Result<(), YoctoTaskError> {
    use YoctoTaskError as E;

    let exclusions = &task.check_disabled_units;
    match (task.schema_version, exclusions.is_empty()) {
        (TASK_SCHEMA_V1, true) | (TASK_SCHEMA_V2, false) => {}
        (TASK_SCHEMA_V1 | TASK_SCHEMA_V2, _) => return Err(E::CheckDisabledUnitsVersion),
        _ => return Err(E::SchemaVersion),
    }
    // MultibuildName preserves wire spelling and orders by its inner string.
    validate_check_order(exclusions)?;
    for unit in exclusions {
        unit.parse::<MultibuildName>()
            .map_err(|_| E::CheckDisabledUnit)?;
    }
    if task.plan_id <= 0 {
        return Err(E::PlanId);
    }
    if !matches!(
        YoctoMode::try_from(task.mode),
        Ok(YoctoMode::Batch | YoctoMode::Precise)
    ) {
        return Err(E::Mode);
    }
    validate_units(&task.units)?;
    let mut ignored = HashSet::new();
    for pn in &task.ignore_sstate {
        if !is_token(pn) {
            return Err(E::IgnoreSstatePn);
        }
        if !ignored.insert(pn.as_str()) {
            return Err(E::DuplicateIgnoreSstate);
        }
    }

    let execution = task.execution.as_ref().ok_or(E::MissingExecution)?;
    let core_project = validate_execution(execution)?;
    validate_layers(&task.layers, core_project)?;

    for input in &task.inputs {
        if !matches!(
            YoctoInputKind::try_from(input.kind),
            Ok(YoctoInputKind::Sstate
                | YoctoInputKind::Download
                | YoctoInputKind::Plan
                | YoctoInputKind::Attribution)
        ) {
            return Err(E::InputKind);
        }
        // A validated domain chain contains only positive IDs.
        if !execution.domain_chain.contains(&input.domain) {
            return Err(E::InputDomain);
        }
        if !is_cache_path(&input.path) {
            return Err(E::InputPath);
        }
        if !is_context_digest(&input.sha256) {
            return Err(E::InputDigest);
        }
    }
    Ok(())
}

fn validate_units(units: &[String]) -> Result<(), YoctoTaskError> {
    use YoctoTaskError as E;

    let Some((first, rest)) = units.split_first() else {
        return Err(E::EmptyUnits);
    };
    if first.is_empty() {
        return Err(E::EmptyUnits);
    }
    if rest.is_empty() {
        return Ok(());
    }
    let mut seen = HashSet::new();
    seen.insert(first.as_str());
    for unit in rest {
        if unit.is_empty() {
            return Err(E::EmptyUnits);
        }
        if !seen.insert(unit.as_str()) {
            return Err(E::DuplicateUnit);
        }
    }
    Ok(())
}

fn validate_execution(execution: &YoctoExecution) -> Result<&str, YoctoTaskError> {
    use YoctoTaskError as E;

    if !matches!(
        YoctoRelease::try_from(execution.release),
        Ok(YoctoRelease::Kirkstone | YoctoRelease::Scarthgap)
    ) {
        return Err(E::Release);
    }
    if !execution
        .executor_image
        .strip_prefix("sha256:")
        .is_some_and(is_context_digest)
    {
        return Err(E::ExecutorImage);
    }
    if !is_context_digest(&execution.context_digest) {
        return Err(E::ContextDigest);
    }
    let bitbake = execution.bitbake.as_ref().ok_or(E::MissingBitbake)?;
    if !is_project(&bitbake.project) {
        return Err(E::BitbakeProject);
    }
    if !is_lower_hex(&bitbake.commit, 40) {
        return Err(E::BitbakeCommit);
    }
    if bitbake.snapshot_id <= 0 {
        return Err(E::BitbakeSnapshotId);
    }
    if !is_storage_url(&bitbake.storage_url) {
        return Err(E::BitbakeStorageUrl);
    }
    if !is_token(&execution.machine) {
        return Err(E::Machine);
    }
    if !is_token(&execution.distro) {
        return Err(E::Distro);
    }
    if execution.local_conf.len() > MAX_LOCAL_CONF_BYTES {
        return Err(E::LocalConfTooLong);
    }

    if !(1..=MAX_TARGETS).contains(&execution.targets.len()) {
        return Err(E::TargetCount);
    }
    let mut targets = HashSet::with_capacity(execution.targets.len());
    for target in &execution.targets {
        if !is_identifier(target, b":/")
            || target.ends_with('/')
            || target.split('/').any(|segment| segment == "..")
        {
            return Err(E::Target);
        }
        if !targets.insert(target.as_str()) {
            return Err(E::DuplicateTarget);
        }
    }

    if execution.revisions.len() > MAX_REVISIONS {
        return Err(E::TooManyRevisions);
    }
    for (pn, commit) in &execution.revisions {
        if !is_token(pn) {
            return Err(E::RevisionPn);
        }
        if !is_lower_hex(commit, 40) {
            return Err(E::RevisionCommit);
        }
    }
    let core_project = execution
        .core_project
        .as_deref()
        .unwrap_or(DEFAULT_CORE_PROJECT);
    if !is_project(core_project) {
        return Err(E::CoreProject);
    }

    let domains = &execution.domain_chain;
    if !(1..=MAX_DOMAINS).contains(&domains.len()) {
        return Err(E::DomainCount);
    }
    for (index, domain) in domains.iter().enumerate() {
        if *domain <= 0 {
            return Err(E::DomainId);
        }
        if domains[..index].contains(domain) {
            return Err(E::DuplicateDomain);
        }
    }
    Ok(core_project)
}

fn validate_layers(
    layers: &[YoctoLayerSnapshot],
    core_project: &str,
) -> Result<(), YoctoTaskError> {
    use YoctoTaskError as E;

    if layers.len() > MAX_LAYERS {
        return Err(E::TooManyLayers);
    }
    let mut projects = HashSet::with_capacity(layers.len());
    let mut mounts = HashSet::with_capacity(layers.len());
    for layer in layers {
        if !is_project(&layer.project) {
            return Err(E::LayerProject);
        }
        if layer.project == core_project {
            return Err(E::LayerIsCoreProject);
        }
        if !projects.insert(layer.project.as_str()) {
            return Err(E::DuplicateLayerProject);
        }
        if !is_lower_hex(&layer.commit, 40) {
            return Err(E::LayerCommit);
        }
        if layer.snapshot_id <= 0 {
            return Err(E::LayerSnapshotId);
        }
        if !is_token(&layer.mount) {
            return Err(E::LayerMount);
        }
        if !mounts.insert(layer.mount.as_str()) {
            return Err(E::DuplicateLayerMount);
        }
        if layer.subdir.len() > MAX_SUBDIR_BYTES
            || (!layer.subdir.is_empty() && !layer.subdir.split('/').all(is_token))
        {
            return Err(E::LayerSubdir);
        }
        if !is_storage_url(&layer.storage_url) {
            return Err(E::LayerStorageUrl);
        }
    }
    Ok(())
}

fn is_storage_url(value: &str) -> bool {
    if value.len() > MAX_STORAGE_URL_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'\\' | b'?' | b'#' | b'%'))
    {
        return false;
    }
    let Some((scheme, rest)) = value.split_once("://") else {
        return false;
    };
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    scheme.eq_ignore_ascii_case("https")
        && !authority.is_empty()
        && !authority.contains('@')
        && (path.is_empty()
            || path
                .strip_suffix('/')
                .unwrap_or(path)
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | "..")))
}

pub(crate) fn is_context_digest(value: &str) -> bool {
    is_lower_hex(value, 64)
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn is_token(value: &str) -> bool {
    is_identifier(value, b"")
}

fn is_project(value: &str) -> bool {
    is_identifier(value, b":")
}

fn is_identifier(value: &str, extra_tail: &[u8]) -> bool {
    fn base(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'+')
    }

    if value.len() > MAX_IDENTIFIER_BYTES {
        return false;
    }
    let mut bytes = value.bytes();
    bytes.next().is_some_and(base)
        && bytes.all(|byte| base(byte) || matches!(byte, b'.' | b'-') || extra_tail.contains(&byte))
}

fn is_cache_path(path: &str) -> bool {
    // Use the cachestore's decoded relative path convention. The storage client
    // encodes each segment before appending it to the configured origin.
    !path.starts_with('-')
        && !path.chars().any(|ch| ch.is_control() || ch == '\\')
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::worker::v1::{ResourceGrant, ResourceVector, SessionResponse, session_response};
    use YoctoTaskError as E;
    use obsr_model::yocto::{
        YoctoInputRef as ModelInputRef, YoctoLayerRef, YoctoSchemaVersion, YoctoSnapshotRef,
    };

    fn layer(index: usize) -> YoctoLayerSnapshot {
        YoctoLayerSnapshot {
            project: format!("obsr:meta-{index}"),
            commit: "abc123def0".repeat(4),
            snapshot_id: 17,
            mount: format!("meta-{index}"),
            subdir: "layers/meta-obsr".into(),
            storage_url: "https://layer.example/src".into(),
        }
    }

    fn task() -> YoctoTask {
        YoctoTask {
            schema_version: 1,
            plan_id: 49,
            mode: YoctoMode::Batch as i32,
            units: vec!["core-image-minimal:debug+qemu".into(), "sdk@variant".into()],
            layers: vec![layer(0)],
            inputs: vec![
                YoctoInputRef {
                    domain: 21,
                    kind: YoctoInputKind::Plan as i32,
                    path: "plans/49.json".into(),
                    sha256: "a1".repeat(32),
                },
                YoctoInputRef {
                    domain: 5,
                    kind: YoctoInputKind::Download as i32,
                    path: "upstream/src+patch.tar.gz".into(),
                    sha256: "b2".repeat(32),
                },
            ],
            execution: Some(YoctoExecution {
                release: YoctoRelease::Scarthgap as i32,
                executor_image: format!("sha256:{}", "c3".repeat(32)),
                context_digest: "d4".repeat(32),
                bitbake: Some(YoctoBitbakeSnapshot {
                    project: "obsr:bitbake".into(),
                    commit: "ef12".repeat(10),
                    snapshot_id: 11,
                    storage_url: "https://bitbake.example/src".into(),
                }),
                machine: "qemux86-64".into(),
                distro: "poky".into(),
                local_conf: "PACKAGE_CLASSES = \"package_rpm\"\n".into(),
                targets: vec!["core-image-minimal".into(), "mc:sdk/firmware".into()],
                revisions: [("linux-yocto".into(), "abcd1234".repeat(5))].into(),
                core_project: None,
                domain_chain: vec![21, 5],
            }),
            ignore_sstate: vec!["linux-yocto".into()],
            check_disabled_units: Vec::new(),
        }
    }

    fn reject(expected: E, change: impl FnOnce(&mut YoctoTask)) {
        let mut assignment = task();
        change(&mut assignment);
        assert_eq!(validate_task(&assignment), Err(expected));
    }

    #[test]
    fn sstate_exclusions_use_unique_recipe_names() {
        reject(E::IgnoreSstatePn, |task| {
            task.ignore_sstate = vec!["pkg:flavor".to_owned()];
        });
        reject(E::DuplicateIgnoreSstate, |task| {
            task.ignore_sstate.push("linux-yocto".to_owned());
        });
    }

    fn frozen_execution() -> FrozenExecution {
        let wire = task().execution.expect("fixture execution");
        let bitbake = wire.bitbake.expect("fixture BitBake snapshot");
        FrozenExecution {
            release: ModelRelease::Scarthgap,
            executor_image: wire.executor_image,
            context_digest: wire.context_digest.parse().expect("digest"),
            bitbake: YoctoSnapshotRef {
                project: bitbake.project.parse().expect("project"),
                snapshot_id: bitbake.snapshot_id,
                commit: bitbake.commit.parse().expect("commit"),
            },
            core_project: None,
            layers: Vec::new(),
            machine: wire.machine,
            distro: wire.distro,
            local_conf: wire.local_conf,
            targets: wire.targets,
            revisions: Default::default(),
            domain_chain: wire.domain_chain,
        }
    }

    #[test]
    fn grant_budget_enforces_independent_count_and_wire_limits() {
        let mut execution = frozen_execution();
        let layer = |name: String| YoctoLayerRef {
            project: name.parse().expect("project"),
            snapshot_id: 2,
            commit: execution.bitbake.commit.clone(),
            subdir: None,
            mount: name,
        };
        execution.layers = (0..253).map(|i| layer(format!("layer-{i}"))).collect();
        assert_eq!(grant_budget(&execution), Ok(()));
        execution.layers.push(layer("last-layer".into()));
        assert_eq!(grant_budget(&execution), Err(IssueError::InvalidClaims));

        execution.layers = (0..35)
            .map(|i| layer(format!("layer-{i}-{}", "x".repeat(185))))
            .collect();
        assert_eq!(grant_budget(&execution), Err(IssueError::TokenTooLong));
    }

    #[test]
    fn task_keeps_v1_for_legacy_specs_and_freezes_v2_exclusions() {
        let unit: MultibuildName = "sdk".parse().expect("unit");
        let dep: MultibuildName = "lib:native".parse().expect("dependency unit");
        let mut spec = YoctoJobSpec {
            version: YoctoSchemaVersion::V1,
            plan_id: 49,
            mode: YoctoJobMode::Batch,
            mode_reason: None,
            execution: Some(frozen_execution()),
            inputs: Vec::new(),
            ignore_sstate: Vec::new(),
            check_disabled_units: Vec::new(),
        };
        let convert = |spec| {
            super::task(spec, [unit.as_str().to_owned()], |_| {
                Some("https://example.test".into())
            })
        };
        let v1 = convert(spec.clone()).expect("legacy task");
        assert_eq!(validate_task(&v1), Ok(()));

        spec.check_disabled_units = vec![dep.clone(), unit.clone()];
        assert_eq!(
            validate_check_disabled_units_in_closure(&spec, |name| name == &unit || name == &dep),
            Ok(())
        );
        assert_eq!(
            validate_check_disabled_units_in_closure(&spec, |name| name == &unit),
            Err(E::CheckDisabledUnitOutsideClosure)
        );
        let v2 = convert(spec.clone()).expect("task with exclusions");
        assert_eq!(validate_task(&v2), Err(E::SchemaVersion));
        assert_eq!(validate_task_for_session(&v2, 3, |_| true), Ok(()));
        assert_eq!(v2.units, ["sdk"]);
        assert_eq!(v2.check_disabled_units, ["lib:native", "sdk"]);
        let mut extended = v1.encode_to_vec();
        assert_eq!(&extended[..2], b"\x08\x01");
        extended[1] = 2;
        extended.extend_from_slice(b"\x4a\x0alib:native\x4a\x03sdk");
        assert_eq!(v2.encode_to_vec(), extended);
        assert_eq!(YoctoTask::decode(extended.as_slice()).expect("v2 task"), v2);

        spec.check_disabled_units.swap(0, 1);
        assert_eq!(task_budget(&spec, [&unit]), Err(E::CheckDisabledUnitOrder));
        assert_eq!(
            convert(spec).expect_err("out-of-order exclusions"),
            E::CheckDisabledUnitOrder
        );
    }

    #[test]
    fn session_validation_distinguishes_malformed_policy_from_missing_support() {
        for (version, names, expected) in [
            (1, &["sdk"][..], E::CheckDisabledUnitsVersion),
            (2, &[][..], E::CheckDisabledUnitsVersion),
            (3, &["sdk"][..], E::SchemaVersion),
            (2, &["bad/unit"][..], E::CheckDisabledUnit),
            (2, &["lib", "lib"][..], E::CheckDisabledUnitOrder),
            (2, &["sdk", "lib"][..], E::CheckDisabledUnitOrder),
        ] {
            let mut assignment = task();
            assignment.schema_version = version;
            assignment.check_disabled_units = names.iter().map(|name| (*name).into()).collect();
            assert_eq!(
                validate_task_for_session(&assignment, 2, |_| false),
                Err(expected)
            );
        }
        let mut assignment = task();
        assignment.check_disabled_units.push("sdk".into());
        assert_eq!(
            validate_task(&assignment),
            Err(E::CheckDisabledUnitsVersion)
        );
    }

    #[test]
    fn task_budget_accepts_the_limit_and_rejects_one_more_byte() {
        let units = ["sdk".parse().expect("unit")];
        let mut execution = frozen_execution();
        let layer = layer(0);
        execution.layers.push(YoctoLayerRef {
            project: layer.project.parse().expect("project"),
            snapshot_id: layer.snapshot_id,
            commit: layer.commit.parse().expect("commit"),
            subdir: Some(layer.subdir.parse().expect("subdirectory")),
            mount: layer.mount,
        });
        let mut spec = YoctoJobSpec {
            version: YoctoSchemaVersion::V1,
            plan_id: 49,
            mode: YoctoJobMode::Batch,
            mode_reason: None,
            execution: Some(execution),
            inputs: vec![ModelInputRef {
                domain: 21,
                kind: ModelInputKind::Sstate,
                path: "x".repeat(MAX_YOCTO_TASK_BYTES - 8192),
                sha256: "a1".repeat(32).parse().expect("digest"),
            }],
            ignore_sstate: Vec::new(),
            check_disabled_units: vec!["sdk".parse().expect("unit")],
        };
        let under = super::task(spec.clone(), ["sdk".into()], |_| {
            Some("x".repeat(MAX_STORAGE_URL_BYTES))
        })
        .expect("task")
        .encoded_len();
        spec.inputs[0]
            .path
            .extend(std::iter::repeat_n('x', MAX_YOCTO_TASK_BYTES - under));
        assert_eq!(task_budget(&spec, &units), Ok(()));
        spec.inputs[0].path.push('x');
        assert_eq!(
            task_budget(&spec, &units),
            Err(E::TooLarge(YoctoTaskTooLarge {
                encoded: MAX_YOCTO_TASK_BYTES + 1,
                limit: MAX_YOCTO_TASK_BYTES,
            }))
        );
        spec.check_disabled_units.clear();
        assert_eq!(task_budget(&spec, &units), Ok(()));
    }

    #[test]
    fn worst_case_assignment_envelope_fits_the_reserve() {
        let mut task = YoctoTask {
            units: vec!["x".repeat(MAX_YOCTO_TASK_BYTES - 8)],
            ..Default::default()
        };
        let base = task.encoded_len();
        task.units[0].extend(std::iter::repeat_n('x', MAX_YOCTO_TASK_BYTES - base));
        assert_eq!(task.encoded_len(), MAX_YOCTO_TASK_BYTES);
        let assignment = AssignJob {
            job_id: u64::MAX,
            attempt: u32::MAX,
            lease_id: u64::MAX,
            lease_expires_at: u64::MAX,
            job_name: "x".repeat(MAX_IDENTIFIER_BYTES),
            capability_token: "x".repeat(8 * 1024),
            grant: Some(ResourceGrant {
                charged: Some(ResourceVector {
                    cpu_millis: u64::MAX,
                    memory_bytes: u64::MAX,
                    disk_bytes: u64::MAX,
                }),
                jobs: u32::MAX,
                cpu_limit_millis: u64::MAX,
            }),
            yocto_task: Some(task),
            buildinfo: Vec::new(),
        };
        let response = SessionResponse {
            message: Some(session_response::Message::AssignJob(assignment)),
        };
        assert!(response.encoded_len() - MAX_YOCTO_TASK_BYTES <= YOCTO_ASSIGN_RESERVE);
    }

    #[test]
    fn assignment_check_matches_the_encoded_response_at_the_limit() {
        let mut reply = SessionResponse {
            message: Some(session_response::Message::AssignJob(AssignJob {
                yocto_task: Some(YoctoTask {
                    schema_version: TASK_SCHEMA_V2,
                    units: vec!["x".repeat(MAX_MESSAGE_BYTES - 32)],
                    check_disabled_units: vec!["sdk".into()],
                    ..Default::default()
                }),
                ..Default::default()
            })),
        };
        let spare = MAX_MESSAGE_BYTES - reply.encoded_len();
        let Some(session_response::Message::AssignJob(assignment)) = &mut reply.message else {
            panic!("fixture assignment");
        };
        let task = assignment.yocto_task.as_mut().expect("fixture task");
        task.units[0].extend(std::iter::repeat_n('x', spare));
        assert_eq!(check_assign(assignment), Ok(()));
        assignment.yocto_task.as_mut().expect("fixture task").units[0].push('x');
        let error = check_assign(assignment).expect_err("oversized response");
        assert_eq!(error.limit, MAX_MESSAGE_BYTES);
        assert_eq!(error.encoded, MAX_MESSAGE_BYTES + 1);
        assert_eq!(error.encoded, reply.encode_to_vec().len());
    }

    fn execution(task: &mut YoctoTask) -> &mut YoctoExecution {
        task.execution.as_mut().expect("fixture has execution")
    }

    fn reject_execution(expected: E, change: impl FnOnce(&mut YoctoExecution)) {
        reject(expected, |task| change(execution(task)));
    }

    fn reject_bitbake(expected: E, change: impl FnOnce(&mut YoctoBitbakeSnapshot)) {
        reject_execution(expected, |exec| {
            change(exec.bitbake.as_mut().expect("fixture has BitBake"));
        });
    }

    fn reject_layer(expected: E, change: impl FnOnce(&mut YoctoLayerSnapshot)) {
        reject(expected, |task| change(&mut task.layers[0]));
    }

    #[test]
    fn accepts_valid_batch_and_minimal_precise_tasks() {
        let mut batch = task();
        batch.inputs.extend([
            YoctoInputRef {
                domain: 21,
                kind: YoctoInputKind::Sstate as i32,
                path: "a0/sstate-linux-yocto.tgz".into(),
                sha256: "a0".repeat(32),
            },
            YoctoInputRef {
                domain: 5,
                kind: YoctoInputKind::Attribution as i32,
                path: "attribution/49.json".into(),
                sha256: "b9".repeat(32),
            },
        ]);
        assert_eq!(validate_task(&batch), Ok(()));

        let mut precise = task();
        precise.plan_id = 1;
        precise.mode = YoctoMode::Precise as i32;
        precise.units.truncate(1);
        precise.layers.clear();
        precise.inputs.clear();
        let exec = execution(&mut precise);
        exec.release = YoctoRelease::Kirkstone as i32;
        exec.machine = "q".into();
        exec.distro = "+".into();
        exec.bitbake
            .as_mut()
            .expect("fixture has BitBake")
            .snapshot_id = 1;
        exec.local_conf.clear();
        exec.targets = vec!["_".into()];
        exec.revisions.clear();
        exec.core_project = Some("o".into());
        exec.domain_chain = vec![1];
        assert_eq!(validate_task(&precise), Ok(()));
    }

    #[test]
    fn accepts_exact_inclusive_limits() {
        let mut assignment = task();
        assignment.layers = (0..256).map(layer).collect();
        assignment.layers[0].project = "obsr:".to_owned() + &"p".repeat(250);
        assignment.layers[0].mount = "m".repeat(255);
        assignment.layers[0].subdir = [
            "x".repeat(255),
            "y".repeat(255),
            "z".repeat(255),
            "d".repeat(254),
            "r".into(),
        ]
        .join("/");
        assignment.layers[1].subdir.clear();
        assignment.layers[1].snapshot_id = 1;
        let exec = execution(&mut assignment);
        exec.machine = "m".repeat(255);
        exec.distro = "d".repeat(255);
        exec.local_conf = "é".repeat(32_768);
        exec.targets = (0..255).map(|i| format!("core-image-{i}")).collect();
        exec.targets.push("x".repeat(255));
        exec.revisions = (0..4095)
            .map(|i| (format!("recipe-{i}"), "abcd".repeat(10)))
            .collect();
        exec.revisions.insert("p".repeat(255), "1234".repeat(10));
        exec.core_project = Some("obsr:".to_owned() + &"c".repeat(250));
        exec.bitbake.as_mut().expect("fixture has BitBake").project =
            "obsr:".to_owned() + &"b".repeat(250);
        // Lexical validation does not try to establish actual ancestry or require
        // IDs to be sorted.
        exec.domain_chain = (1..=15).rev().chain([21]).collect();
        assert_eq!(validate_task(&assignment), Ok(()));
    }

    #[test]
    fn rejects_invalid_outer_task_fields() {
        for version in [0, 2] {
            reject(E::SchemaVersion, |task| task.schema_version = version);
        }
        for id in [0, -49] {
            reject(E::PlanId, |task| task.plan_id = id);
        }
        for mode in [YoctoMode::Unspecified as i32, 17] {
            reject(E::Mode, |task| task.mode = mode);
        }
        reject(E::EmptyUnits, |task| task.units.clear());
        reject(E::EmptyUnits, |task| task.units.push(String::new()));
        reject(E::DuplicateUnit, |task| {
            task.units.push("core-image-minimal:debug+qemu".into());
        });
        reject(E::MissingExecution, |task| task.execution = None);
    }

    #[test]
    fn rejects_invalid_executor_identity_and_bitbake_snapshot() {
        for release in [YoctoRelease::Unspecified as i32, 99] {
            reject_execution(E::Release, |exec| exec.release = release);
        }
        for image in [
            "registry.example/obsr/yocto:scarthgap".to_owned(),
            format!("sha512:{}", "a".repeat(64)),
            format!("sha256:{}", "a".repeat(63)),
            format!("sha256:{}X", "a".repeat(63)),
            format!("sha256:{}", "a".repeat(65)),
        ] {
            reject_execution(E::ExecutorImage, |exec| exec.executor_image = image);
        }
        for digest in [
            format!("sha256:{}", "a".repeat(64)),
            "a".repeat(63),
            "A".repeat(64),
            "a".repeat(65),
        ] {
            reject_execution(E::ContextDigest, |exec| exec.context_digest = digest);
        }
        reject_execution(E::MissingBitbake, |exec| exec.bitbake = None);
        for project in ["obsr/bitbake".into(), ":bitbake".into(), "b".repeat(256)] {
            reject_bitbake(E::BitbakeProject, |bitbake| bitbake.project = project);
        }
        for commit in [
            "main".into(),
            "C".repeat(40),
            "c".repeat(39),
            "c".repeat(41),
        ] {
            reject_bitbake(E::BitbakeCommit, |bitbake| bitbake.commit = commit);
        }
        for id in [0, -11] {
            reject_bitbake(E::BitbakeSnapshotId, |bitbake| bitbake.snapshot_id = id);
        }
    }

    #[test]
    fn rejects_invalid_configuration_targets_and_revisions() {
        for token in [
            "".into(),
            "-qemu".into(),
            "qemu:arm".into(),
            "q".repeat(256),
        ] {
            reject_execution(E::Machine, |exec| exec.machine = token);
        }
        for token in [
            ".poky".into(),
            "poky/alt".into(),
            "pöký".into(),
            "d".repeat(256),
        ] {
            reject_execution(E::Distro, |exec| exec.distro = token);
        }
        reject_execution(E::LocalConfTooLong, |exec| {
            exec.local_conf = "é".repeat(32_768) + "\n";
        });
        reject_execution(E::TargetCount, |exec| exec.targets.clear());
        reject_execution(E::TargetCount, |exec| {
            exec.targets = (0..257).map(|i| format!("image-{i}")).collect();
        });
        for target in [
            "".into(),
            "/core-image-minimal".into(),
            "meta/../core-image-minimal".into(),
            "meta/..".into(),
            "mc:alt/core-image-minimal/".into(),
            "virtual/kernel?pv".into(),
            "t".repeat(256),
        ] {
            reject_execution(E::Target, |exec| exec.targets[0] = target);
        }
        reject_execution(E::DuplicateTarget, |exec| {
            exec.targets.push("mc:sdk/firmware".into());
        });
        reject_execution(E::TooManyRevisions, |exec| {
            exec.revisions = (0..4097)
                .map(|i| (format!("recipe-{i}"), "abcd".repeat(10)))
                .collect();
        });
        for pn in [
            "".into(),
            "virtual/kernel".into(),
            "python:foo".into(),
            "p".repeat(256),
        ] {
            reject_execution(E::RevisionPn, |exec| {
                exec.revisions.insert(pn, "abcd".repeat(10));
            });
        }
        for commit in [
            "AUTOREV".into(),
            "a".repeat(39),
            "G".repeat(40),
            "a".repeat(41),
        ] {
            reject_execution(E::RevisionCommit, |exec| {
                exec.revisions.insert("linux-yocto".into(), commit);
            });
        }
        for core in ["".into(), "obsr/oe-core".into(), "p".repeat(256)] {
            reject_execution(E::CoreProject, |exec| exec.core_project = Some(core));
        }
    }

    #[test]
    fn rejects_invalid_domain_chains_and_input_references() {
        reject_execution(E::DomainCount, |exec| exec.domain_chain.clear());
        reject_execution(E::DomainCount, |exec| {
            exec.domain_chain = (1..=17).collect()
        });
        for id in [0, -21] {
            reject_execution(E::DomainId, |exec| exec.domain_chain.push(id));
        }
        reject_execution(E::DuplicateDomain, |exec| exec.domain_chain.push(21));

        for kind in [YoctoInputKind::Unspecified as i32, 37] {
            reject(E::InputKind, |task| task.inputs[0].kind = kind);
        }
        for domain in [0, -21, 4] {
            reject(E::InputDomain, |task| task.inputs[0].domain = domain);
        }
        for path in [
            "",
            "/plans/49.json",
            "//cache.example/plans/49.json",
            "https://cache.example/plans/49.json",
            "plans//49.json",
            "plans/49.json/",
            "plans/./49.json",
            "plans/../49.json",
            "-plans/49.json",
            "plans\\49.json",
            "plans/49.json\0",
            "plans/49.json\n",
        ] {
            reject(E::InputPath, |task| task.inputs[0].path = path.into());
        }
        for digest in [
            "a".repeat(63),
            "A".repeat(64),
            "g".repeat(64),
            "b".repeat(65),
        ] {
            reject(E::InputDigest, |task| task.inputs[0].sha256 = digest);
        }
    }

    #[test]
    fn rejects_invalid_or_conflicting_layers() {
        reject(E::TooManyLayers, |task| {
            task.layers = (0..257).map(layer).collect()
        });
        for project in ["".into(), "obsr/meta".into(), "p".repeat(256)] {
            reject_layer(E::LayerProject, |layer| layer.project = project);
        }
        reject_layer(E::LayerIsCoreProject, |layer| {
            layer.project = "obsr:oe-core".into()
        });
        reject(E::LayerIsCoreProject, |task| {
            execution(task).core_project = Some("obsr:meta-0".into());
        });
        // The default core project is not reserved if the task names a different one.
        let mut assignment = task();
        assignment.layers[0].project = "obsr:oe-core".into();
        execution(&mut assignment).core_project = Some("obsr:custom-core".into());
        assert_eq!(validate_task(&assignment), Ok(()));
        reject(E::DuplicateLayerProject, |task| {
            task.layers.push(YoctoLayerSnapshot {
                project: "obsr:meta-0".into(),
                ..layer(1)
            });
        });
        for commit in [
            "HEAD".into(),
            "b".repeat(39),
            "B".repeat(40),
            "b".repeat(41),
        ] {
            reject_layer(E::LayerCommit, |layer| layer.commit = commit);
        }
        for id in [0, -17] {
            reject_layer(E::LayerSnapshotId, |layer| layer.snapshot_id = id);
        }
        for mount in [
            "".into(),
            "-meta".into(),
            "meta/vendor".into(),
            "m".repeat(256),
        ] {
            reject_layer(E::LayerMount, |layer| layer.mount = mount);
        }
        reject(E::DuplicateLayerMount, |task| {
            task.layers.push(YoctoLayerSnapshot {
                mount: "meta-0".into(),
                ..layer(1)
            });
        });
        for subdir in [
            "/meta".into(),
            "layers//meta".into(),
            "layers/./meta".into(),
            "layers/../meta".into(),
            "layers/meta/".into(),
            "layers/meta:vendor".into(),
            "layers/".to_owned() + &"m".repeat(256),
            ("x".repeat(255) + "/").repeat(4) + "x",
        ] {
            reject_layer(E::LayerSubdir, |layer| layer.subdir = subdir);
        }
    }

    #[test]
    fn rejects_invalid_storage_urls() {
        let over_limit = "https://gw/".to_owned() + &"x".repeat(2049 - "https://gw/".len());
        for url in [
            "",
            "/src",
            "http://gw",
            "https://",
            "https:///src",
            "https://u@gw",
            "https://gw/src?q",
            "https://gw/src#f",
            "https://gw/my src",
            "https://gw/src\n",
            "https://gw/src\\path",
            "https://gw/%2e",
            "https://gw/café",
            "https://gw/./src",
            "https://gw/../src",
            "https://gw/a//b",
            "https://gw//",
            &over_limit,
        ] {
            reject_layer(E::LayerStorageUrl, |layer| layer.storage_url = url.into());
            reject_bitbake(E::BitbakeStorageUrl, |bitbake| {
                bitbake.storage_url = url.into();
            });
        }
    }

    #[test]
    fn accepts_storage_url_prefixes_and_byte_limit() {
        let at_limit = "https://gw/".to_owned() + &"x".repeat(2048 - "https://gw/".len());
        for url in ["HTTPS://Gw:8443/src-1", "https://gw/src-1/", &at_limit] {
            let mut assignment = task();
            assignment.layers[0].storage_url = url.into();
            execution(&mut assignment)
                .bitbake
                .as_mut()
                .expect("fixture has BitBake")
                .storage_url = url.into();
            assert_eq!(validate_task(&assignment), Ok(()));
        }
    }

    #[test]
    fn error_display_does_not_disclose_task_values() {
        let mut assignment = task();
        assignment.plan_id = 8_554_631;
        assignment.inputs[0].path = "https://secret-fetch.example/private-plan".into();
        execution(&mut assignment).local_conf = "PRIVATE_MIRROR = \"internal.example\"".into();
        let error =
            validate_task(&assignment).expect_err("absolute URL is not a cache object path");
        assert_eq!(error, E::InputPath);
        let message = error.to_string();
        for value in [
            "8554631",
            "secret-fetch.example",
            "private-plan",
            "internal.example",
        ] {
            assert!(!message.contains(value));
        }

        let mut assignment = task();
        assignment.layers[0].storage_url = "http://private-layer.example/prefix".into();
        let error = validate_task(&assignment).expect_err("layer URL requires HTTPS");
        assert_eq!(error, E::LayerStorageUrl);
        assert!(!error.to_string().contains("private-layer.example"));

        execution(&mut assignment)
            .bitbake
            .as_mut()
            .expect("fixture has BitBake")
            .storage_url = "http://private-bitbake.example/prefix".into();
        let error = validate_task(&assignment).expect_err("BitBake URL requires HTTPS");
        assert_eq!(error, E::BitbakeStorageUrl);
        assert!(!error.to_string().contains("private-bitbake.example"));
    }
}
