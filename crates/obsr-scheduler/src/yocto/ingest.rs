//! Validate completed planner artifacts outside the scheduler write transaction.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read as _,
};

use anyhow::{Context as _, Result};
use obsr_db::yocto::{
    planning::{CompletedPlan, InstalledPlan, PlanReceipt, Snapshot},
    tasks,
};
use obsr_model::{
    scm::CommitSha,
    types::{MultibuildName, ProjectName, Sha256},
    yocto::{LayerPath, YoctoDirectCause},
};
use obsr_storage_client::{
    StorageClient,
    cache::{CacheClass, CacheKey},
    v1::layers::LayerManifest,
    worker::{CacheError, DataPlaneError},
};
use obsr_yocto::{
    context::ContextInputs,
    plan::{
        LayerSnapshot, PlanContext, PlanError, PlanLimits, ValidatedPlan, parse_installed_graph,
        parse_plan,
    },
};
use ruzstd::decoding::{StreamingDecoder, errors::FrameDecoderError};
use serde::Deserialize as _;
use serde_json::Value;
use sqlx::PgPool;

use super::YoctoOptions;

// Leave room for frame overhead even if the report is incompressible.
const COMPRESSED_OVERHEAD: u64 = 1024 * 1024;
const INVALID_RECEIPT: &str = "invalid_plan_receipt";
const INVALID_REPORT: &str = "invalid_plan_report";
const INVALID_SOURCE: &str = "invalid_plan_source";
const LIMIT_EXCEEDED: &str = "plan_artifact_limit_exceeded";

type Checked<T> = std::result::Result<T, &'static str>;
type TargetOverrides = BTreeMap<String, MultibuildName>;
// A path can be verified against the prior snapshot only for a direct file cause.
// Recipe and append paths always require current membership in parse_plan.
type SourceClaims = BTreeMap<ProjectName, BTreeMap<LayerPath, bool>>;

pub(super) async fn prepare(
    options: &YoctoOptions,
    storage: &StorageClient,
    pool: &PgPool,
    snapshot: &Snapshot,
    receipt: &CompletedPlan,
) -> Result<Checked<ValidatedPlan>> {
    let PlanReceipt::Artifact(digest) = &receipt.receipt else {
        anyhow::bail!("Yocto plan task has no successful artifact receipt");
    };
    let input = decode_context(&receipt.input.inputs)?;
    load(
        options,
        storage,
        pool,
        Artifact {
            task_id: receipt.task_id,
            context_id: receipt.input.context_id,
            digest,
            input: &input,
            pending: Some((snapshot.current_plan.as_ref(), receipt.generation)),
        },
    )
    .await
}

/// The artifact and receipt were validated at install. Reuse their original
/// bindings, not the current plan's predecessor (which may have been collected).
pub(super) async fn installed(
    options: &YoctoOptions,
    storage: &StorageClient,
    pool: &PgPool,
    plan: &InstalledPlan,
    context: &tasks::Context,
    digest: &Sha256,
    input: &ContextInputs,
) -> Result<ValidatedPlan> {
    load(
        options,
        storage,
        pool,
        Artifact {
            task_id: plan.task_id,
            context_id: context.id,
            digest,
            input,
            pending: None,
        },
    )
    .await?
    .map_err(|code| anyhow::anyhow!("cannot reload installed Yocto plan: {code}"))
}

struct Artifact<'a> {
    task_id: i64,
    context_id: i64,
    digest: &'a Sha256,
    input: &'a ContextInputs,
    pending: Option<(Option<&'a InstalledPlan>, i64)>,
}

async fn load(
    options: &YoctoOptions,
    storage: &StorageClient,
    pool: &PgPool,
    artifact: Artifact<'_>,
) -> Result<Checked<ValidatedPlan>> {
    let Artifact { input, digest, .. } = artifact;
    let targets = input.targets.iter().cloned().collect();
    let (overrides, previous) = match bindings(pool, &artifact, &targets).await? {
        Ok(bindings) => bindings,
        Err(code) => return Ok(Err(code)),
    };
    let key = CacheKey::new(
        input.domain_id,
        CacheClass::Plan,
        &format!("{digest}.json.zst"),
    )
    .map_err(|_| anyhow::anyhow!("invalid immutable Yocto plan cache key"))?;
    let limits = PlanLimits::default();
    let mut compressed = Vec::new();
    if let Err(error) = options
        .cache
        .read_internal(
            &key,
            digest,
            &options.credential,
            limits.max_bytes as u64 + COMPRESSED_OVERHEAD,
            &mut compressed,
        )
        .await
    {
        return match error {
            CacheError::Transfer(DataPlaneError::NotFound) => Ok(Err("plan_artifact_missing")),
            CacheError::Transfer(DataPlaneError::DigestMismatch) => {
                Ok(Err("plan_artifact_digest_mismatch"))
            }
            CacheError::Transfer(DataPlaneError::TooLarge) => Ok(Err(LIMIT_EXCEEDED)),
            error => Err(error).context("read Yocto plan artifact"),
        };
    }

    let report = tokio::task::spawn_blocking(move || read_report(&compressed, &limits, overrides))
        .await
        .context("join Yocto plan artifact decoder")?;
    let Report {
        expanded,
        claims,
        target_overrides,
    } = match report {
        Ok(report) => report,
        Err(code) => return Ok(Err(code)),
    };
    let (layers, removed_files) =
        source_membership(storage, input, previous.as_ref(), claims).await?;
    let context = PlanContext {
        layers,
        removed_files,
        resolved_autorev: input.revisions.clone(),
        targets,
        target_overrides,
        limits,
    };
    tokio::task::spawn_blocking(move || parse_plan(&expanded, &context).map_err(validation_code))
        .await
        .context("join Yocto plan validator")
}

fn decode_context(inputs: &Value) -> Result<ContextInputs> {
    ContextInputs::deserialize(inputs)
        .map_err(|_| anyhow::anyhow!("invalid immutable Yocto plan context"))
}

async fn bindings(
    pool: &PgPool,
    artifact: &Artifact<'_>,
    targets: &BTreeSet<String>,
) -> Result<Checked<(TargetOverrides, Option<ContextInputs>)>> {
    let mut conn = pool.acquire().await?;
    // Task completion writes this output under the exact lease and successful
    // terminal rows are not reclaimed. The artifact itself cannot select bindings.
    let Some(output) = tasks::output(&mut conn, artifact.task_id).await? else {
        return Ok(Err(INVALID_RECEIPT));
    };
    let Some(stats) = output["stats"].as_object() else {
        return Ok(Err(INVALID_RECEIPT));
    };
    if output["blob_sha256"].as_str() != Some(artifact.digest.as_str()) {
        return Ok(Err(INVALID_RECEIPT));
    }
    let overrides = match target_overrides(stats.get("target_overrides"), targets) {
        Ok(overrides) => overrides,
        Err(code) => return Ok(Err(code)),
    };
    let Some(previous) = stats.get("previous_context_id") else {
        return Ok(Ok((overrides, None)));
    };
    let Some(previous_id) = previous.as_i64() else {
        return Ok(Err(INVALID_RECEIPT));
    };
    if artifact.pending.is_some_and(|(installed, generation)| {
        installed.is_none_or(|plan| plan.blob_sha256.is_none() || plan.generation >= generation)
    }) {
        return Ok(Err(INVALID_RECEIPT));
    }
    let current = tasks::context(&mut conn, artifact.context_id)
        .await?
        .context("completed Yocto plan context disappeared")?;
    let Some(previous) = tasks::context(&mut conn, previous_id).await? else {
        return Ok(Err(INVALID_RECEIPT));
    };
    if current.target != previous.target
        || artifact.pending.is_some_and(|(plan, _)| {
            plan.is_some_and(|plan| plan.context_digest != previous.digest)
        })
    {
        return Ok(Err(INVALID_RECEIPT));
    }
    let previous = decode_context(&previous.inputs)?;
    if artifact.input.domain_id != previous.domain_id {
        return Ok(Err(INVALID_RECEIPT));
    }
    Ok(Ok((overrides, Some(previous))))
}

fn target_overrides(value: Option<&Value>, targets: &BTreeSet<String>) -> Checked<TargetOverrides> {
    let Some(value) = value else {
        return Ok(BTreeMap::new());
    };
    let map = value.as_object().ok_or(INVALID_RECEIPT)?;
    if map.len() > targets.len() {
        return Err(INVALID_RECEIPT);
    }
    map.iter()
        .map(|(target, unit)| {
            if !targets.contains(target) {
                return Err(INVALID_RECEIPT);
            }
            let unit = unit
                .as_str()
                .ok_or(INVALID_RECEIPT)?
                .parse()
                .map_err(|_| INVALID_RECEIPT)?;
            Ok((target.clone(), unit))
        })
        .collect()
}

struct Report {
    expanded: Vec<u8>,
    claims: SourceClaims,
    target_overrides: TargetOverrides,
}

fn read_report(
    compressed: &[u8],
    limits: &PlanLimits,
    overrides: TargetOverrides,
) -> Checked<Report> {
    let expanded = decompress(compressed, limits.max_bytes)?;
    // Preflight before collecting path claims. Keep only these bounded paths,
    // never the union of every file in every configured source tree.
    let graph = parse_installed_graph(&expanded, limits).map_err(validation_code)?;
    if overrides.values().any(|unit| graph.unit(unit).is_none()) {
        return Err(INVALID_RECEIPT);
    }
    let mut claims = SourceClaims::new();
    for unit in &graph.output().units {
        claims
            .entry(unit.layer.clone())
            .or_default()
            .entry(unit.recipe_path.clone())
            .or_insert(false);
        for append in &unit.appends {
            claims
                .entry(append.layer.clone())
                .or_default()
                .entry(append.path.clone())
                .or_insert(false);
        }
        if let Some(reason) = &unit.reason {
            for cause in &reason.direct {
                if let YoctoDirectCause::File { layer, path } = cause {
                    claims
                        .entry(layer.clone())
                        .or_default()
                        .insert(path.clone(), true);
                }
            }
        }
    }
    Ok(Report {
        expanded,
        claims,
        target_overrides: overrides,
    })
}

fn decompress(mut compressed: &[u8], max_bytes: usize) -> Checked<Vec<u8>> {
    let mut expanded = Vec::new();
    let mut decoder = StreamingDecoder::new_with_max_window_size(&mut compressed, max_bytes as u64)
        .map_err(|error| match error {
            FrameDecoderError::WindowSizeTooBig { .. } => LIMIT_EXCEEDED,
            _ => INVALID_REPORT,
        })?;
    let advertised = decoder.decoder.content_size();
    if advertised > max_bytes as u64 {
        return Err(LIMIT_EXCEEDED);
    }
    (&mut decoder)
        .take(max_bytes as u64 + 1)
        .read_to_end(&mut expanded)
        .map_err(|_| INVALID_REPORT)?;
    if expanded.len() > max_bytes {
        return Err(LIMIT_EXCEEDED);
    }
    if (advertised != 0 && advertised != expanded.len() as u64)
        || decoder
            .decoder
            .get_checksum_from_data()
            .is_some_and(|checksum| decoder.decoder.get_calculated_checksum() != Some(checksum))
        || !decoder.into_inner().is_empty()
    {
        return Err(INVALID_REPORT);
    }
    Ok(expanded)
}

fn validation_code(error: PlanError) -> &'static str {
    match error {
        PlanError::ByteLimit
        | PlanError::StringLimit
        | PlanError::CollectionLimit
        | PlanError::UnitLimit
        | PlanError::EdgeLimit => LIMIT_EXCEEDED,
        PlanError::InvalidRecipe
        | PlanError::InvalidAppend
        | PlanError::InvalidDirectCause
        | PlanError::UnknownRevision => INVALID_SOURCE,
        _ => INVALID_REPORT,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Source<'a> {
    project: &'a ProjectName,
    snapshot_id: i64,
    commit: &'a CommitSha,
    root: Option<&'a str>,
}

fn sources<'a>(
    input: &'a ContextInputs,
    default_core_project: &'a ProjectName,
) -> impl Iterator<Item = (&'a ProjectName, Source<'a>)> {
    let core = &input.core_snapshot;
    let core = (
        input.core_project.as_ref().unwrap_or(default_core_project),
        Source {
            project: &core.project,
            snapshot_id: core.snapshot_id,
            commit: &core.commit,
            // The executor mounts this embedded layer at oe-core/meta, and
            // reports paths relative to the oe-core repository root.
            root: Some("meta"),
        },
    );
    std::iter::once(core).chain(input.layers.iter().map(|layer| {
        (
            &layer.project,
            Source {
                project: &layer.project,
                snapshot_id: layer.snapshot_id,
                commit: &layer.commit,
                root: layer.subdir.as_ref().map(LayerPath::as_str),
            },
        )
    }))
}

type LayerMembership = (
    BTreeMap<ProjectName, LayerSnapshot>,
    BTreeMap<ProjectName, BTreeSet<LayerPath>>,
);

async fn source_membership(
    storage: &StorageClient,
    input: &ContextInputs,
    previous: Option<&ContextInputs>,
    mut claims: SourceClaims,
) -> Result<LayerMembership> {
    let default_core = "obsr:oe-core".parse()?;
    let mut layers = BTreeMap::new();
    let mut removed_files = BTreeMap::new();
    for (layer, source) in sources(input, &default_core) {
        let mut regular_files = BTreeSet::new();
        if let Some(paths) = claims.remove(layer) {
            let manifest = get_manifest(storage, source).await?;
            let mut absent_causes = Vec::new();
            for (path, file_cause) in paths {
                if regular_file(&manifest, source.root, &path) {
                    regular_files.insert(path);
                } else if file_cause {
                    absent_causes.push(path);
                }
            }
            drop(manifest);
            if !absent_causes.is_empty()
                && let Some(previous) = previous
                && let Some((_, old)) =
                    sources(previous, &default_core).find(|(name, _)| *name == layer)
                && old != source
            {
                let prior = get_manifest(storage, old).await?;
                let removed: BTreeSet<_> = absent_causes
                    .into_iter()
                    .filter(|path| regular_file(&prior, old.root, path))
                    .collect();
                if !removed.is_empty() {
                    removed_files.insert(layer.clone(), removed);
                }
            }
        }
        layers.insert(
            layer.clone(),
            LayerSnapshot {
                commit: source.commit.clone(),
                regular_files,
            },
        );
    }
    Ok((layers, removed_files))
}

async fn get_manifest(storage: &StorageClient, source: Source<'_>) -> Result<LayerManifest> {
    // Source service checks ownership and verifies the immutable manifest digest
    // before serving it. Do not persist/log HTTP bodies on a failure.
    storage
        .get_layer_manifest(source.project, source.snapshot_id)
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "could not read immutable Yocto layer manifest for snapshot {}",
                source.snapshot_id
            )
        })
}

fn regular_file(manifest: &LayerManifest, root: Option<&str>, path: &LayerPath) -> bool {
    let path = path.as_str();
    root.is_none_or(|root| {
        path.strip_prefix(root)
            .is_some_and(|suffix| suffix.starts_with('/'))
    }) && manifest
        .entries
        .binary_search_by(|entry| entry.path.as_str().cmp(path))
        .is_ok_and(|index| manifest.entries[index].kind.blob().is_some())
}

#[cfg(test)]
mod tests {
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use serde_json::json;

    use super::*;

    #[test]
    fn rejects_oversized_decoder_window_before_reading_report() {
        // Zstandard magic, no content-size field, a 32 MiB window, and an empty
        // final uncompressed block. The tiny output does not make it safe.
        let frame = [0x28, 0xb5, 0x2f, 0xfd, 0, 0x78, 1, 0, 0];
        assert_eq!(decompress(&frame, 16 * 1024 * 1024), Err(LIMIT_EXCEEDED));
    }

    #[test]
    fn rejects_extra_frames_and_excessive_expansion() {
        let limit = 1024 * 1024;
        let encode = |bytes: &[u8]| compress_to_vec(bytes, CompressionLevel::Fastest);
        let mut encoded = encode(b"{}");
        encoded.extend(encode(b"{}"));
        assert_eq!(decompress(&encoded, limit), Err(INVALID_REPORT));

        let oversized = encode(&vec![b' '; limit + 1]);
        assert_eq!(decompress(&oversized, limit), Err(LIMIT_EXCEEDED));
    }

    #[test]
    fn provider_binding_must_resolve_even_when_report_skips_that_target() {
        let bytes = br#"{"schema_version":1,"units":[],"skipped_targets":{"virtual/kernel":{"kind":"missing_target"}}}"#;
        let targets = BTreeSet::from(["virtual/kernel".to_owned()]);
        let stats = json!({"virtual/kernel": "linux-yocto"});
        let overrides = target_overrides(Some(&stats), &targets).unwrap();
        let compressed = compress_to_vec(&bytes[..], CompressionLevel::Fastest);
        assert!(matches!(
            read_report(&compressed, &PlanLimits::default(), overrides),
            Err(INVALID_RECEIPT)
        ));
    }

    #[test]
    fn core_membership_requires_regular_files_under_meta() {
        let digest = "a".repeat(64);
        let manifest: LayerManifest = serde_json::from_value(json!({
            "version": 1,
            "entries": [
                {"path": "meta-other/file.bb", "kind": "file", "sha256": digest, "size": 1},
                {"path": "meta/file.bb", "kind": "exec", "sha256": digest, "size": 1},
                {"path": "meta/link.bb", "kind": "symlink", "target": "file.bb"},
            ],
        }))
        .unwrap();
        let present = |path: &str| regular_file(&manifest, Some("meta"), &path.parse().unwrap());
        assert!(present("meta/file.bb"));
        assert!(!present("meta/link.bb"));
        assert!(!present("meta-other/file.bb"));
    }
}
