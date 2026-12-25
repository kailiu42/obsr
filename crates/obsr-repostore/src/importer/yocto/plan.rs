//! Load graph bytes only from the trusted cache and pinned database metadata.

use std::io::Read as _;

use anyhow::{Context as _, Result, ensure};
use obsr_db::yocto::results::YoctoImportPlan;
use obsr_storage_client::cache::{CacheClass, CacheKey};
use obsr_storage_client::worker::{CacheError, DataPlaneError};
use obsr_yocto::plan::{PlanGraph, PlanLimits, parse_installed_graph};
use ruzstd::decoding::StreamingDecoder;

use crate::state::RepostoreState;

// Leave headroom for frame overhead on incompressible reports.
const COMPRESSED_OVERHEAD: u64 = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub(crate) enum PlanError {
    #[error("repository Yocto plan cache is not configured")]
    Unavailable,
    #[error("installed Yocto plan graph is missing")]
    Missing,
    #[error("installed Yocto plan graph is corrupt")]
    Corrupt,
    #[error(transparent)]
    Transient(anyhow::Error),
}

pub(super) async fn load(
    state: &RepostoreState,
    domain: i64,
    plan: &YoctoImportPlan,
) -> Result<PlanGraph, PlanError> {
    let cache = state.plan_cache.as_ref().ok_or(PlanError::Unavailable)?;
    let digest = plan.blob_sha256.as_ref().ok_or(PlanError::Missing)?;
    let key = CacheKey::new(domain, CacheClass::Plan, &format!("{digest}.json.zst"))
        .map_err(|_| PlanError::Missing)?;
    let limits = PlanLimits::default();
    let mut compressed = Vec::new();
    cache
        .client
        .read_internal(
            &key,
            digest,
            &cache.credential,
            limits.max_bytes as u64 + COMPRESSED_OVERHEAD,
            &mut compressed,
        )
        .await
        .map_err(|error| cache_error(error, plan.id))?;
    decoded(tokio::task::spawn_blocking(move || decode_graph(&compressed, &limits)).await)
}

fn cache_error(error: CacheError, plan_id: i64) -> PlanError {
    match error {
        CacheError::Transfer(DataPlaneError::NotFound) => PlanError::Missing,
        CacheError::Transfer(DataPlaneError::DigestMismatch | DataPlaneError::TooLarge) => {
            PlanError::Corrupt
        }
        error => PlanError::Transient(
            anyhow::Error::from(error).context(format!("read installed Yocto plan {plan_id}")),
        ),
    }
}

fn decoded(
    result: Result<Result<PlanGraph>, tokio::task::JoinError>,
) -> Result<PlanGraph, PlanError> {
    result
        .context("join installed Yocto plan decoder")
        .map_err(PlanError::Transient)?
        .map_err(|_| PlanError::Corrupt)
}

fn decode_graph(mut compressed: &[u8], limits: &PlanLimits) -> Result<PlanGraph> {
    let mut expanded = Vec::new();
    {
        let mut decoder =
            StreamingDecoder::new_with_max_window_size(&mut compressed, limits.max_bytes as u64)
                .context("open installed plan Zstandard frame")?;
        (&mut decoder)
            .take(limits.max_bytes as u64 + 1)
            .read_to_end(&mut expanded)
            .context("decompress installed plan")?;
        ensure!(
            expanded.len() <= limits.max_bytes,
            "installed plan exceeds decompressed byte limit"
        );
        if let Some(checksum) = decoder.decoder.get_checksum_from_data() {
            ensure!(
                decoder.decoder.get_calculated_checksum() == Some(checksum),
                "installed plan Zstandard checksum mismatch"
            );
        }
    }
    ensure!(
        compressed.is_empty(),
        "trailing bytes after installed plan frame"
    );
    parse_installed_graph(&expanded, limits).context("validate installed plan graph")
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use obsr_storage_client::ServiceTokenError;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

    #[test]
    fn cache_errors_only_reject_missing_or_corrupt_objects() {
        assert!(matches!(
            cache_error(DataPlaneError::NotFound.into(), 42),
            PlanError::Missing
        ));
        for error in [DataPlaneError::DigestMismatch, DataPlaneError::TooLarge] {
            assert!(matches!(cache_error(error.into(), 42), PlanError::Corrupt));
        }
        for error in [
            DataPlaneError::Transport,
            DataPlaneError::Timeout,
            DataPlaneError::Unauthorized,
            DataPlaneError::Forbidden,
            DataPlaneError::Protocol,
            DataPlaneError::Status {
                status: StatusCode::SERVICE_UNAVAILABLE,
                retry_after: None,
            },
        ] {
            assert!(matches!(
                cache_error(error.into(), 42),
                PlanError::Transient(_)
            ));
        }
        assert!(matches!(
            cache_error(ServiceTokenError::Invalid.into(), 42),
            PlanError::Transient(_)
        ));
    }

    #[tokio::test]
    async fn distinguishes_corrupt_graph_from_failed_decoder_task() {
        let invalid_graph = compress_to_vec(&b"{}"[..], CompressionLevel::Fastest);
        let result = tokio::task::spawn_blocking(move || {
            decode_graph(&invalid_graph, &PlanLimits::default())
        })
        .await;
        assert!(matches!(decoded(result), Err(PlanError::Corrupt)));

        let task = tokio::spawn(std::future::pending::<Result<PlanGraph>>());
        task.abort();
        assert!(matches!(decoded(task.await), Err(PlanError::Transient(_))));
    }

    #[test]
    fn decode_rejects_trailing_frame_and_decompression_beyond_limit() {
        let mut report = br#"{"schema_version":1,"units":[]}"#.to_vec();
        let limits = PlanLimits::default();
        let encode = |bytes: &[u8]| compress_to_vec(bytes, CompressionLevel::Fastest);
        let mut compressed = encode(&report);
        decode_graph(&compressed, &limits).expect("valid single frame");
        compressed.extend(encode(&report));
        assert!(
            decode_graph(&compressed, &limits)
                .unwrap_err()
                .to_string()
                .contains("trailing bytes")
        );

        // Check a syntactically valid plan padded past the permitted expanded size.
        let limits = PlanLimits {
            max_bytes: 1024 * 1024,
            ..limits
        };
        report.resize(limits.max_bytes + 1, b' ');
        assert!(decode_graph(&encode(&report), &limits).is_err());
    }
}
