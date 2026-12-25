//! Load graph bytes only from the trusted cache and pinned database metadata.

use std::io::Read as _;

use anyhow::{Context as _, Result, ensure};
use obsr_db::yocto::results::YoctoImportPlan;
use obsr_storage_client::cache::{CacheClass, CacheKey};
use obsr_yocto::plan::{PlanGraph, PlanLimits, parse_installed_graph};
use ruzstd::decoding::StreamingDecoder;

use crate::state::RepostoreState;

// Leave headroom for frame overhead on incompressible reports.
const COMPRESSED_OVERHEAD: u64 = 1024 * 1024;

pub(super) async fn load(
    state: &RepostoreState,
    domain: i64,
    plan: &YoctoImportPlan,
) -> Result<PlanGraph> {
    let cache = state
        .plan_cache
        .as_ref()
        .context("repository Yocto plan cache is not configured")?;
    let digest = plan
        .blob_sha256
        .as_ref()
        .context("installed Yocto plan has no graph")?;
    let key = CacheKey::new(domain, CacheClass::Plan, &format!("{digest}.json.zst"))
        .context("invalid installed Yocto plan key")?;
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
        .with_context(|| format!("read installed Yocto plan {}", plan.id))?;
    tokio::task::spawn_blocking(move || decode_graph(&compressed, &limits))
        .await
        .context("join installed Yocto plan decoder")?
        .with_context(|| format!("decode installed Yocto plan {}", plan.id))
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
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};

    use super::*;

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
