use std::collections::HashSet;
use std::convert::Infallible;
use std::future;
use std::time::{Duration, SystemTime};

use obsr_filestore::{StoreError, SweepStats};
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::layers::LayerEntryKind;

use super::{LAYERS_ROOT, SrcstoreState, db, read_manifest, storage};

pub(in crate::srcstore) async fn sweep(
    state: &SrcstoreState,
    grace: Duration,
    now: SystemTime,
) -> Result<SweepStats, ApiError> {
    let manifests = {
        let mut conn = state.db().pool().acquire().await.map_err(storage)?;
        db::referenced_manifests(&mut conn, state.shard().id.0)
            .await
            .map_err(storage)?
    };
    let mut blobs = HashSet::new();
    // Bypass the read cache: an absent or damaged manifest must abort the
    // entire pass, including deletion of objects unrelated to that manifest.
    for digest in &manifests {
        let (manifest, _) = read_manifest(state, digest).await?;
        for entry in manifest.entries {
            if let LayerEntryKind::File { sha256, .. } | LayerEntryKind::Exec { sha256, .. } =
                entry.kind
            {
                blobs.insert(sha256);
            }
        }
    }
    match state
        .volume()
        .sweep(&LAYERS_ROOT, grace, now, |path| {
            // Leave any future namespaces alone. Uploads and finish renew their
            // references under the sweep's path lock before committing to PG.
            let referenced = if let Some(digest) = path.as_str().strip_prefix("layers/blobs/") {
                blobs.contains(digest)
            } else if let Some(digest) = path.as_str().strip_prefix("layers/manifests/") {
                manifests
                    .binary_search_by(|live| live.as_str().cmp(digest))
                    .is_ok()
            } else {
                true
            };
            future::ready(Ok::<_, Infallible>(referenced))
        })
        .await
    {
        Ok(stats) => Ok(stats),
        Err(StoreError::NotFound) if manifests.is_empty() => Ok(SweepStats::default()),
        Err(error) => Err(storage(error)),
    }
}
