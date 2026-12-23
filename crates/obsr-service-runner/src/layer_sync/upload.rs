//! Checks bounded sandbox output and transfers only missing content to srcstore.

use std::{
    collections::HashMap,
    fs,
    io::{Read, SeekFrom},
    path::{Path, PathBuf},
    time::Duration,
};

use obsr_db::source::scm::queue::ScmFailure;
use obsr_model::{scm::CommitSha, types::Sha256};
use obsr_storage_client::{
    LayerUploadError, RunnerClient, ShardId,
    v1::layers::{
        LayerEntryKind, LayerManifest, LayerRejection, LayerUpload, MAX_LAYER_COMMIT_BYTES,
        MAX_LAYER_JSON_BYTES,
    },
};
use serde::de::DeserializeOwned;
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt},
    time::timeout,
};
use tokio_util::io::ReaderStream;

use crate::transfer::StepTransfer;

use super::{
    Attempt, AttemptError, RESULT_BYTES,
    wire::{FetchFailure, FetchLimits, FetchResult},
};

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const FINISH_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) enum Output {
    Unchanged(CommitSha),
    Fetched(Snapshot),
}

pub(super) struct Snapshot {
    _transfer: StepTransfer,
    upload: LayerUpload,
    blobs: PathBuf,
    index: HashMap<Sha256, Blob>,
}

#[derive(Clone, Copy)]
struct Blob {
    offset: u64,
    size: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Route {
    pub(super) shard: ShardId,
    pub(super) source: i64,
    pub(super) attempt: i32,
}

impl Output {
    pub(super) fn read(transfer: StepTransfer, limits: &FetchLimits) -> Attempt<Self> {
        let path = transfer.output_path();
        let result = read_json(&path.join("result.json"), RESULT_BYTES)?;
        let file_count = fs::read_dir(path)
            .map_err(|_| ScmFailure::InvalidResult)?
            .count();
        match result {
            FetchResult::Unchanged { commit } if file_count == 1 => Ok(Self::Unchanged(commit)),
            FetchResult::Failed(failure) if file_count == 1 => Err(fetch_failure(failure).into()),
            FetchResult::Fetched { commit } if file_count == 4 => {
                let manifest: LayerManifest =
                    read_json(&path.join("manifest.json"), MAX_LAYER_JSON_BYTES as u64)?;
                let objects = path.join("blobs");
                let byte_count = objects
                    .metadata()
                    .map_err(|_| ScmFailure::InvalidResult)?
                    .len();
                let index = index_blobs(&manifest, byte_count, limits)?;
                let upload = LayerUpload {
                    commit_sha: commit.as_str().to_owned(),
                    commit: read_bounded(&path.join("commit"), MAX_LAYER_COMMIT_BYTES as u64)?,
                    manifest,
                };
                Ok(Self::Fetched(Snapshot {
                    _transfer: transfer,
                    upload,
                    blobs: objects,
                    index,
                }))
            }
            _ => Err(ScmFailure::InvalidResult.into()),
        }
    }
}

impl Snapshot {
    pub(super) fn commit_sha(&self) -> &str {
        &self.upload.commit_sha
    }

    pub(super) async fn submit(&self, client: &RunnerClient, route: Route) -> Attempt<()> {
        let Route {
            shard,
            source,
            attempt,
        } = route;
        let missing = timeout(
            IO_TIMEOUT,
            client.negotiate_layer(shard, source, attempt, &self.upload),
        )
        .await
        .map_err(|_| ScmFailure::Storage)?
        .map_err(upload_error)?;
        self.upload_missing(client, route, missing.missing).await?;
        let finish = || client.finish_layer(shard, source, attempt, &self.upload);
        match timeout(FINISH_TIMEOUT, finish())
            .await
            .map_err(|_| ScmFailure::Storage)?
        {
            Ok(_) => Ok(()),
            Err(LayerUploadError::Missing(missing)) => {
                self.upload_missing(client, route, missing.missing).await?;
                timeout(FINISH_TIMEOUT, finish())
                    .await
                    .map_err(|_| ScmFailure::Storage)?
                    .map_err(upload_error)?;
                Ok(())
            }
            Err(error) => Err(upload_error(error)),
        }
    }

    async fn upload_missing(
        &self,
        client: &RunnerClient,
        route: Route,
        mut missing: Vec<Sha256>,
    ) -> Attempt<()> {
        missing.sort_unstable_by(|a, b| a.as_str().cmp(b.as_str()));
        missing.dedup();
        if !missing.iter().all(|hash| self.index.contains_key(hash)) {
            return Err(ScmFailure::Storage.into());
        }
        for hash in missing {
            let Blob { offset, size } = self.index[&hash];
            let mut file = File::open(&self.blobs)
                .await
                .map_err(|_| ScmFailure::Storage)?;
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(|_| ScmFailure::Storage)?;
            let stream = ReaderStream::new(file.take(size));
            timeout(
                IO_TIMEOUT,
                client.upload_layer_blob(route.shard, route.source, route.attempt, &hash, stream),
            )
            .await
            .map_err(|_| ScmFailure::Storage)?
            .map_err(upload_error)?;
        }
        Ok(())
    }
}

fn index_blobs(
    manifest: &LayerManifest,
    byte_count: u64,
    limits: &FetchLimits,
) -> Attempt<HashMap<Sha256, Blob>> {
    if manifest.entries.len() > limits.max_files as usize || byte_count > limits.max_total_bytes {
        return Err(ScmFailure::LimitExceeded.into());
    }
    manifest.validate().map_err(layer_rejection)?;
    let mut index = HashMap::new();
    let mut offset = 0;
    let mut logical_bytes = 0_u64;
    for entry in &manifest.entries {
        let blob = entry.kind.blob();
        let size = match &entry.kind {
            LayerEntryKind::Symlink { target } => target.len() as u64,
            _ => blob.map_or(0, |(_, size)| size),
        };
        logical_bytes = logical_bytes
            .checked_add(size)
            .filter(|&bytes| bytes <= limits.max_total_bytes)
            .ok_or(ScmFailure::LimitExceeded)?;
        if size > limits.max_file_bytes {
            return Err(ScmFailure::LimitExceeded.into());
        }
        if let Some((hash, size)) = blob {
            index.entry(hash.clone()).or_insert_with(|| {
                let blob = Blob { offset, size };
                offset += size;
                blob
            });
        }
    }
    if offset != byte_count {
        return Err(ScmFailure::InvalidResult.into());
    }
    Ok(index)
}

fn read_json<T: DeserializeOwned>(path: &Path, limit: u64) -> Attempt<T> {
    serde_json::from_slice(&read_bounded(path, limit)?)
        .map_err(|_| ScmFailure::InvalidResult.into())
}

fn read_bounded(path: &Path, limit: u64) -> Attempt<Vec<u8>> {
    let file = fs::File::open(path).map_err(|_| ScmFailure::InvalidResult)?;
    let size = file
        .metadata()
        .map_err(|_| ScmFailure::InvalidResult)?
        .len();
    if size > limit {
        return Err(ScmFailure::LimitExceeded.into());
    }
    let mut bytes = Vec::with_capacity(size as usize);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ScmFailure::InvalidResult)?;
    if bytes.len() as u64 > limit {
        return Err(ScmFailure::LimitExceeded.into());
    }
    Ok(bytes)
}

fn upload_error(error: LayerUploadError) -> AttemptError {
    match error {
        LayerUploadError::Rejected(rejection) => layer_rejection(rejection),
        _ => ScmFailure::Storage.into(),
    }
}

fn layer_rejection(error: LayerRejection) -> AttemptError {
    match error {
        LayerRejection::LeaseLost => return AttemptError::Abandon,
        LayerRejection::Submodule => ScmFailure::Submodule,
        LayerRejection::Lfs => ScmFailure::Lfs,
        LayerRejection::UnsafePath => ScmFailure::UnsafePath,
        LayerRejection::LimitExceeded => ScmFailure::LimitExceeded,
        LayerRejection::MissingLayout => ScmFailure::MissingLayout,
        LayerRejection::ProjectLocked => ScmFailure::ProjectLocked,
        LayerRejection::InvalidResult => ScmFailure::InvalidResult,
        LayerRejection::Storage => ScmFailure::Storage,
    }
    .into()
}

fn fetch_failure(failure: FetchFailure) -> ScmFailure {
    match failure {
        FetchFailure::FetchRejected => ScmFailure::FetchRejected,
        FetchFailure::FetchFailed => ScmFailure::FetchFailed,
        FetchFailure::AccessDenied => ScmFailure::AccessDenied,
        FetchFailure::RefNotFound => ScmFailure::RefNotFound,
        FetchFailure::SshUnsupported => ScmFailure::SshUnsupported,
        FetchFailure::Submodule => ScmFailure::Submodule,
        FetchFailure::Lfs => ScmFailure::Lfs,
        FetchFailure::UnsafePath => ScmFailure::UnsafePath,
        FetchFailure::LimitExceeded => ScmFailure::LimitExceeded,
        FetchFailure::InvalidResult => ScmFailure::InvalidResult,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use axum::{
        Json, Router,
        body::Bytes,
        extract::{Path as RoutePath, State},
        http::StatusCode,
        response::IntoResponse,
        routing::{post, put},
    };
    use obsr_model::types::ProjectName;
    use obsr_storage_client::{
        CatalogFuture, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint, ShardKind,
        ShardRouter,
        v1::layers::{LAYER_MANIFEST_VERSION, LayerEntry, LayerFinish, LayerMissing, TreePath},
    };
    use sha2::Digest;
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;
    use url::Url;

    use crate::{archive::ArchiveLimits, transfer::Transfers};

    use super::*;

    const ROUTE: Route = Route {
        shard: ShardId(7),
        source: 15,
        attempt: 2,
    };
    const LIMITS: FetchLimits = FetchLimits {
        max_files: 4,
        max_total_bytes: 12,
        max_file_bytes: 6,
    };

    fn hash(data: &[u8]) -> Sha256 {
        hex::encode(sha2::Sha256::digest(data))
            .parse()
            .expect("digest")
    }

    fn manifest() -> LayerManifest {
        LayerManifest {
            version: LAYER_MANIFEST_VERSION,
            entries: [
                ("a", &b"abc"[..]),
                ("b", &b"abc"[..]),
                ("c", &b"xyz!"[..]),
                ("d", &b"qr"[..]),
            ]
            .into_iter()
            .map(|(path, data)| LayerEntry {
                path: TreePath::parse(path).expect("tree path"),
                kind: LayerEntryKind::File {
                    sha256: hash(data),
                    size: data.len() as u64,
                },
            })
            .collect(),
        }
    }

    #[test]
    fn concatenation_counts_only_unique_blobs_but_limits_every_file() {
        let tree = manifest();
        let index = index_blobs(&tree, 9, &LIMITS).ok().expect("validated tree");
        assert_eq!(index[&hash(b"xyz!")].offset, 3);
        assert_eq!(index[&hash(b"qr")].offset, 7);
        assert!(matches!(
            index_blobs(&tree, 10, &LIMITS),
            Err(AttemptError::Failed(ScmFailure::InvalidResult))
        ));
        assert!(matches!(
            index_blobs(
                &tree,
                9,
                &FetchLimits {
                    max_total_bytes: 11,
                    ..LIMITS
                }
            ),
            Err(AttemptError::Failed(ScmFailure::LimitExceeded))
        ));
    }

    struct Catalog(ShardEndpoint);

    impl ShardCatalog for Catalog {
        fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
            Box::pin(async { Ok(vec![self.0.clone()]) })
        }

        fn placement<'a>(
            &'a self,
            _: &'a ProjectName,
        ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
            Box::pin(async { Ok(None) })
        }
    }

    #[derive(Default)]
    struct Requests {
        commits: Vec<LayerUpload>,
        blobs: Vec<(String, Bytes)>,
        fence: bool,
    }

    async fn negotiate(
        State(state): State<Arc<Mutex<Requests>>>,
        Json(upload): Json<LayerUpload>,
    ) -> axum::response::Response {
        let mut requests = state.lock().expect("storage request state");
        requests.commits.push(upload);
        if requests.fence {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({"error": "lease_lost"})),
            )
                .into_response();
        }
        Json(LayerMissing {
            missing: vec![hash(b"xyz!"), hash(b"xyz!")],
        })
        .into_response()
    }

    async fn finish(
        State(state): State<Arc<Mutex<Requests>>>,
        Json(upload): Json<LayerUpload>,
    ) -> axum::response::Response {
        let mut requests = state.lock().expect("storage request state");
        requests.commits.push(upload);
        if requests.commits.len() == 2 {
            return (
                StatusCode::CONFLICT,
                Json(LayerMissing {
                    missing: vec![hash(b"abc")],
                }),
            )
                .into_response();
        }
        Json(LayerFinish {
            snapshot_id: 1,
            skipped: vec![],
        })
        .into_response()
    }

    async fn blob(
        State(state): State<Arc<Mutex<Requests>>>,
        RoutePath(hash): RoutePath<String>,
        bytes: Bytes,
    ) -> StatusCode {
        state
            .lock()
            .expect("storage request state")
            .blobs
            .push((hash, bytes));
        StatusCode::CREATED
    }

    #[tokio::test]
    async fn srcstore_receives_only_missing_content_and_fences_old_attempts() {
        let state = Arc::new(Mutex::new(Requests::default()));
        let app = Router::new()
            .route("/v1/runner/layers/15/2/negotiate", post(negotiate))
            .route("/v1/runner/layers/15/2/finish", post(finish))
            .route("/v1/runner/layers/15/2/blobs/{hash}", put(blob))
            .with_state(state.clone());
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test srcstore");
        let url = Url::parse(&format!(
            "http://{}",
            tcp.local_addr().expect("srcstore address")
        ))
        .expect("URL");
        let server = tokio::spawn(async { axum::serve(tcp, app).await });
        let scratch = tempfile::tempdir().expect("scratch");
        let token = scratch.path().join("token");
        fs::write(&token, "fixture-token").expect("write fixed test token");
        let router = ShardRouter::new(Arc::new(Catalog(ShardEndpoint {
            id: ROUTE.shard,
            name: "src-7".to_owned(),
            kind: ShardKind::Source,
            internal_url: url.clone(),
            external_url: url,
        })));
        let client = RunnerClient::new(router, ServiceToken::new(token)).expect("client");

        let budget = ArchiveLimits {
            bytes: 4096,
            files: 4,
            allow_old: false,
        };
        let transfer = Transfers::default()
            .step(
                Arc::new(tempfile::tempdir().expect("exchange")),
                budget,
                budget,
                &CancellationToken::new(),
            )
            .expect("transfer");
        let path = transfer.output_path();
        let commit = "1111111111111111111111111111111111111111"
            .parse()
            .expect("commit identity");
        fs::write(
            path.join("result.json"),
            serde_json::to_vec(&FetchResult::Fetched { commit }).expect("result JSON"),
        )
        .expect("result");
        fs::write(
            path.join("manifest.json"),
            manifest().canonical_bytes().expect("manifest JSON"),
        )
        .expect("manifest");
        fs::write(path.join("commit"), b"opaque commit checked by srcstore").expect("commit");
        fs::write(path.join("blobs"), b"abcxyz!qr").expect("blobs");
        let Output::Fetched(snapshot) = Output::read(transfer, &LIMITS).ok().expect("snapshot")
        else {
            panic!("expected fetched snapshot");
        };
        assert!(
            snapshot.submit(&client, ROUTE).await.is_ok(),
            "settle after repairing missing blobs"
        );
        {
            let mut requests = state.lock().expect("storage request state");
            assert_eq!(
                requests.commits.len(),
                3,
                "negotiate and two identical finish attempts"
            );
            assert!(requests.commits.windows(2).all(|pair| pair[0] == pair[1]));
            assert_eq!(
                requests.blobs,
                [
                    (
                        hash(b"xyz!").as_str().to_owned(),
                        Bytes::from_static(b"xyz!")
                    ),
                    (hash(b"abc").as_str().to_owned(), Bytes::from_static(b"abc")),
                ],
                "only missing content is streamed, in the correct byte ranges"
            );
            requests.blobs.clear();
            requests.commits.clear();
            requests.fence = true;
        }
        assert!(matches!(
            snapshot.submit(&client, ROUTE).await,
            Err(AttemptError::Abandon)
        ));
        {
            let requests = state.lock().expect("storage request state");
            assert_eq!(requests.commits.len(), 1, "only lease-fenced negotiation");
            assert!(requests.blobs.is_empty(), "no upload after loss of lease");
        }
        server.abort();
    }
}
