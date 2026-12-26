use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufReader, Read},
    num::NonZeroUsize,
    ops::ControlFlow,
    sync::Arc,
    time::{Duration, SystemTime},
};

use obsr_db::yocto::plans;
use obsr_model::{
    types::Sha256,
    yocto::{LayerPath, YoctoPlanOutput},
};
use obsr_storage_client::cache::{CacheClass, CacheKey};
use ruzstd::decoding::StreamingDecoder;
use sha2::Digest as _;
use sqlx::PgConnection;
use tokio_util::sync::CancellationToken;

use super::{GcOptions, record_deletion};
use crate::{CacheStore, store::CacheCandidate};

// Match the default obsr-yocto plan validation limit, allowing framing overhead.
const PLAN_BYTES: usize = 16 * 1024 * 1024;
const COMPRESSED_PLAN_BYTES: u64 = 17 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub(super) enum RetentionError {
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Store(#[from] obsr_filestore::StoreError),
    #[error("could not read retained plan {digest} from domain {domain}: {source}")]
    Plan {
        domain: i64,
        digest: Sha256,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

#[derive(Default)]
struct References {
    plans: HashSet<Sha256>,
    downloads: HashSet<LayerPath>,
}

impl References {
    fn contains(&self, key: &CacheKey) -> bool {
        let path = key.path().as_str();
        match key.class() {
            CacheClass::Plan => path
                .strip_suffix(".json.zst")
                .is_some_and(|digest| self.plans.contains(digest)),
            CacheClass::Attribution => path
                .split_once('/')
                .is_some_and(|(digest, _)| self.plans.contains(digest)),
            CacheClass::Download => self.downloads.contains(key.path()),
            CacheClass::Sstate => false,
        }
    }
}

pub(super) struct Retention<'a> {
    store: &'a CacheStore,
    options: &'a GcOptions,
    now: SystemTime,
    batch: NonZeroUsize,
    shutdown: &'a CancellationToken,
}

impl<'a> Retention<'a> {
    pub(super) fn new(
        store: &'a CacheStore,
        options: &'a GcOptions,
        now: SystemTime,
        batch: NonZeroUsize,
        shutdown: &'a CancellationToken,
    ) -> Self {
        Self {
            store,
            options,
            now,
            batch,
            shutdown,
        }
    }

    pub(super) async fn sweep(
        &self,
        conn: &mut PgConnection,
        domain: i64,
        children: &HashMap<i64, Vec<i64>>,
    ) -> Result<(), RetentionError> {
        let cutoff = |class, age: Option<Duration>| {
            age.and_then(|age| self.now.checked_sub(age))
                .filter(|_| self.store.usage(domain, class).objects != 0)
                .map(|cutoff| (class, cutoff))
        };
        let classes = [
            cutoff(CacheClass::Download, self.options.download_retention),
            cutoff(CacheClass::Plan, Some(self.options.plan_grace)),
            cutoff(CacheClass::Attribution, Some(self.options.plan_grace)),
        ];
        if classes.iter().all(Option::is_none) {
            return Ok(());
        }
        let include_downloads = classes[0].is_some();
        let domain_ids = if include_downloads {
            let mut ids = vec![domain];
            let mut index = 0;
            while let Some(&parent) = ids.get(index) {
                if let Some(descendants) = children.get(&parent) {
                    ids.extend_from_slice(descendants);
                }
                index += 1;
            }
            ids
        } else {
            vec![domain]
        };

        let mut references = References::default();
        let mut cursor = None;
        loop {
            if self.shutdown.is_cancelled() {
                return Ok(());
            }
            let rows =
                plans::retained_blobs(conn, &domain_ids, cursor.as_ref(), self.options.batch)
                    .await?;
            let full = rows.len() == self.batch.get();
            if full {
                cursor = rows.last().cloned();
            }
            for (owner, digest) in rows {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                if include_downloads {
                    let plan = self.read_plan(owner, &digest).await?;
                    match plan.download_objects() {
                        Ok(objects) => references
                            .downloads
                            .extend(objects.into_values().map(|download| download.object_path)),
                        Err(_)
                            if plan.units.iter().all(|unit| {
                                unit.downloads
                                    .iter()
                                    .all(|download| download.revisions.is_empty())
                            }) =>
                        {
                            // Old plans predate the revision metadata. Preserve their
                            // filename references, but do not serve bare SCM keys.
                            references.downloads.extend(
                                plan.units
                                    .into_iter()
                                    .flat_map(|unit| unit.downloads)
                                    .map(|download| download.filename),
                            );
                        }
                        Err(source) => {
                            // A malformed versioned plan may still reference versioned
                            // downloads. Their absence from the set is not proof of disuse.
                            return Err(RetentionError::Plan {
                                domain: owner,
                                digest,
                                source: Box::new(source),
                            });
                        }
                    }
                }
                if owner == domain {
                    references.plans.insert(digest);
                }
            }
            if !full {
                break;
            }
        }

        let references = Arc::new(references);
        for (class, cutoff) in classes.into_iter().flatten() {
            self.sweep_class(domain, class, cutoff, &references).await?;
        }
        Ok(())
    }

    async fn read_plan(
        &self,
        domain: i64,
        digest: &Sha256,
    ) -> Result<YoctoPlanOutput, RetentionError> {
        let error = |source| RetentionError::Plan {
            domain,
            digest: digest.clone(),
            source,
        };
        let key = CacheKey::new(domain, CacheClass::Plan, &format!("{digest}.json.zst"))
            .map_err(|cause| error(Box::new(cause)))?;
        let plan = self
            .store
            .get_untouched(&key)
            .await
            .map_err(|cause| error(Box::new(cause)))?;
        if &plan.metadata.sha256 != digest || plan.metadata.size > COMPRESSED_PLAN_BYTES {
            return Err(error("plan object digest or size does not match".into()));
        }
        let file = plan.file.into_std().await;
        let size = plan.metadata.size;
        let expected = plan.metadata.sha256;
        tokio::task::spawn_blocking(move || decode_plan(file, size, &expected))
            .await
            .map_err(|cause| error(Box::new(cause)))?
            .map_err(error)
    }

    async fn sweep_class(
        &self,
        domain: i64,
        class: CacheClass,
        cutoff: SystemTime,
        references: &Arc<References>,
    ) -> Result<(), obsr_filestore::StoreError> {
        while !self.shutdown.is_cancelled() {
            let references = Arc::clone(references);
            let shutdown = self.shutdown.clone();
            let batch = self.batch.get();
            let candidates = self
                .store
                .scan(
                    domain,
                    class,
                    Vec::<CacheCandidate>::new(),
                    move |candidates, object| {
                        if shutdown.is_cancelled() {
                            return ControlFlow::Break(());
                        }
                        if object.mtime < cutoff && !references.contains(&object.key) {
                            candidates.push(object);
                            if candidates.len() == batch {
                                return ControlFlow::Break(());
                            }
                        }
                        ControlFlow::Continue(())
                    },
                )
                .await?;
            let exhausted = candidates.len() < batch;
            for object in candidates {
                if self.shutdown.is_cancelled() {
                    return Ok(());
                }
                if self.store.remove_if_unchanged(&object).await? {
                    record_deletion(&object.key, "retention");
                }
            }
            if exhausted {
                break;
            }
        }
        Ok(())
    }
}

fn decode_plan(
    file: File,
    size: u64,
    expected: &Sha256,
) -> Result<YoctoPlanOutput, Box<dyn std::error::Error + Send + Sync>> {
    let mut body = PlanBody {
        input: BufReader::new(file.take(size)),
        digest: sha2::Sha256::new(),
    };
    let plan = {
        let decoder = StreamingDecoder::new_with_max_window_size(&mut body, PLAN_BYTES as _)?;
        let mut expanded = BufReader::new(decoder.take(PLAN_BYTES as u64 + 1));
        let parsed = serde_json::from_reader(&mut expanded)?;
        if expanded.get_ref().limit() == 0 {
            return Err("expanded plan exceeds the size limit".into());
        }
        parsed
    };
    if !body.input.buffer().is_empty()
        || body.input.get_ref().limit() != 0
        || hex::encode(body.digest.finalize()) != expected.as_str()
    {
        return Err("invalid plan body digest or length".into());
    }
    Ok(plan)
}

struct PlanBody {
    input: BufReader<io::Take<File>>,
    digest: sha2::Sha256,
}

impl Read for PlanBody {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.input.read(buf)?;
        self.digest.update(&buf[..read]);
        Ok(read)
    }
}
