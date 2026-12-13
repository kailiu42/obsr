use std::sync::Arc;
use std::time::Duration;

use moka::future::Cache;
use obsr_db::{
    pool::Db,
    sign::{PgSigningKeys, PublicSigningKey, SigningKeyRepository},
};
use tokio::{sync::Semaphore, task::spawn_blocking, time::timeout};
use tonic::Status;

use crate::backend::{CryptoError, KeyBackend, UnlockedKey};
use crate::service::{database_failure, repository_failure};

const PRIVATE_KEY_WAIT: Duration = Duration::from_secs(5);
const MAX_CACHED_KEYS: u64 = 1024;

#[derive(Clone)]
pub(crate) struct PrivateKeys {
    backend: Arc<dyn KeyBackend>,
    cache: Cache<i64, Arc<UnlockedKey>>,
    permits: Arc<Semaphore>,
}

impl PrivateKeys {
    pub(crate) fn new(
        backend: impl KeyBackend + 'static,
        concurrency: usize,
        ttl: Duration,
    ) -> Self {
        Self {
            backend: Arc::new(backend),
            cache: Cache::builder()
                .max_capacity(MAX_CACHED_KEYS)
                .time_to_live(ttl)
                .build(),
            permits: Arc::new(Semaphore::new(concurrency)),
        }
    }

    pub(crate) fn kek_id(&self) -> &str {
        self.backend.kek_id()
    }

    pub(crate) async fn unlocked(
        &self,
        db: &Db,
        public: &PublicSigningKey,
    ) -> Result<Arc<UnlockedKey>, Status> {
        self.cache
            .try_get_with(public.id, async {
                let secret = {
                    let mut connection = db.pool().acquire().await.map_err(database_failure)?;
                    PgSigningKeys
                        .load_secret(&mut connection, public.id)
                        .await
                        .map_err(repository_failure)?
                        .ok_or_else(|| Status::failed_precondition("key has no active envelope"))?
                };
                let public = public.clone();
                self.run(move |backend| backend.unwrap_key(&public, &secret))
                    .await
                    .map(Arc::new)
            })
            .await
            .map_err(|error| (*error).clone())
    }

    pub(crate) async fn invalidate(&self, key_id: i64) {
        self.cache.invalidate(&key_id).await;
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, key_id: i64) -> bool {
        self.cache.contains_key(&key_id)
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&dyn KeyBackend) -> Result<T, CryptoError> + Send + 'static,
    ) -> Result<T, Status> {
        let permit = timeout(PRIVATE_KEY_WAIT, self.permits.clone().acquire_owned())
            .await
            .map_err(|_| Status::unavailable("signer is busy"))?
            .map_err(|_| Status::unavailable("signer is shutting down"))?;
        let backend = self.backend.clone();
        spawn_blocking(move || {
            let _permit = permit;
            operation(backend.as_ref())
        })
        .await
        .map_err(|_| Status::internal("private key worker failed"))?
        .map_err(crypto_failure)
    }
}

pub(crate) fn crypto_failure(error: CryptoError) -> Status {
    match error {
        CryptoError::InvalidInput(message) => Status::invalid_argument(message),
        CryptoError::InvalidImport(_) => Status::invalid_argument(error.to_string()),
        error => {
            tracing::warn!(%error, "signing key operation failed");
            Status::internal("signing key operation failed")
        }
    }
}
