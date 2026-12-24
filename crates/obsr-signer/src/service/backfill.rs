use std::time::Duration;

use obsr_db::sign::{PgSigningKeys, PublicSigningKey, SigningKeyRepository};
use time::OffsetDateTime;
use tokio::{task::yield_now, time::sleep};
use tonic::Status;

use super::{Signer, database_failure, repository_failure};
use crate::project_cert;

const PAGE_SIZE: u8 = 32;
const SCAN_INTERVAL: Duration = Duration::from_mins(5);
const SCAN_RETRY_DELAY: Duration = Duration::from_secs(30);

impl Signer {
    pub(super) async fn backfill_certificates(&self) -> ! {
        loop {
            let delay = match self.scan_missing_certificates().await {
                Ok(()) => SCAN_INTERVAL,
                Err(status) => {
                    tracing::warn!(code = ?status.code(), "cannot scan for missing signing certificates");
                    SCAN_RETRY_DELAY
                }
            };
            sleep(delay).await;
        }
    }

    async fn scan_missing_certificates(&self) -> Result<(), Status> {
        let mut after_id = None;
        loop {
            let page = {
                let mut conn = self.db.pool().acquire().await.map_err(database_failure)?;
                PgSigningKeys
                    .list_missing_certificates(&mut conn, after_id, PAGE_SIZE)
                    .await
                    .map_err(repository_failure)?
            };
            let Some(last) = page.last() else {
                return Ok(());
            };
            after_id = Some(last.id);
            let last_page = page.len() < usize::from(PAGE_SIZE);
            for public in page {
                let now = OffsetDateTime::now_utc();
                if public.expires_at.is_some_and(|expiry| expiry <= now) {
                    continue;
                }
                let id = public.id;
                if let Err(status) = self.backfill_certificate(public, now).await {
                    tracing::warn!(key_id = id, code = ?status.code(), "cannot backfill signing certificate");
                }
            }
            if last_page {
                return Ok(());
            }
            yield_now().await;
        }
    }

    async fn backfill_certificate(
        &self,
        key: PublicSigningKey,
        now: OffsetDateTime,
    ) -> Result<(), Status> {
        let (key, pem) = self.issue_missing_certificate(key, now).await?;
        self.store_missing_certificate(&key, &pem).await
    }

    async fn issue_missing_certificate(
        &self,
        key: PublicSigningKey,
        now: OffsetDateTime,
    ) -> Result<(PublicSigningKey, String), Status> {
        let unlocked = self.private_keys.unlocked(&self.db, &key).await?;
        self.private_keys
            .run(move |_| {
                let pem =
                    project_cert::issue(unlocked.0.pair(), &key.user_id, now, key.expires_at)?;
                Ok((key, pem))
            })
            .await
    }

    async fn store_missing_certificate(
        &self,
        key: &PublicSigningKey,
        pem: &str,
    ) -> Result<(), Status> {
        let mut tx = self.db.pool().begin().await.map_err(database_failure)?;
        let stored = PgSigningKeys
            .set_certificate_if_current(&mut tx, key, pem)
            .await
            .map_err(repository_failure)?;
        tx.commit().await.map_err(database_failure)?;
        if !stored {
            let mut conn = self.db.pool().acquire().await.map_err(database_failure)?;
            let current = PgSigningKeys
                .public_key(&mut conn, key.id)
                .await
                .map_err(repository_failure)?;
            if current.is_some_and(|key| {
                key.retired_at.is_none()
                    && key.ssl_certificate.is_none()
                    && key
                        .expires_at
                        .is_none_or(|expiry| expiry > OffsetDateTime::now_utc())
            }) {
                // Rescan with the latest snapshot rather than reusing the stale PEM.
                tracing::debug!(
                    key_id = key.id,
                    "signing key changed; deferring certificate backfill"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use obsr_db::{pool::Db, testing::TestDb};
    use obsr_storage_client::sign::proto::{
        CreateKeyRequest, DeleteKeyRequest, sign_service_server::SignService,
    };
    use tonic::Request;

    use super::*;
    use crate::{
        cache::PrivateKeys,
        envelope::EnvelopeBackend,
        service::{GlobalKeyMode, tests::create_project},
    };

    fn replica(db: &Db) -> Signer {
        Signer {
            db: db.clone(),
            private_keys: PrivateKeys::new(
                EnvelopeBackend::new(&[1; 32]).expect("test KEK"),
                1,
                SCAN_INTERVAL,
            ),
            pesign: Default::default(),
        }
    }

    async fn stored_key(db: &Db, id: i64) -> PublicSigningKey {
        let mut conn = db.pool().acquire().await.expect("read connection");
        PgSigningKeys
            .public_key(&mut conn, id)
            .await
            .expect("read signing key")
            .expect("signing key exists")
    }

    async fn clear_certificate(db: &Db, id: i64) -> PublicSigningKey {
        sqlx::query("UPDATE signing_keys SET ssl_certificate = NULL WHERE id = $1")
            .bind(id)
            .execute(db.pool())
            .await
            .expect("simulate missing certificate");
        stored_key(db, id).await
    }

    #[tokio::test]
    async fn stale_backfill_cannot_overwrite_a_peer_or_revive_a_retired_key() {
        const PROJECT: &str = "Signing";
        let test = TestDb::start().await;
        let db = test.db();
        create_project(db, PROJECT).await;
        let (a, b) = (replica(db), replica(db));
        let create = || {
            Request::new(CreateKeyRequest {
                project: PROJECT.into(),
                expire_days: None,
            })
        };
        let id = a
            .create_key(create())
            .await
            .expect("create project signing key")
            .into_inner()
            .key_id;
        let now = OffsetDateTime::now_utc();
        let missing = clear_certificate(db, id).await;

        // Stage a write from each replica against the same missing snapshot before either commits.
        let (first, second) = tokio::join!(
            a.issue_missing_certificate(missing.clone(), now),
            b.issue_missing_certificate(missing, now)
        );
        let (snapshot, first) = first.expect("issue first certificate");
        let (_, second) = second.expect("issue second certificate");
        a.store_missing_certificate(&snapshot, &first)
            .await
            .expect("commit first certificate");
        b.store_missing_certificate(&snapshot, &second)
            .await
            .expect("discard conflicting certificate");
        assert_eq!(
            stored_key(db, id).await.ssl_certificate.as_deref(),
            Some(first.as_str())
        );

        let missing = clear_certificate(db, id).await;
        let (snapshot, stale) = a
            .issue_missing_certificate(missing.clone(), now)
            .await
            .expect("issue certificate before renewal");
        let renewed = b.extend(missing, now, 30).await.expect("renew key");
        a.store_missing_certificate(&snapshot, &stale)
            .await
            .expect("discard pre-renewal certificate");
        assert_eq!(stored_key(db, id).await, renewed);

        let missing = clear_certificate(db, id).await;
        let (snapshot, stale) = a
            .issue_missing_certificate(missing, now)
            .await
            .expect("issue certificate before deletion");
        b.delete_key(Request::new(DeleteKeyRequest {
            project: PROJECT.into(),
        }))
        .await
        .expect("delete signing key");
        let replacement_id = b
            .create_key(create())
            .await
            .expect("create replacement key")
            .into_inner()
            .key_id;
        let replacement = stored_key(db, replacement_id).await;
        a.store_missing_certificate(&snapshot, &stale)
            .await
            .expect("discard certificate for retired key");
        let retired = stored_key(db, id).await;
        assert!(retired.retired_at.is_some());
        assert!(retired.ssl_certificate.is_none());
        assert_eq!(stored_key(db, replacement_id).await, replacement);
    }

    #[tokio::test]
    async fn renewal_rolls_back_if_the_certificate_write_does_not_apply() {
        let test = TestDb::start().await;
        let db = test.db();
        let signer = replica(db);
        let original = signer
            .generate_global("rollback", GlobalKeyMode::IfMissing)
            .await
            .expect("create global signing key");
        // The first UPDATE clears the certificate; PostgreSQL skips only the second UPDATE.
        sqlx::raw_sql(
            "CREATE FUNCTION skip_certificate_write() RETURNS trigger LANGUAGE plpgsql
                AS $$ BEGIN RETURN NULL; END; $$;
             CREATE TRIGGER skip_certificate_write BEFORE UPDATE ON signing_keys
                FOR EACH ROW WHEN (NEW.ssl_certificate IS NOT NULL)
                EXECUTE FUNCTION skip_certificate_write();",
        )
        .execute(db.pool())
        .await
        .expect("make certificate writes affect zero rows");

        let error = signer
            .extend(original.clone(), OffsetDateTime::now_utc(), 30)
            .await
            .expect_err("no success without a stored certificate");
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(stored_key(db, original.id).await, original);
    }
}
