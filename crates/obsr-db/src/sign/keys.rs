use std::fmt;
use std::future::Future;

use obsr_model::types::ProjectName;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::advisory;
use crate::error::constraint;

/// A signing key's public material and lifecycle metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublicSigningKey {
    /// Identity used to load this key's wrapped secret.
    pub id: i64,
    /// Owning project, or `None` for the global key.
    pub project_id: Option<i64>,
    /// Hexadecimal OpenPGP fingerprint.
    pub fingerprint: String,
    /// OpenPGP key algorithm.
    pub algorithm: String,
    /// Key size in bits.
    pub key_size: i32,
    /// OpenPGP user ID.
    pub user_id: String,
    /// ASCII-armored OpenPGP public key.
    pub public_key: String,
    /// Optional public SSL certificate.
    pub ssl_certificate: Option<String>,
    /// When the key was registered.
    pub created_at: OffsetDateTime,
    /// When the key expires, if it has an expiration.
    pub expires_at: Option<OffsetDateTime>,
    /// When the key ceased to be active in its scope.
    pub retired_at: Option<OffsetDateTime>,
}

/// Outcome of initializing the global signing key without rotating it.
#[derive(Debug, PartialEq, Eq)]
pub enum GlobalKeyInstall {
    /// The supplied key and envelope were inserted in this transaction.
    Installed(PublicSigningKey),
    /// An active key already existed; the supplied material was not stored.
    Existing(PublicSigningKey),
}

impl GlobalKeyInstall {
    /// Borrows the active key in either case.
    #[must_use]
    pub fn key(&self) -> &PublicSigningKey {
        match self {
            Self::Installed(key) | Self::Existing(key) => key,
        }
    }

    /// Takes ownership of the active key in either case.
    #[must_use]
    pub fn into_key(self) -> PublicSigningKey {
        match self {
            Self::Installed(key) | Self::Existing(key) => key,
        }
    }
}

/// Public key material supplied when registering a signing key.
#[derive(Debug, Clone, Copy)]
pub struct NewSigningKey<'data> {
    /// Hexadecimal OpenPGP fingerprint (40 or 64 digits).
    pub fingerprint: &'data str,
    /// OpenPGP key algorithm.
    pub algorithm: &'data str,
    /// Key size in bits.
    pub key_size: i32,
    /// OpenPGP user ID.
    pub user_id: &'data str,
    /// ASCII-armored OpenPGP public key.
    pub public_key: &'data str,
    /// Optional public SSL certificate.
    pub ssl_certificate: Option<&'data str>,
    /// When the key expires, if it has an expiration.
    pub expires_at: Option<OffsetDateTime>,
}

/// An opaque, already-encrypted signing key envelope.
pub struct WrappedSecret {
    kek_id: String,
    envelope: Vec<u8>,
}

impl WrappedSecret {
    /// Wraps bytes that the signer has already encrypted with the identified KEK.
    #[must_use]
    pub const fn new(kek_id: String, envelope: Vec<u8>) -> Self {
        Self { kek_id, envelope }
    }

    /// Identifies the KEK required to open the envelope.
    #[must_use]
    pub fn kek_id(&self) -> &str {
        &self.kek_id
    }

    /// Returns the opaque encrypted envelope for the signer.
    #[must_use]
    pub fn envelope(&self) -> &[u8] {
        &self.envelope
    }
}

impl fmt::Debug for WrappedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WrappedSecret([redacted])")
    }
}

/// Errors from signing key storage.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SigningKeyError {
    /// The project is absent or has been deleted.
    #[error("live signing key project not found")]
    ProjectNotFound,
    /// The key is absent or no longer active.
    #[error("active signing key not found")]
    ActiveKeyNotFound,
    /// The scope already has an active key.
    #[error("scope already has an active signing key")]
    ActiveKeyConflict,
    /// The fingerprint is not a supported OpenPGP fingerprint.
    #[error("signing key fingerprint must contain 40 or 64 hexadecimal digits")]
    InvalidFingerprint,
    /// The key size is not positive.
    #[error("signing key size must be positive")]
    InvalidKeySize,
    /// Another database operation failed.
    #[error(transparent)]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for SigningKeyError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("signing_keys_project_fkey") => Self::ProjectNotFound,
            Some("signing_keys_active_scope_key") => Self::ActiveKeyConflict,
            Some("signing_keys_fingerprint_check") => Self::InvalidFingerprint,
            Some("signing_keys_key_size_check") => Self::InvalidKeySize,
            _ => Self::Database(error),
        }
    }
}

/// Stores public keys separately from wrapped secrets in caller-owned transactions.
///
/// Roll back a write transaction if a repository operation fails.
pub trait SigningKeyRepository: Sync {
    /// Finds the unretired global key, even if expired, ignoring all project keys.
    /// For readiness, use [`Self::load_secret`] with its ID to check the KEK ID.
    fn active_global_key(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<Option<PublicSigningKey>, SigningKeyError>> + Send;

    /// Installs a global key only if none exists, serialized with global rotations.
    ///
    /// For `key generate --global --if-missing`, first call [`Self::active_global_key`].
    /// On a miss, generate and wrap the RSA 4096 key **before** opening the transaction.
    /// Discard the candidate if another initializer won.
    ///
    /// Use READ COMMITTED so the read after locking sees the winner. A stronger
    /// isolation level can instead yield an active-key conflict or serialization error.
    fn install_global_key_if_missing(
        &self,
        tx: &mut PgTransaction<'_>,
        key: &NewSigningKey<'_>,
        secret: &WrappedSecret,
    ) -> impl Future<Output = Result<GlobalKeyInstall, SigningKeyError>> + Send;

    /// Finds the nearest active key on the live project or its ancestors, or the global key.
    fn resolve(
        &self,
        conn: &mut PgConnection,
        project: &ProjectName,
    ) -> impl Future<Output = Result<Option<PublicSigningKey>, SigningKeyError>> + Send;

    /// Reads public material by identity, including retired keys.
    fn public_key(
        &self,
        conn: &mut PgConnection,
        key_id: i64,
    ) -> impl Future<Output = Result<Option<PublicSigningKey>, SigningKeyError>> + Send;

    /// Lists unretired keys without a certificate, including expired and global keys.
    ///
    /// Start with `after_id = None`, then pass the last ID from each page.
    /// A zero limit returns an empty page. Rows behind the cursor that become
    /// eligible during a scan are picked up on the next scan.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the query fails.
    fn list_missing_certificates(
        &self,
        conn: &mut PgConnection,
        after_id: Option<i64>,
        limit: u8,
    ) -> impl Future<Output = Result<Vec<PublicSigningKey>, SigningKeyError>> + Send;

    /// Stores a public certificate only if the active key still matches the snapshot.
    ///
    /// The caller supplies the PEM for the expected public armor and expiration.
    /// Under READ COMMITTED, returns `false` if the row is missing, retired, or
    /// its armor, expiration or previous certificate has changed.
    ///
    /// # Errors
    ///
    /// Returns a storage error if the update fails. At stronger isolation
    /// levels a competing update may produce a serialization error.
    fn set_certificate_if_current(
        &self,
        tx: &mut PgTransaction<'_>,
        expected: &PublicSigningKey,
        pem: &str,
    ) -> impl Future<Output = Result<bool, SigningKeyError>> + Send;

    /// Retires the previous public key, removes its envelope, and installs the new key pair.
    ///
    /// Use READ COMMITTED. Rotations and retirements serialize on the live project
    /// row (`FOR NO KEY UPDATE`), or on the global advisory lock for global writes.
    /// Stronger isolation can require retrying the transaction after a serialization
    /// failure (SQLSTATE 40001) or an active-key conflict.
    fn create_or_replace(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: Option<i64>,
        key: &NewSigningKey<'_>,
        secret: &WrappedSecret,
    ) -> impl Future<Output = Result<PublicSigningKey, SigningKeyError>> + Send;

    /// Retires a live project's own key and deletes its envelope in this transaction.
    ///
    /// Returns the retired public row, or `None` if the project has no active key.
    /// Missing or archived projects yield [`SigningKeyError::ProjectNotFound`].
    ///
    /// Use READ COMMITTED. The project row lock shared with [`Self::create_or_replace`]
    /// orders the writes: a later rotation installs a new key; a later retirement
    /// retires the new key. `signing_keys_active_scope_key` enforces uniqueness.
    /// At stronger isolation, a concurrent rotation can cause a serialization
    /// failure ([`SigningKeyError::Database`], SQLSTATE 40001); retry the transaction.
    ///
    /// After commit, [`Self::resolve`] falls back to the nearest live ancestor's
    /// key, then the global key, then `None`. [`Self::public_key`] retains the row
    /// with `retired_at` set, [`Self::load_secret`] returns `None`, and
    /// [`Self::extend`] returns [`SigningKeyError::ActiveKeyNotFound`].
    ///
    /// Invalidate the returned ID in local caches after commit. Signers must
    /// recheck `retired_at` by ID before every signature, even on cache hits.
    /// Retirement leaves `sign_tasks` untouched: signing with the retired ID fails
    /// with `FAILED_PRECONDITION`. Reclaimed tasks resolve again and fail
    /// permanently if no key is available.
    fn retire_project_key(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
    ) -> impl Future<Output = Result<Option<PublicSigningKey>, SigningKeyError>> + Send;

    /// Updates an active key's public armor and expiration, clearing its certificate.
    ///
    /// To replace the certificate atomically, pass the returned snapshot to
    /// [`Self::set_certificate_if_current`] in the same transaction.
    fn extend(
        &self,
        tx: &mut PgTransaction<'_>,
        key_id: i64,
        public_key: &str,
        expires_at: Option<OffsetDateTime>,
    ) -> impl Future<Output = Result<PublicSigningKey, SigningKeyError>> + Send;

    /// Loads the encrypted material for a key, if its envelope has not been retired.
    fn load_secret(
        &self,
        conn: &mut PgConnection,
        key_id: i64,
    ) -> impl Future<Output = Result<Option<WrappedSecret>, SigningKeyError>> + Send;
}

/// PostgreSQL signing key repository.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgSigningKeys;

impl SigningKeyRepository for PgSigningKeys {
    async fn active_global_key(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Option<PublicSigningKey>, SigningKeyError> {
        Ok(sqlx::query_as!(
            PublicSigningKey,
            "SELECT id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                    ssl_certificate, created_at, expires_at, retired_at
             FROM signing_keys WHERE project_id IS NULL AND retired_at IS NULL",
        )
        .fetch_optional(conn)
        .await?)
    }

    async fn install_global_key_if_missing(
        &self,
        tx: &mut PgTransaction<'_>,
        key: &NewSigningKey<'_>,
        secret: &WrappedSecret,
    ) -> Result<GlobalKeyInstall, SigningKeyError> {
        lock_global_key(tx).await?;
        if let Some(existing) = self.active_global_key(tx).await? {
            return Ok(GlobalKeyInstall::Existing(existing));
        }
        insert_key(tx, None, key, secret)
            .await
            .map(GlobalKeyInstall::Installed)
    }

    async fn resolve(
        &self,
        conn: &mut PgConnection,
        project: &ProjectName,
    ) -> Result<Option<PublicSigningKey>, SigningKeyError> {
        let scopes: Vec<_> = std::iter::once(project.as_str())
            .chain(project.parents())
            .collect();
        Ok(sqlx::query_as!(
            PublicSigningKey,
            "SELECT id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                    ssl_certificate, created_at, expires_at, retired_at
             FROM signing_keys WHERE id = coalesce((
                 SELECT k.id
                 FROM unnest($1::text[]) WITH ORDINALITY AS scopes(name, position)
                 JOIN projects AS p ON p.name = scopes.name AND p.deleted_at IS NULL
                 JOIN signing_keys AS k ON k.project_id = p.id AND k.retired_at IS NULL
                 ORDER BY scopes.position LIMIT 1
             ), (
                 SELECT id FROM signing_keys WHERE project_id IS NULL AND retired_at IS NULL
             ))",
            &scopes[..] as _,
        )
        .fetch_optional(conn)
        .await?)
    }

    async fn public_key(
        &self,
        conn: &mut PgConnection,
        key_id: i64,
    ) -> Result<Option<PublicSigningKey>, SigningKeyError> {
        Ok(sqlx::query_as!(
            PublicSigningKey,
            "SELECT id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                    ssl_certificate, created_at, expires_at, retired_at
             FROM signing_keys WHERE id = $1",
            key_id,
        )
        .fetch_optional(conn)
        .await?)
    }

    async fn list_missing_certificates(
        &self,
        conn: &mut PgConnection,
        after_id: Option<i64>,
        limit: u8,
    ) -> Result<Vec<PublicSigningKey>, SigningKeyError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        Ok(sqlx::query_as!(
            PublicSigningKey,
            "SELECT id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                    ssl_certificate, created_at, expires_at, retired_at
             FROM signing_keys
             WHERE retired_at IS NULL AND ssl_certificate IS NULL
               AND ($1::bigint IS NULL OR id > $1)
             ORDER BY id LIMIT $2",
            after_id,
            i64::from(limit),
        )
        .fetch_all(conn)
        .await?)
    }

    async fn set_certificate_if_current(
        &self,
        tx: &mut PgTransaction<'_>,
        expected: &PublicSigningKey,
        pem: &str,
    ) -> Result<bool, SigningKeyError> {
        let result = sqlx::query!(
            "UPDATE signing_keys SET ssl_certificate = $5
             WHERE id = $1 AND retired_at IS NULL AND public_key = $2
               AND expires_at IS NOT DISTINCT FROM $3
               AND ssl_certificate IS NOT DISTINCT FROM $4",
            expected.id,
            expected.public_key,
            expected.expires_at,
            expected.ssl_certificate.as_deref(),
            pem,
        )
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    async fn create_or_replace(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: Option<i64>,
        key: &NewSigningKey<'_>,
        secret: &WrappedSecret,
    ) -> Result<PublicSigningKey, SigningKeyError> {
        lock_scope(tx, project_id).await?;
        retire_active(tx, project_id).await?;
        insert_key(tx, project_id, key, secret).await
    }

    async fn retire_project_key(
        &self,
        tx: &mut PgTransaction<'_>,
        project_id: i64,
    ) -> Result<Option<PublicSigningKey>, SigningKeyError> {
        lock_scope(tx, Some(project_id)).await?;
        retire_active(tx, Some(project_id)).await
    }

    async fn extend(
        &self,
        tx: &mut PgTransaction<'_>,
        key_id: i64,
        public_key: &str,
        expires_at: Option<OffsetDateTime>,
    ) -> Result<PublicSigningKey, SigningKeyError> {
        sqlx::query_as!(
            PublicSigningKey,
            "UPDATE signing_keys SET public_key = $2, expires_at = $3, ssl_certificate = NULL
             WHERE id = $1 AND retired_at IS NULL
             RETURNING id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                       ssl_certificate, created_at, expires_at, retired_at",
            key_id,
            public_key,
            expires_at,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(SigningKeyError::ActiveKeyNotFound)
    }

    async fn load_secret(
        &self,
        conn: &mut PgConnection,
        key_id: i64,
    ) -> Result<Option<WrappedSecret>, SigningKeyError> {
        Ok(sqlx::query_as!(
            WrappedSecret,
            "SELECT kek_id, envelope FROM signing_key_secrets WHERE key_id = $1",
            key_id,
        )
        .fetch_optional(conn)
        .await?)
    }
}

impl PgSigningKeys {
    // The caller already holds project name and row locks, including for
    // ancestors and archived incarnations with potentially restorable keys.
    pub(crate) async fn lock_transfer_scopes(
        &self,
        tx: &mut PgTransaction<'_>,
        scopes: &[&str],
    ) -> Result<(), sqlx::Error> {
        let global = advisory::lock_key("signing-key", "global");
        sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
            .bind(global)
            .execute(&mut **tx)
            .await?;
        // Key extension takes only the key row lock. Resolve again in a fresh
        // statement after any in-progress extension completes.
        sqlx::query(
            "SELECT FROM signing_keys k
             LEFT JOIN projects p ON p.id = k.project_id
             WHERE k.retired_at IS NULL AND
                   (k.project_id IS NULL OR (p.deleted_at IS NULL AND p.name = ANY($1)))
             ORDER BY k.id FOR SHARE OF k",
        )
        .bind(scopes)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    // Keep the lookup identical to `resolve`, without fetching the public armor.
    pub(crate) async fn resolve_transfer_key(
        &self,
        tx: &mut PgTransaction<'_>,
        project: &ProjectName,
    ) -> Result<Option<(i64, Option<i64>, String, Option<OffsetDateTime>)>, sqlx::Error> {
        let scopes: Vec<_> = std::iter::once(project.as_str())
            .chain(project.parents())
            .collect();
        sqlx::query_as(
            "SELECT id, project_id, lower(fingerprint), expires_at FROM signing_keys
             WHERE id = coalesce((
                 SELECT k.id FROM unnest($1::text[]) WITH ORDINALITY s(name, position)
                 JOIN projects p ON p.name = s.name AND p.deleted_at IS NULL
                 JOIN signing_keys k ON k.project_id = p.id AND k.retired_at IS NULL
                 ORDER BY s.position LIMIT 1
             ), (SELECT id FROM signing_keys WHERE project_id IS NULL AND retired_at IS NULL))",
        )
        .bind(&scopes)
        .fetch_optional(&mut **tx)
        .await
    }
}

// Serialize writes even when the scope doesn't have a key yet.
async fn lock_scope(
    tx: &mut PgTransaction<'_>,
    project_id: Option<i64>,
) -> Result<(), SigningKeyError> {
    if let Some(project_id) = project_id {
        sqlx::query_scalar!(
            "SELECT id FROM projects WHERE id = $1 AND deleted_at IS NULL FOR NO KEY UPDATE",
            project_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(SigningKeyError::ProjectNotFound)?;
    } else {
        lock_global_key(tx).await?;
    }
    Ok(())
}

async fn retire_active(
    tx: &mut PgTransaction<'_>,
    project_id: Option<i64>,
) -> Result<Option<PublicSigningKey>, SigningKeyError> {
    let retired = sqlx::query_as!(
        PublicSigningKey,
        "UPDATE signing_keys SET retired_at = clock_timestamp()
         WHERE (project_id = $1 OR (project_id IS NULL AND $1 IS NULL)) AND retired_at IS NULL
         RETURNING id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                   ssl_certificate, created_at, expires_at, retired_at",
        project_id,
    )
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(key) = &retired {
        sqlx::query!("DELETE FROM signing_key_secrets WHERE key_id = $1", key.id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(retired)
}

async fn lock_global_key(tx: &mut PgTransaction<'_>) -> Result<(), SigningKeyError> {
    advisory::xact_lock(tx, "signing-key", "global").await?;
    Ok(())
}

async fn insert_key(
    tx: &mut PgTransaction<'_>,
    project_id: Option<i64>,
    key: &NewSigningKey<'_>,
    secret: &WrappedSecret,
) -> Result<PublicSigningKey, SigningKeyError> {
    let public = sqlx::query_as!(
        PublicSigningKey,
        "INSERT INTO signing_keys
                 (project_id, fingerprint, algorithm, key_size, user_id, public_key, ssl_certificate, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             RETURNING id, project_id, fingerprint, algorithm, key_size, user_id, public_key,
                       ssl_certificate, created_at, expires_at, retired_at",
        project_id,
        key.fingerprint,
        key.algorithm,
        key.key_size,
        key.user_id,
        key.public_key,
        key.ssl_certificate,
        key.expires_at,
    )
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query!(
        "INSERT INTO signing_key_secrets (key_id, kek_id, envelope) VALUES ($1, $2, $3)",
        public.id,
        secret.kek_id(),
        secret.envelope(),
    )
    .execute(&mut **tx)
    .await?;
    Ok(public)
}

#[cfg(test)]
mod tests {
    use super::WrappedSecret;

    #[test]
    fn debug_redacts_both_kek_id_and_envelope() {
        let secret = WrappedSecret::new("kek-example".into(), vec![0x13, 0x57, 0x9b, 0xdf]);
        let other = WrappedSecret::new("another-kek".into(), vec![0x00, 0xff]);
        assert_eq!(
            format!("{secret:?} {secret:#?}"),
            format!("{other:?} {other:#?}")
        );
    }
}
