//! Project key administration and public-key lookup for the API.

use std::borrow::Cow;
use std::iter;

use obsr_db::pool::Db;
use obsr_db::sign::{PgSigningKeys, SigningKeyError, SigningKeyRepository};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{self, SignClient};
use sqlx::PgConnection;
use thiserror::Error;
use tonic::Code;

/// Project signing keys. Only mutations require a live signer.
#[derive(Clone)]
pub struct SigningKeys {
    db: Db,
    client: Option<SignClient>,
}

/// Scope that owns a signing key, independent of the project requesting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyOwner {
    /// The project itself or one of its ancestors.
    Project(ProjectName),
    /// The installation-wide fallback key.
    Global,
}

impl KeyOwner {
    /// The `_keyinfo` project attribute, omitted for a global key.
    #[must_use]
    pub fn project(&self) -> Option<&ProjectName> {
        match self {
            Self::Project(name) => Some(name),
            Self::Global => None,
        }
    }
}

/// The same certificate in the forms needed by `_pubkey` and `_keyinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectKey {
    /// Scope holding this certificate.
    pub owner: KeyOwner,
    /// ASCII-armored OpenPGP certificate.
    pub armored: String,
    /// Public fields parsed from that certificate.
    pub info: PublicKeyInfo,
}

/// Certificate fields exposed by `_keyinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// Public-key algorithm.
    pub algo: String,
    /// Modulus length in bits.
    pub keysize: usize,
    /// OpenPGP key ID.
    pub keyid: String,
    /// Fingerprint grouped into four hexadecimal digits at a time.
    pub fingerprint: String,
    /// Primary user ID.
    pub userid: String,
    /// Expiration time in Unix seconds, if any.
    pub expires: Option<u64>,
}

impl ProjectKey {
    fn parse(armored: String, owner: KeyOwner) -> Result<Self, SigningError> {
        let info = sign::PublicKeyInfo::from_armored(&armored)
            .map_err(|_| SigningError::InvalidCertificate)?;
        Ok(Self {
            owner,
            armored,
            info: PublicKeyInfo {
                algo: info.algo,
                keysize: info.keysize,
                keyid: info.keyid,
                fingerprint: info.fingerprint,
                userid: info.userid,
                expires: info.expires,
            },
        })
    }
}

/// Failures returned by project key operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SigningError {
    /// No signer is configured for key administration. The API should return HTTP 503.
    #[error("signer not configured")]
    NotConfigured,
    /// No matching project or key.
    #[error("signing key or project not found")]
    NotFound,
    /// Invalid key lifetime or project parameters.
    #[error("invalid signing key parameters")]
    InvalidArgument,
    /// Service credentials could not authorize key administration.
    #[error("signer denied key administration")]
    PermissionDenied,
    /// A key cannot be updated in its current state.
    #[error("signing key conflict")]
    Conflict,
    /// Signer transport or backend failure.
    #[error("signer unavailable")]
    Unavailable,
    /// The certificate cannot be interpreted as a project key.
    #[error("invalid signing certificate")]
    InvalidCertificate,
    /// Database connection or transaction failure.
    #[error("signing database unavailable")]
    Connection(#[source] sqlx::Error),
    /// Public key resolution failed.
    #[error("signing key lookup failed")]
    Lookup(#[from] SigningKeyError),
    /// The project owning a public key could not be looked up.
    #[error("signing key owner lookup failed")]
    ProjectLookup(#[from] ProjectError),
}

impl From<tonic::Status> for SigningError {
    fn from(status: tonic::Status) -> Self {
        match status.code() {
            Code::NotFound => Self::NotFound,
            Code::InvalidArgument | Code::OutOfRange => Self::InvalidArgument,
            Code::Unauthenticated | Code::PermissionDenied => Self::PermissionDenied,
            Code::FailedPrecondition | Code::AlreadyExists | Code::Aborted => Self::Conflict,
            _ => Self::Unavailable,
        }
    }
}

impl SigningKeys {
    /// Configure the signer endpoint and the API's projected service token.
    pub fn new(
        db: Db,
        endpoint: &str,
        token_path: std::path::PathBuf,
    ) -> Result<Self, SigningError> {
        let client =
            SignClient::new(endpoint, token_path).map_err(|_| SigningError::InvalidArgument)?;
        Ok(Self {
            db,
            client: Some(client),
        })
    }

    /// Query PostgreSQL without a signer endpoint or service token.
    ///
    /// [`Self::create_key`], [`Self::extend_key`], and [`Self::delete_key`] return
    /// [`SigningError::NotConfigured`] before performing any I/O.
    #[must_use]
    pub fn read_only(db: Db) -> Self {
        Self { db, client: None }
    }

    fn client(&self) -> Result<&SignClient, SigningError> {
        self.client.as_ref().ok_or(SigningError::NotConfigured)
    }

    /// Generate a project key, replacing any existing project-owned key.
    pub async fn create_key(
        &self,
        project: &ProjectName,
        expire_days: Option<u32>,
    ) -> Result<ProjectKey, SigningError> {
        let key = self
            .client()?
            .create_key(project.as_str(), expire_days)
            .await?;
        ProjectKey::parse(key.public_key, KeyOwner::Project(project.clone()))
    }

    /// Extend only the project's own key, never an inherited certificate.
    pub async fn extend_key(
        &self,
        project: &ProjectName,
        days: Option<u32>,
    ) -> Result<ProjectKey, SigningError> {
        let key = self.client()?.extend_key(project.as_str(), days).await?;
        ProjectKey::parse(key.public_key, KeyOwner::Project(project.clone()))
    }

    /// Idempotently retire the project's own key, leaving inherited keys untouched.
    ///
    /// Returns `true` if a key was retired and `false` if there was no active key of its own.
    /// The API must check the caller's permissions and `enforce_project_keys` before calling.
    ///
    /// # Errors
    ///
    /// Returns [`SigningError::NotFound`] if the project does not exist or is archived,
    /// [`SigningError::NotConfigured`] for a read-only instance, or a signer error otherwise.
    pub async fn delete_key(&self, project: &ProjectName) -> Result<bool, SigningError> {
        let response = self.client()?.delete_key(project.as_str()).await?;
        Ok(response.retired.is_some())
    }

    /// Resolve the nearest active project, ancestor or global key directly from PostgreSQL.
    ///
    /// Callers must first check that the requested project exists, returning 404 if not.
    /// For `_pubkey`, return 404 unless `key.owner == KeyOwner::Project(requested_project)`.
    /// For `_keyinfo`, use [`KeyOwner::project`] to report the actual owner.
    pub async fn public_key(&self, project: &ProjectName) -> Result<ProjectKey, SigningError> {
        // Resolve the key and its owner's live name in the same snapshot, even
        // if an ancestor is deleted and recreated under the same name.
        let mut tx = self
            .db
            .pool()
            .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .await
            .map_err(SigningError::Connection)?;
        let key = PgSigningKeys
            .resolve(&mut tx, project)
            .await?
            .ok_or(SigningError::NotFound)?;
        let owner = match key.project_id {
            Some(id) => key_owner(&mut tx, project, id).await?,
            None => KeyOwner::Global,
        };
        tx.commit().await.map_err(SigningError::Connection)?;
        ProjectKey::parse(key.public_key, owner)
    }
}

async fn key_owner(
    conn: &mut PgConnection,
    project: &ProjectName,
    id: i64,
) -> Result<KeyOwner, SigningError> {
    let parents = project.parents().map(|name| name.parse().map(Cow::Owned));
    for scope in iter::once(Ok(Cow::Borrowed(project))).chain(parents) {
        let name = scope.map_err(|_| SigningError::NotFound)?;
        if let Some(owner) = PgProjects.get_by_name(conn, &name).await?
            && owner.id == id
        {
            return Ok(KeyOwner::Project(owner.name));
        }
    }
    Err(SigningError::NotFound)
}

#[cfg(test)]
mod tests {
    use obsr_db::storage::{
        NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
    };
    use obsr_db::testing::TestDb;

    use super::*;

    #[tokio::test]
    async fn owner_must_match_a_live_project_id_in_the_chain() -> anyhow::Result<()> {
        let test = TestDb::start().await;
        let mut tx = test.db().pool().begin().await?;
        for kind in [ShardKind::Src, ShardKind::Repo] {
            PgStorageShards
                .register_shard(
                    &mut tx,
                    NewStorageShard {
                        kind,
                        name: "main",
                        internal_url: "http://storage.test",
                        external_url: "http://storage.test",
                        default: ShardDefault::Promote,
                    },
                )
                .await?;
        }
        let child = "A:B".parse()?;
        let parent = "A".parse()?;
        let unrelated = PgProjects.create(&mut tx, &"X".parse()?).await?;
        let old = PgProjects.create(&mut tx, &parent).await?;
        PgProjects.soft_delete(&mut tx, old.id).await?;
        PgProjects.create(&mut tx, &parent).await?;
        for id in [old.id, unrelated.id] {
            assert!(matches!(
                key_owner(&mut tx, &child, id).await,
                Err(SigningError::NotFound)
            ));
        }
        Ok(())
    }
}
