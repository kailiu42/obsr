//! Project key administration and public-key lookup for the API.

use obsr_db::pool::Db;
use obsr_db::sign::{PgSigningKeys, SigningKeyError, SigningKeyRepository};
use obsr_model::types::ProjectName;
use obsr_storage_client::sign::{self, SignClient};
use thiserror::Error;
use tonic::Code;

/// Project signing keys. Only mutations require a live signer.
#[derive(Clone)]
pub struct SigningKeys {
    db: Db,
    client: SignClient,
}

/// The same certificate in the forms needed by `_pubkey` and `_keyinfo`.
#[derive(Debug)]
pub struct ProjectKey {
    /// ASCII-armored OpenPGP certificate.
    pub armored: String,
    /// Public fields parsed from that certificate.
    pub info: PublicKeyInfo,
}

/// Certificate fields exposed by `_keyinfo`.
#[derive(Debug)]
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
    fn parse(armored: String) -> Result<Self, SigningError> {
        let info = sign::PublicKeyInfo::from_armored(&armored)
            .map_err(|_| SigningError::InvalidCertificate)?;
        Ok(Self {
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
    /// Unable to obtain a database connection.
    #[error("signing database unavailable")]
    Connection(#[source] sqlx::Error),
    /// Public key resolution failed.
    #[error("signing key lookup failed")]
    Lookup(#[from] SigningKeyError),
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
        Ok(Self { db, client })
    }

    /// Generate a project key, replacing any existing project-owned key.
    pub async fn create_key(
        &self,
        project: &ProjectName,
        expire_days: Option<u32>,
    ) -> Result<ProjectKey, SigningError> {
        let key = self
            .client
            .create_key(project.as_str(), expire_days)
            .await?;
        ProjectKey::parse(key.public_key)
    }

    /// Extend only the project's own key, never an inherited certificate.
    pub async fn extend_key(
        &self,
        project: &ProjectName,
        days: Option<u32>,
    ) -> Result<ProjectKey, SigningError> {
        let key = self.client.extend_key(project.as_str(), days).await?;
        ProjectKey::parse(key.public_key)
    }

    /// Resolve the nearest active project, ancestor or global key directly from PostgreSQL.
    pub async fn public_key(&self, project: &ProjectName) -> Result<ProjectKey, SigningError> {
        let mut conn = self
            .db
            .pool()
            .acquire()
            .await
            .map_err(SigningError::Connection)?;
        let key = PgSigningKeys
            .resolve(&mut conn, project)
            .await?
            .ok_or(SigningError::NotFound)?;
        drop(conn);
        ProjectKey::parse(key.public_key)
    }
}
