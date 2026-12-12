//! Project signing boundary and OBS public-key representation.

use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use obsr_backend::{KeyOwner, ProjectKey, SigningError, SigningKeys};
use obsr_model::{
    types::ProjectName,
    xml::{KeyInfo, keyinfo::PublicKey},
};

use crate::error::ApiError;

/// Public certificate lookup and project-scoped key administration.
pub trait ProjectKeys: Send + Sync {
    /// Resolve the project, parent or global key, retaining its owner.
    fn public_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>>;
    /// Generate or rotate a project-owned key.
    fn create_key<'a>(
        &'a self,
        project: &'a ProjectName,
        expire_days: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>>;
    /// Extend only a project-owned key.
    fn extend_key<'a>(
        &'a self,
        project: &'a ProjectName,
        days: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>>;
}

impl ProjectKeys for SigningKeys {
    fn public_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(self.public_key(project))
    }

    fn create_key<'a>(
        &'a self,
        project: &'a ProjectName,
        expire_days: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(self.create_key(project, expire_days))
    }

    fn extend_key<'a>(
        &'a self,
        project: &'a ProjectName,
        days: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(self.extend_key(project, days))
    }
}

pub(crate) fn key_info(key: ProjectKey) -> Result<KeyInfo, ApiError> {
    let mut info = key.info;
    info.keyid.make_ascii_lowercase();
    info.algo.make_ascii_lowercase();
    info.fingerprint.make_ascii_lowercase();
    Ok(KeyInfo {
        project: match key.owner {
            KeyOwner::Project(name) => Some(name),
            KeyOwner::Global => None,
        },
        public_key: Some(PublicKey {
            key_id: Some(info.keyid),
            user_id: Some(info.userid),
            algorithm: Some(info.algo),
            curve: None,
            key_size: Some(info.keysize as u64),
            expires: info
                .expires
                .map(i64::try_from)
                .transpose()
                .map_err(ApiError::internal)?,
            fingerprint: Some(info.fingerprint),
            content: Some(key.armored),
        }),
        certificate: None,
    })
}

pub(crate) fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "signing_service_unavailable",
        "Signing service unavailable",
    )
}

impl From<SigningError> for ApiError {
    fn from(error: SigningError) -> Self {
        match error {
            SigningError::NotConfigured
            | SigningError::Unavailable
            | SigningError::Connection(_) => unavailable(),
            SigningError::PermissionDenied => {
                tracing::error!("signer denied key administration to the API service account");
                unavailable()
            }
            SigningError::Conflict => Self::new(
                StatusCode::CONFLICT,
                "signing_key_conflict",
                error.to_string(),
            ),
            SigningError::InvalidArgument => {
                Self::new(StatusCode::BAD_REQUEST, "400", error.to_string())
            }
            _ => Self::internal(error),
        }
    }
}
