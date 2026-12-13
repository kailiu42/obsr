//! Project signing boundary and OBS public-key representation.

use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use obsr_backend::{KeyOwner, ProjectKey, SigningError, SigningKeys};
use obsr_model::{
    types::ProjectName,
    xml::{KeyInfo, keyinfo::PublicKey},
};

use crate::{app::AppState, authz::Denial, error::ApiError};

/// Public certificate lookup and project-scoped key administration.
pub trait ProjectKeys: Send + Sync {
    /// Whether a signer is configured. Wrap [`SigningKeys::read_only`] in [`ReadOnlyKeys`].
    fn administrable(&self) -> bool {
        true
    }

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
    /// Retire only the project's own key, returning whether it existed.
    fn delete_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<bool, SigningError>>;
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

    fn delete_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<bool, SigningError>> {
        Box::pin(self.delete_key(project))
    }
}

/// Exposes certificate lookup without allowing key administration.
pub struct ReadOnlyKeys<K>(pub K);

impl<K: ProjectKeys> ProjectKeys for ReadOnlyKeys<K> {
    fn administrable(&self) -> bool {
        false
    }

    fn public_key<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        self.0.public_key(project)
    }

    fn create_key<'a>(
        &'a self,
        _: &'a ProjectName,
        _: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(async { Err(SigningError::NotConfigured) })
    }

    fn extend_key<'a>(
        &'a self,
        _: &'a ProjectName,
        _: Option<u32>,
    ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
        Box::pin(async { Err(SigningError::NotConfigured) })
    }

    fn delete_key<'a>(&'a self, _: &'a ProjectName) -> BoxFuture<'a, Result<bool, SigningError>> {
        Box::pin(async { Err(SigningError::NotConfigured) })
    }
}

/// A global fallback can sign builds but does not satisfy OBS `forceprojectkeys`.
pub(crate) async fn project_chain_key(
    keys: &dyn ProjectKeys,
    scope: &ProjectName,
) -> Result<bool, SigningError> {
    match keys.public_key(scope).await {
        Ok(key) => Ok(matches!(key.owner, KeyOwner::Project(_))),
        Err(SigningError::NotFound) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) async fn require_key_admin(
    state: &AppState,
    enforce: bool,
    project: &ProjectName,
) -> Result<(), ApiError> {
    if enforce {
        let keys = state.signing_keys.as_deref().ok_or_else(unavailable)?;
        if !keys.administrable() && !project_chain_key(keys, project).await? {
            return Err(unavailable());
        }
    }
    Ok(())
}

pub(crate) async fn ensure_project_key(
    state: &AppState,
    enforce: bool,
    project: &ProjectName,
) -> Result<(), ApiError> {
    if !enforce {
        return Ok(());
    }
    let keys = state.signing_keys.as_deref().ok_or_else(unavailable)?;
    if !project_chain_key(keys, project).await? {
        keys.create_key(project, None)
            .await
            .map_err(|error| match error {
                SigningError::NotFound => ApiError::from(Denial::UnknownProject(project.clone())),
                other => other.into(),
            })?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use obsr_backend::PublicKeyInfo;

    use super::*;

    struct Lookup(Option<KeyOwner>);

    impl ProjectKeys for Lookup {
        fn public_key<'a>(
            &'a self,
            _: &'a ProjectName,
        ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
            Box::pin(async {
                Ok(ProjectKey {
                    owner: self.0.clone().ok_or(SigningError::NotFound)?,
                    armored: String::new(),
                    info: PublicKeyInfo {
                        algo: "RSA".into(),
                        keysize: 4096,
                        keyid: String::new(),
                        fingerprint: String::new(),
                        userid: String::new(),
                        expires: None,
                    },
                })
            })
        }

        fn create_key<'a>(
            &'a self,
            _: &'a ProjectName,
            _: Option<u32>,
        ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
            panic!("read-only wrapper delegated creation")
        }

        fn extend_key<'a>(
            &'a self,
            _: &'a ProjectName,
            _: Option<u32>,
        ) -> BoxFuture<'a, Result<ProjectKey, SigningError>> {
            panic!("read-only wrapper delegated extension")
        }

        fn delete_key<'a>(
            &'a self,
            _: &'a ProjectName,
        ) -> BoxFuture<'a, Result<bool, SigningError>> {
            panic!("read-only wrapper delegated deletion")
        }
    }

    #[tokio::test]
    async fn read_only_keys_reject_administration_locally() {
        let project = "A".parse().expect("project");
        let keys = ReadOnlyKeys(Lookup(None));
        assert!(!keys.administrable());
        assert!(matches!(
            keys.create_key(&project, None).await,
            Err(SigningError::NotConfigured)
        ));
        assert!(matches!(
            keys.extend_key(&project, Some(1)).await,
            Err(SigningError::NotConfigured)
        ));
        assert!(matches!(
            keys.delete_key(&project).await,
            Err(SigningError::NotConfigured)
        ));
    }

    #[tokio::test]
    async fn only_project_owners_satisfy_enforcement() {
        let child = "A:B".parse().expect("child");
        let parent = "A".parse().expect("parent");
        for (owner, expected) in [
            (Some(KeyOwner::Project(parent)), true),
            (Some(KeyOwner::Global), false),
            (None, false),
        ] {
            let keys = ReadOnlyKeys(Lookup(owner));
            assert_eq!(project_chain_key(&keys, &child).await.unwrap(), expected);
        }
    }
}
