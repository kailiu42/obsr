//! SCM credential metadata and exact project or Yocto domain grants.

use futures_util::TryStreamExt as _;
use obsr_model::scm::{CredentialName, CredentialScope, ScmError, ScmUrl};
use sqlx::PgConnection;

/// The single recipient of a credential grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantTarget {
    /// Only this project may use the credential.
    Project(i64),
    /// Only this exact domain may use the credential; grants are not inherited.
    Domain(i64),
}

impl GrantTarget {
    fn columns(self) -> (Option<i64>, Option<i64>) {
        match self {
            Self::Project(id) => (Some(id), None),
            Self::Domain(id) => (None, Some(id)),
        }
    }
}

/// Registered credential metadata. Secrets are never stored here.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScmCredential {
    /// Stable credential ID.
    pub id: i64,
    /// Opaque credential name.
    pub name: CredentialName,
    /// Validated URL scope.
    pub scope: CredentialScope,
}

/// Failure to register, change, or resolve credential metadata.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CredentialError {
    /// A stored name or scope did not validate.
    #[error("invalid stored scm credential metadata")]
    InvalidStoredValue(#[from] ScmError),
    /// A stored port was outside the model's integer range.
    #[error("invalid stored scm credential port")]
    InvalidStoredPort(#[from] std::num::TryFromIntError),
    /// PostgreSQL could not perform the credential operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// PostgreSQL credential metadata and grants.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgScmCredentials;

impl PgScmCredentials {
    /// Registers an opaque credential name with an already validated scope.
    ///
    /// Registration does not grant use of the credential.
    ///
    /// # Errors
    ///
    /// Returns a database error for a duplicate name or a failed insert.
    pub async fn register_credential(
        &self,
        conn: &mut PgConnection,
        name: &CredentialName,
        scope: &CredentialScope,
    ) -> Result<i64, CredentialError> {
        Ok(sqlx::query_scalar(
            "INSERT INTO scm_credentials (name, host, port, path_prefix)
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(name.as_str())
        .bind(scope.host())
        .bind(i32::from(scope.port()))
        .bind(scope.path_prefix())
        .fetch_one(conn)
        .await?)
    }

    /// Reads registered metadata without granting or authorizing its use.
    ///
    /// # Errors
    ///
    /// Returns an error if stored metadata is invalid or the read fails.
    pub async fn by_name(
        &self,
        conn: &mut PgConnection,
        name: &CredentialName,
    ) -> Result<Option<ScmCredential>, CredentialError> {
        sqlx::query_as::<_, CredentialRow>(
            "SELECT id, name, host, port, path_prefix FROM scm_credentials WHERE name = $1",
        )
        .bind(name.as_str())
        .fetch_optional(conn)
        .await?
        .map(TryInto::try_into)
        .transpose()
    }

    /// Grants use to a single project or domain. Repeating a grant is idempotent.
    ///
    /// # Errors
    ///
    /// Returns a database error if the credential or target does not exist, or the write fails.
    pub async fn grant_credential(
        &self,
        conn: &mut PgConnection,
        credential_id: i64,
        target: GrantTarget,
    ) -> Result<(), CredentialError> {
        let (project_id, domain_id) = target.columns();
        sqlx::query(
            "INSERT INTO scm_credential_grants (credential_id, project_id, domain_id)
             VALUES ($1, $2, $3) ON CONFLICT ON CONSTRAINT scm_credential_grants_target_key DO NOTHING",
        )
        .bind(credential_id)
        .bind(project_id)
        .bind(domain_id)
        .execute(conn)
        .await?;
        Ok(())
    }

    /// Revokes only the named credential's grant to the specified target.
    ///
    /// # Errors
    ///
    /// Returns a database error if the grant could not be removed.
    pub async fn revoke_credential(
        &self,
        conn: &mut PgConnection,
        credential_id: i64,
        target: GrantTarget,
    ) -> Result<(), CredentialError> {
        let (project_id, domain_id) = target.columns();
        sqlx::query(
            "DELETE FROM scm_credential_grants
             WHERE credential_id = $1 AND (project_id = $2 OR domain_id = $3)",
        )
        .bind(credential_id)
        .bind(project_id)
        .bind(domain_id)
        .execute(conn)
        .await?;
        Ok(())
    }

    /// Resolves a credential granted to this live project, or `None` for anonymous access.
    ///
    /// # Errors
    ///
    /// Returns an error if stored metadata is invalid or the lookup fails.
    pub async fn for_project(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
        url: &ScmUrl,
    ) -> Result<Option<CredentialName>, CredentialError> {
        credential_for_project(conn, project_id, url).await
    }

    /// Resolves a credential granted to this exact domain, or `None` for anonymous access.
    ///
    /// # Errors
    ///
    /// Returns an error if stored metadata is invalid or the lookup fails.
    pub async fn for_domain(
        &self,
        conn: &mut PgConnection,
        domain_id: i64,
        url: &ScmUrl,
    ) -> Result<Option<CredentialName>, CredentialError> {
        resolve(conn, GrantTarget::Domain(domain_id), url).await
    }
}

pub(crate) async fn credential_for_project(
    conn: &mut PgConnection,
    project_id: i64,
    url: &ScmUrl,
) -> Result<Option<CredentialName>, CredentialError> {
    resolve(conn, GrantTarget::Project(project_id), url).await
}

async fn resolve(
    conn: &mut PgConnection,
    target: GrantTarget,
    url: &ScmUrl,
) -> Result<Option<CredentialName>, CredentialError> {
    let (project_id, domain_id) = target.columns();
    let mut rows = sqlx::query_as::<_, CredentialRow>(
        "SELECT c.id, c.name, c.host, c.port, c.path_prefix
         FROM scm_credentials c JOIN scm_credential_grants g ON g.credential_id = c.id
         WHERE c.host = $1 AND c.port = $2 AND (
             g.project_id = (SELECT id FROM projects WHERE id = $3 AND deleted_at IS NULL)
             OR g.domain_id = $4
         )
         ORDER BY octet_length(c.path_prefix) DESC, c.name",
    )
    .bind(url.host())
    .bind(i32::from(url.port()))
    .bind(project_id)
    .bind(domain_id)
    .fetch(conn);
    while let Some(row) = rows.try_next().await? {
        let credential = ScmCredential::try_from(row)?;
        if credential.scope.allows(url) {
            return Ok(Some(credential.name));
        }
    }
    Ok(None)
}

#[derive(sqlx::FromRow)]
struct CredentialRow {
    id: i64,
    name: String,
    host: String,
    port: i32,
    path_prefix: String,
}

impl TryFrom<CredentialRow> for ScmCredential {
    type Error = CredentialError;

    fn try_from(row: CredentialRow) -> Result<Self, Self::Error> {
        let scope = CredentialScope::new(&row.host, row.port.try_into()?, &row.path_prefix)?;
        // Ordering relies on the canonical prefix length written at registration.
        if scope.host() != row.host || scope.path_prefix() != row.path_prefix {
            return Err(ScmError::CredentialScope.into());
        }
        Ok(Self {
            id: row.id,
            name: row.name.try_into()?,
            scope,
        })
    }
}
