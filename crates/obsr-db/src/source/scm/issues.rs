//! Per-package diagnostics reported by an SCM synchronization.

use std::borrow::Cow;

use sqlx::{PgConnection, PgTransaction};

use super::queue::{ScmClaim, ScmError, lock_claim};

/// A fixed classification for a package synchronization issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScmSyncIssueCode {
    /// The package name is not valid.
    InvalidName,
    /// The package metadata is not valid.
    InvalidMeta,
    /// The package link is not valid.
    InvalidLink,
    /// The project configuration is not valid.
    InvalidConfig,
    /// The synchronized content exceeds a configured limit.
    TooLarge,
    /// The package is locked against modification.
    PackageLocked,
    /// The synchronized content could not be stored.
    Storage,
}

impl ScmSyncIssueCode {
    /// Returns the stable database code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid_name",
            Self::InvalidMeta => "invalid_meta",
            Self::InvalidLink => "invalid_link",
            Self::InvalidConfig => "invalid_config",
            Self::TooLarge => "too_large",
            Self::PackageLocked => "package_locked",
            Self::Storage => "storage",
        }
    }

    fn from_db(value: &str) -> Result<Self, ScmSyncIssueError> {
        Ok(match value {
            "invalid_name" => Self::InvalidName,
            "invalid_meta" => Self::InvalidMeta,
            "invalid_link" => Self::InvalidLink,
            "invalid_config" => Self::InvalidConfig,
            "too_large" => Self::TooLarge,
            "package_locked" => Self::PackageLocked,
            "storage" => Self::Storage,
            _ => return Err(ScmSyncIssueError::InvalidCode),
        })
    }

    /// Returns a diagnostic that never includes input content or URLs.
    #[must_use]
    pub fn detail(self) -> &'static str {
        match self {
            Self::InvalidName => "invalid package name",
            Self::InvalidMeta => "invalid package metadata",
            Self::InvalidLink => "invalid package link",
            Self::InvalidConfig => "invalid project configuration",
            Self::TooLarge => "synchronized content exceeds the configured limits",
            Self::PackageLocked => "package is locked",
            Self::Storage => "unable to store synchronized content",
        }
    }
}

/// A diagnostic for one name reported by an SCM synchronization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScmSyncIssue {
    package_name: String,
    code: ScmSyncIssueCode,
}

impl ScmSyncIssue {
    /// Creates a diagnostic without requiring the input to be a valid package name.
    ///
    /// # Errors
    ///
    /// The name must be 1–255 bytes and must not contain control characters.
    pub fn new<'name>(
        package_name: impl Into<Cow<'name, str>>,
        code: ScmSyncIssueCode,
    ) -> Result<Self, ScmSyncIssueError> {
        let package_name = package_name.into();
        if !(1..=255).contains(&package_name.len()) || package_name.chars().any(char::is_control) {
            return Err(ScmSyncIssueError::InvalidName);
        }
        Ok(Self {
            package_name: package_name.into_owned(),
            code,
        })
    }

    /// Returns the untrusted name reported by synchronization.
    #[must_use]
    pub fn package_name(&self) -> &str {
        &self.package_name
    }

    /// Returns the fixed classification for this name.
    #[must_use]
    pub fn code(&self) -> ScmSyncIssueCode {
        self.code
    }

    /// Returns the fixed diagnostic for this classification.
    #[must_use]
    pub fn detail(&self) -> &'static str {
        self.code.detail()
    }
}

/// Failure to validate or persist synchronization diagnostics.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScmSyncIssueError {
    /// A diagnostic's untrusted name cannot be stored.
    #[error("SCM issue name must be 1–255 bytes without control characters")]
    InvalidName,
    /// The database returned an unrecognized classification.
    #[error("invalid stored SCM issue code")]
    InvalidCode,
    /// The synchronization claim could not be locked.
    #[error(transparent)]
    Claim(#[from] ScmError),
    /// PostgreSQL could not perform the operation.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Replaces the source's diagnostics, coalescing identical (name, code) pairs.
///
/// Call after locking the project and packages being updated. The replacement
/// remains subject to commit or rollback with the synchronization result.
///
/// # Errors
///
/// Fails if the claim no longer owns a live lease or a database operation fails.
pub async fn replace_sync_issues(
    tx: &mut PgTransaction<'_>,
    claim: &ScmClaim,
    issues: &[ScmSyncIssue],
) -> Result<(), ScmSyncIssueError> {
    lock_claim(tx, claim).await?;
    sqlx::query("DELETE FROM scm_sync_issues WHERE source_id = $1")
        .bind(claim.id)
        .execute(&mut **tx)
        .await?;
    if issues.is_empty() {
        return Ok(());
    }

    let mut names = Vec::with_capacity(issues.len());
    let mut codes = Vec::with_capacity(issues.len());
    let mut details = Vec::with_capacity(issues.len());
    for issue in issues {
        names.push(issue.package_name());
        codes.push(issue.code().as_str());
        details.push(issue.detail());
    }
    sqlx::query(
        "INSERT INTO scm_sync_issues (source_id, package_name, code, detail)
         SELECT $1, package_name, code, detail
         FROM unnest($2::text[], $3::text[], $4::text[]) AS issue(package_name, code, detail)
         ON CONFLICT (source_id, package_name, code) DO NOTHING",
    )
    .bind(claim.id)
    .bind(&names)
    .bind(&codes)
    .bind(&details)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Lists the source's diagnostics in name and code order.
///
/// # Errors
///
/// Fails if PostgreSQL cannot read the diagnostics or stored data is invalid.
pub async fn list_sync_issues(
    conn: &mut PgConnection,
    source_id: i64,
) -> Result<Vec<ScmSyncIssue>, ScmSyncIssueError> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT package_name, code FROM scm_sync_issues
         WHERE source_id = $1 ORDER BY package_name, code COLLATE \"C\"",
    )
    .bind(source_id)
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|(name, code)| ScmSyncIssue::new(name, ScmSyncIssueCode::from_db(&code)?))
        .collect()
}
