//! Storage for operation tokens. Only the API handles bearer values, AEAD and authorization.
//!
//! Submit the version observed during authentication. Recheck permissions in the same
//! short transaction as [`TriggerTokenRepository::start`], roll back on any error, and
//! commit before dispatch. Settle the result separately after dispatch.

use std::{fmt, future::Future};

use obsr_model::types::{TriggerInvocationId, TriggerOperation, TriggerTokenId};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::source::packages::{PackageError, PackageRepository, PgPackages};
use crate::source::projects::{PgProjects, ProjectError, ProjectRepository};
use crate::transitions::StateMachine;

/// SHA-256 of the high-entropy token value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenDigest(pub [u8; 32]);

/// Digest of a verified, signed request body, never a signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MessageDigest(pub [u8; 32]);

/// API-sealed value with authentication tag and independent key selector.
#[derive(PartialEq, Eq)]
pub struct TokenSeal {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub key_id: String,
}

/// Complete token for insertion; include the reserved ID and scope in AEAD associated data.
pub struct NewTriggerToken<'a> {
    pub id: TriggerTokenId,
    pub owner_id: i64,
    pub binding: Option<TriggerTarget>,
    pub operation: TriggerOperation,
    pub description: &'a str,
    pub digest: TokenDigest,
    pub seal: TokenSeal,
}

/// Owner-visible metadata, excluding even the digest and key selector.
#[derive(PartialEq, Eq)]
#[non_exhaustive]
pub struct TriggerToken {
    pub id: TriggerTokenId,
    pub owner_id: i64,
    pub binding: Option<TriggerTarget>,
    pub operation: TriggerOperation,
    pub description: String,
    pub state: TokenState,
    /// Changes on edits and resealing, not on use.
    pub version: i64,
    pub triggered_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
}

/// Private projection for webhook verification and key rotation.
#[derive(Debug)]
pub struct SealedToken {
    pub token: TriggerToken,
    pub seal: TokenSeal,
}

/// A single owner-scoped edit. Revocation is permanent.
#[derive(Clone, Copy)]
pub enum TokenChange<'a> {
    Enable,
    Disable,
    Revoke,
    Describe(&'a str),
}

/// Stable identity of a token binding or invocation target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerTarget {
    /// Only scmsync tokens may bind a project; unbound rebuilds may also target one.
    Project(i64),
    Package(i64),
}

impl TriggerTarget {
    fn ids(self) -> (Option<i64>, Option<i64>) {
        match self {
            Self::Project(id) => (Some(id), None),
            Self::Package(id) => (None, Some(id)),
        }
    }
}

/// Authenticated operation and requested scope, rechecked at admission.
#[derive(Debug, Clone, Copy)]
pub struct TriggerRequest {
    pub token_id: TriggerTokenId,
    pub owner_id: i64,
    pub version: i64,
    pub operation: TriggerOperation,
    pub target: TriggerTarget,
    /// Set only after signature verification. Ordinary calls may be repeated freely.
    pub message_digest: Option<MessageDigest>,
}

macro_rules! redacted_debug {
    ($($ty:ty),+) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    )+};
}
redacted_debug!(
    TokenDigest,
    MessageDigest,
    TokenSeal,
    NewTriggerToken<'_>,
    TriggerToken,
    TokenChange<'_>
);

/// Public error categories. PostgreSQL DETAIL can contain the entire rejected row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TriggerError {
    #[error("invalid token or owner")]
    Invalid,
    #[error("token disabled")]
    Disabled,
    #[error("target not found")]
    Target,
    #[error("duplicate signed invocation")]
    Duplicate,
    #[error("conflicting token version or invocation outcome")]
    Conflict,
    #[error("trigger storage failure")]
    Storage,
}

impl From<sqlx::Error> for TriggerError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

/// Lifecycle of an issued token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenState {
    Enabled,
    Disabled,
    Revoked,
}

impl StateMachine for TokenState {
    const MACHINE: &'static str = "trigger_tokens";
    const STATES: &'static [Self] = &[Self::Enabled, Self::Disabled, Self::Revoked];
    const INITIAL: &'static [Self] = &[Self::Enabled];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Enabled, Self::Disabled),
        (Self::Disabled, Self::Enabled),
        (Self::Enabled, Self::Revoked),
        (Self::Disabled, Self::Revoked),
    ];
    fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Revoked => "revoked",
        }
    }
}

impl TokenState {
    fn edited(self, change: TokenChange<'_>) -> Result<Self, TriggerError> {
        let next = match change {
            TokenChange::Enable => Self::Enabled,
            TokenChange::Disable => Self::Disabled,
            TokenChange::Revoke => Self::Revoked,
            TokenChange::Describe(_) => self,
        };
        if Self::allows(self, next) || (self == next && self != Self::Revoked) {
            Ok(next)
        } else {
            Err(TriggerError::Invalid)
        }
    }
}

/// Terminal dispatch outcome, deliberately without free-form error details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerResult {
    Succeeded,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvocationState {
    Started,
    Finished(TriggerResult),
}

impl StateMachine for InvocationState {
    const MACHINE: &'static str = "trigger_invocations";
    const STATES: &'static [Self] = &[
        Self::Started,
        Self::Finished(TriggerResult::Succeeded),
        Self::Finished(TriggerResult::Failed),
    ];
    const INITIAL: &'static [Self] = &[Self::Started];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Started, Self::Finished(TriggerResult::Succeeded)),
        (Self::Started, Self::Finished(TriggerResult::Failed)),
    ];
    fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Finished(TriggerResult::Succeeded) => "succeeded",
            Self::Finished(TriggerResult::Failed) => "failed",
        }
    }
}

impl InvocationState {
    fn settle(self, result: TriggerResult) -> Result<Self, TriggerError> {
        let next = Self::Finished(result);
        if self == next || Self::allows(self, next) {
            Ok(next)
        } else {
            Err(TriggerError::Conflict)
        }
    }
}

/// Token management and audit operations in caller-owned transactions.
pub trait TriggerTokenRepository: Sync {
    /// Allocate before sealing. An unused sequence value leaves no partial row.
    fn reserve_id(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<TriggerTokenId, TriggerError>> + Send;
    /// Insert an enabled token for a live owner and optional live package.
    fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        token: &NewTriggerToken<'_>,
    ) -> impl Future<Output = Result<(), TriggerError>> + Send;
    /// List non-revoked tokens, including disabled ones, in ID order.
    fn list(
        &self,
        conn: &mut PgConnection,
        owner_id: i64,
    ) -> impl Future<Output = Result<Vec<TriggerToken>, TriggerError>> + Send;
    /// Look up bearer metadata without loading ciphertext.
    fn lookup(
        &self,
        conn: &mut PgConnection,
        digest: TokenDigest,
    ) -> impl Future<Output = Result<Option<TriggerToken>, TriggerError>> + Send;
    /// Read the seal and associated data from the same snapshot.
    fn sealed(
        &self,
        conn: &mut PgConnection,
        id: TriggerTokenId,
    ) -> impl Future<Output = Result<Option<SealedToken>, TriggerError>> + Send;
    /// Return all referenced key IDs, including keys protecting disabled tokens.
    fn key_ids(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<Vec<String>, TriggerError>> + Send;
    /// Edit metadata or atomically destroy the seal.
    fn update(
        &self,
        tx: &mut PgTransaction<'_>,
        owner_id: i64,
        id: TriggerTokenId,
        change: TokenChange<'_>,
    ) -> impl Future<Output = Result<(), TriggerError>> + Send;
    /// Replace the seal only if the authenticated snapshot is still current.
    fn reseal(
        &self,
        tx: &mut PgTransaction<'_>,
        owner_id: i64,
        id: TriggerTokenId,
        version: i64,
        seal: &TokenSeal,
    ) -> impl Future<Output = Result<(), TriggerError>> + Send;
    /// Serialize acceptance against management edits and recent signed invocations.
    fn start(
        &self,
        tx: &mut PgTransaction<'_>,
        request: TriggerRequest,
    ) -> impl Future<Output = Result<TriggerInvocationId, TriggerError>> + Send;
    /// Record a terminal result once. Repeating that same result is harmless.
    fn finish(
        &self,
        tx: &mut PgTransaction<'_>,
        id: TriggerInvocationId,
        result: TriggerResult,
    ) -> impl Future<Output = Result<(), TriggerError>> + Send;
}

struct TokenRow {
    id: i64,
    owner_id: i64,
    project_id: Option<i64>,
    package_id: Option<i64>,
    operation: String,
    description: String,
    state: String,
    version: i64,
    triggered_at: Option<OffsetDateTime>,
    revoked_at: Option<OffsetDateTime>,
}

fn operation(value: &str) -> Result<TriggerOperation, TriggerError> {
    use TriggerOperation::{Rebuild, Release, Runservice, Scmsync};
    [Rebuild, Release, Runservice, Scmsync]
        .into_iter()
        .find(|op| op.as_str() == value)
        .ok_or(TriggerError::Storage)
}

fn binding(
    project_id: Option<i64>,
    package_id: Option<i64>,
) -> Result<Option<TriggerTarget>, TriggerError> {
    match (project_id, package_id) {
        (Some(id), None) => Ok(Some(TriggerTarget::Project(id))),
        (None, Some(id)) => Ok(Some(TriggerTarget::Package(id))),
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(TriggerError::Storage),
    }
}

impl TryFrom<TokenRow> for TriggerToken {
    type Error = TriggerError;
    fn try_from(row: TokenRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id.try_into().map_err(|_| TriggerError::Storage)?,
            owner_id: row.owner_id,
            binding: binding(row.project_id, row.package_id)?,
            operation: operation(&row.operation)?,
            description: row.description,
            state: TokenState::from_db_str(&row.state).ok_or(TriggerError::Storage)?,
            version: row.version,
            triggered_at: row.triggered_at,
            revoked_at: row.revoked_at,
        })
    }
}

async fn lock_scope(
    tx: &mut PgTransaction<'_>,
    owner: i64,
    target: Option<TriggerTarget>,
) -> Result<(), TriggerError> {
    sqlx::query_scalar!(
        "SELECT id FROM users WHERE id = $1 AND suspended_at IS NULL FOR SHARE",
        owner
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(TriggerError::Invalid)?;
    match target {
        Some(TriggerTarget::Project(id)) => {
            PgProjects.lock(tx, id).await.map_err(|e| match e {
                ProjectError::NotFound => TriggerError::Target,
                _ => TriggerError::Storage,
            })?;
        }
        Some(TriggerTarget::Package(id)) => {
            PgPackages.lock(tx, id).await.map_err(|e| match e {
                PackageError::NotFound => TriggerError::Target,
                _ => TriggerError::Storage,
            })?;
        }
        None => {}
    }
    Ok(())
}

/// PostgreSQL operation token store.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgTriggerTokens;

impl TriggerTokenRepository for PgTriggerTokens {
    async fn reserve_id(&self, conn: &mut PgConnection) -> Result<TriggerTokenId, TriggerError> {
        sqlx::query_scalar!(r#"SELECT nextval('trigger_tokens_id_seq') AS "id!""#)
            .fetch_one(conn)
            .await?
            .try_into()
            .map_err(|_| TriggerError::Storage)
    }

    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        token: &NewTriggerToken<'_>,
    ) -> Result<(), TriggerError> {
        if matches!(token.binding, Some(TriggerTarget::Project(_)))
            && token.operation != TriggerOperation::Scmsync
        {
            return Err(TriggerError::Invalid);
        }
        lock_scope(tx, token.owner_id, token.binding).await?;
        let (project_id, package_id) = token.binding.map_or((None, None), TriggerTarget::ids);
        sqlx::query!(
            "INSERT INTO trigger_tokens
             (id, owner_id, project_id, package_id, operation, description, digest, ciphertext, nonce, key_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
            token.id.get(),
            token.owner_id,
            project_id,
            package_id,
            token.operation.as_str(),
            token.description,
            &token.digest.0[..],
            &token.seal.ciphertext[..],
            &token.seal.nonce[..],
            &token.seal.key_id,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn list(
        &self,
        conn: &mut PgConnection,
        owner_id: i64,
    ) -> Result<Vec<TriggerToken>, TriggerError> {
        sqlx::query_as!(
            TokenRow,
            "SELECT id, owner_id, project_id, package_id, operation, description, state, version,
                    triggered_at, revoked_at
             FROM trigger_tokens WHERE owner_id = $1 AND state <> 'revoked' ORDER BY id",
            owner_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(TriggerToken::try_from)
        .collect()
    }

    async fn lookup(
        &self,
        conn: &mut PgConnection,
        digest: TokenDigest,
    ) -> Result<Option<TriggerToken>, TriggerError> {
        sqlx::query_as!(
            TokenRow,
            "SELECT id, owner_id, project_id, package_id, operation, description, state, version,
                    triggered_at, revoked_at
             FROM trigger_tokens WHERE digest = $1 AND state <> 'revoked'",
            &digest.0[..],
        )
        .fetch_optional(conn)
        .await?
        .map(TriggerToken::try_from)
        .transpose()
    }

    async fn sealed(
        &self,
        conn: &mut PgConnection,
        id: TriggerTokenId,
    ) -> Result<Option<SealedToken>, TriggerError> {
        let Some(row) = sqlx::query!(
            r#"SELECT id, owner_id, project_id, package_id, operation, description, state, version,
                      triggered_at, revoked_at, ciphertext AS "ciphertext!",
                      nonce AS "nonce!", key_id AS "key_id!"
               FROM trigger_tokens WHERE id = $1 AND state <> 'revoked'"#,
            id.get(),
        )
        .fetch_optional(conn)
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(SealedToken {
            token: TokenRow {
                id: row.id,
                owner_id: row.owner_id,
                project_id: row.project_id,
                package_id: row.package_id,
                operation: row.operation,
                description: row.description,
                state: row.state,
                version: row.version,
                triggered_at: row.triggered_at,
                revoked_at: row.revoked_at,
            }
            .try_into()?,
            seal: TokenSeal {
                ciphertext: row.ciphertext,
                nonce: row.nonce.try_into().map_err(|_| TriggerError::Storage)?,
                key_id: row.key_id,
            },
        }))
    }

    async fn key_ids(&self, conn: &mut PgConnection) -> Result<Vec<String>, TriggerError> {
        Ok(sqlx::query_scalar!(
            r#"SELECT DISTINCT key_id AS "key_id!" FROM trigger_tokens
               WHERE key_id IS NOT NULL ORDER BY key_id"#,
        )
        .fetch_all(conn)
        .await?)
    }

    async fn update(
        &self,
        tx: &mut PgTransaction<'_>,
        owner_id: i64,
        id: TriggerTokenId,
        change: TokenChange<'_>,
    ) -> Result<(), TriggerError> {
        let current = sqlx::query!(
            "SELECT state, version FROM trigger_tokens WHERE id=$1 AND owner_id=$2 FOR UPDATE",
            id.get(),
            owner_id
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(TriggerError::Invalid)?;
        let next = TokenState::from_db_str(&current.state)
            .ok_or(TriggerError::Storage)?
            .edited(change)?;
        let description = if let TokenChange::Describe(text) = change {
            Some(text)
        } else {
            None
        };
        let updated = sqlx::query!(
            "UPDATE trigger_tokens SET state=$3, description=COALESCE($4, description),
                version=version+1,
                revoked_at=CASE WHEN $3='revoked' THEN clock_timestamp() END,
                ciphertext=CASE WHEN $3<>'revoked' THEN ciphertext END,
                nonce=CASE WHEN $3<>'revoked' THEN nonce END,
                key_id=CASE WHEN $3<>'revoked' THEN key_id END
             WHERE id=$1 AND owner_id=$2 AND state=$5 AND version=$6",
            id.get(),
            owner_id,
            next.as_str(),
            description,
            current.state,
            current.version,
        )
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(TriggerError::Conflict);
        }
        Ok(())
    }

    async fn reseal(
        &self,
        tx: &mut PgTransaction<'_>,
        owner_id: i64,
        id: TriggerTokenId,
        version: i64,
        seal: &TokenSeal,
    ) -> Result<(), TriggerError> {
        let updated = sqlx::query!(
            "UPDATE trigger_tokens SET ciphertext=$4, nonce=$5, key_id=$6, version=version+1
            WHERE id=$1 AND owner_id=$2 AND version=$3 AND state <> 'revoked'",
            id.get(),
            owner_id,
            version,
            &seal.ciphertext[..],
            &seal.nonce[..],
            &seal.key_id
        )
        .execute(&mut **tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Err(TriggerError::Conflict);
        }
        Ok(())
    }

    async fn start(
        &self,
        tx: &mut PgTransaction<'_>,
        request: TriggerRequest,
    ) -> Result<TriggerInvocationId, TriggerError> {
        lock_scope(tx, request.owner_id, Some(request.target)).await?;
        let id = request.token_id.get();
        let row = sqlx::query!(
            "SELECT state, version, operation, project_id, package_id FROM trigger_tokens
             WHERE id=$1 AND owner_id=$2 FOR UPDATE",
            id,
            request.owner_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(TriggerError::Invalid)?;
        match TokenState::from_db_str(&row.state) {
            Some(TokenState::Enabled) => (),
            Some(TokenState::Disabled) => return Err(TriggerError::Disabled),
            _ => return Err(TriggerError::Invalid),
        }
        let binding = binding(row.project_id, row.package_id)?;
        if row.version != request.version
            || row.operation != request.operation.as_str()
            || binding.is_some_and(|target| target != request.target)
            || (request.message_digest.is_some() && binding.is_none())
        {
            return Err(TriggerError::Invalid);
        }
        if matches!(request.target, TriggerTarget::Project(_))
            && !matches!(
                request.operation,
                TriggerOperation::Rebuild | TriggerOperation::Scmsync
            )
        {
            return Err(TriggerError::Invalid);
        }
        let (project_id, package_id) = request.target.ids();
        // A separate statement after taking the lock sees the previous holder's commit.
        // Sample the clock once, not at transaction start or twice across a window edge.
        let digest = request.message_digest.as_ref().map(|d| &d.0[..]);
        let invocation = sqlx::query_scalar!(
            r#"WITH stamp AS (SELECT clock_timestamp() AS ts), accepted AS (
               INSERT INTO trigger_invocations (token_id,project_id,package_id,started_at,message_digest)
               SELECT $1,$2,$3,ts,$4 FROM stamp
               WHERE $4::bytea IS NULL OR NOT EXISTS (
                   SELECT 1 FROM trigger_invocations WHERE token_id=$1 AND message_digest=$4
                     AND started_at > stamp.ts - interval '5 minutes')
               RETURNING id, started_at)
            UPDATE trigger_tokens t SET triggered_at=a.started_at FROM accepted a
            WHERE t.id=$1 RETURNING a.id AS "id!""#,
            id,
            project_id,
            package_id,
            digest
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(TriggerError::Duplicate)?;
        invocation.try_into().map_err(|_| TriggerError::Storage)
    }

    async fn finish(
        &self,
        tx: &mut PgTransaction<'_>,
        id: TriggerInvocationId,
        result: TriggerResult,
    ) -> Result<(), TriggerError> {
        let current = sqlx::query_scalar!(
            "SELECT result FROM trigger_invocations WHERE id=$1 FOR UPDATE",
            id.get()
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(TriggerError::Invalid)?;
        let state = InvocationState::from_db_str(&current).ok_or(TriggerError::Storage)?;
        let next = state.settle(result)?;
        if state != next {
            sqlx::query!(
                "UPDATE trigger_invocations SET result=$2,
                     finished_at=GREATEST(started_at,clock_timestamp())
                 WHERE id=$1 AND result='started'",
                id.get(),
                next.as_str(),
            )
            .execute(&mut **tx)
            .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn revocation_is_permanent(steps in prop::collection::vec(0u8..4, 1..64)) {
            let mut state = TokenState::Enabled;
            let mut enabled = Some(true);
            for step in steps {
                let change = match step {
                    0 => TokenChange::Enable,
                    1 => TokenChange::Disable,
                    2 => TokenChange::Revoke,
                    _ => TokenChange::Describe("edited"),
                };
                let updated = state.edited(change);
                prop_assert_eq!(updated.is_ok(), enabled.is_some());
                if let Ok(next) = updated { state = next; }
                enabled = enabled.and_then(|old| match step {
                    0 => Some(true), 1 => Some(false), 2 => None, _ => Some(old)
                });
                let expected = match enabled {
                    Some(true) => TokenState::Enabled,
                    Some(false) => TokenState::Disabled,
                    None => TokenState::Revoked,
                };
                prop_assert_eq!(state, expected);
            }
        }

        #[test]
        fn first_result_wins(steps in prop::collection::vec(any::<bool>(), 1..64)) {
            let outcome = |success| if success { TriggerResult::Succeeded } else { TriggerResult::Failed };
            let first = outcome(steps[0]);
            let mut state = InvocationState::Started;
            for success in steps {
                let result = outcome(success);
                let next = state.settle(result);
                prop_assert_eq!(next.is_ok(), result == first);
                if let Ok(new) = next { state = new; }
                prop_assert_eq!(state, InvocationState::Finished(first));
            }
        }
    }
}
