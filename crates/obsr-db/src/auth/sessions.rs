//! BFF session storage and one-use OIDC login state.

use std::fmt;
use std::future::Future;
use std::time::Duration;

use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

/// SHA-256 of a BFF session token. The raw token must not be sent to PostgreSQL.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionHash(pub [u8; 32]);

impl fmt::Debug for SessionHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHash").finish_non_exhaustive()
    }
}

/// SHA-256 of the OIDC state value sent to the browser.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LoginStateHash(pub [u8; 32]);

impl fmt::Debug for LoginStateHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginStateHash").finish_non_exhaustive()
    }
}

/// Sealed tokens and metadata that were issued together.
#[derive(Clone, Copy)]
pub struct SessionTokens<'a> {
    /// Optional refresh token already sealed by the API; never a plaintext token.
    pub refresh_token_sealed: Option<&'a [u8]>,
    /// Optional ID token already sealed by the API, used as an `id_token_hint` at logout.
    pub id_token_sealed: Option<&'a [u8]>,
    /// Expiry time of the access token, which is not stored.
    pub access_expires_at: OffsetDateTime,
    /// Opaque IdP session identifier used for back-channel logout.
    pub idp_sid: Option<&'a str>,
}

impl fmt::Debug for SessionTokens<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTokens").finish_non_exhaustive()
    }
}

/// Initial state for a BFF session.
pub struct NewSession<'a> {
    /// Hash of the client-facing session token.
    pub id_hash: SessionHash,
    /// Local user account.
    pub user_id: i64,
    /// Secret used by the API for CSRF protection.
    pub csrf_secret: &'a [u8],
    /// The issued tokens and metadata.
    pub tokens: SessionTokens<'a>,
    /// Absolute expiry of the BFF session, independent of access-token expiry.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for NewSession<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewSession")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Data for a live BFF session.
#[non_exhaustive]
pub struct Session {
    /// Local user account.
    pub user_id: i64,
    /// Secret used by the API for CSRF protection.
    pub csrf_secret: Vec<u8>,
    /// Optional refresh token sealed by the API.
    pub refresh_token_sealed: Option<Vec<u8>>,
    /// Optional ID token sealed by the API for RP-Initiated Logout.
    pub id_token_sealed: Option<Vec<u8>>,
    /// Expiry time of the access token, which is not stored.
    pub access_expires_at: OffsetDateTime,
    /// Opaque IdP session identifier for back-channel logout.
    pub idp_sid: Option<String>,
    /// Time at which the session was created.
    pub created_at: OffsetDateTime,
    /// Most recent recorded activity, with writes throttled by the caller's touch interval.
    pub last_seen_at: OffsetDateTime,
    /// Absolute expiry of the BFF session.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("user_id", &self.user_id)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// OIDC login state to persist before redirecting the browser to the issuer.
pub struct NewLoginRequest<'a> {
    /// Hash of the state value.
    pub state_hash: LoginStateHash,
    /// PKCE verifier already sealed by the API.
    pub pkce_verifier_sealed: &'a [u8],
    /// Nonce to verify in the ID token.
    pub nonce: &'a str,
    /// Browser destination previously validated by the API.
    pub return_to: &'a str,
    /// The deadline for consuming this login request.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for NewLoginRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewLoginRequest")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// OIDC login state returned to the single consumer of the state value.
#[non_exhaustive]
pub struct LoginRequest {
    /// PKCE verifier sealed by the API.
    pub pkce_verifier_sealed: Vec<u8>,
    /// Nonce to verify in the ID token.
    pub nonce: String,
    /// Browser destination previously validated by the API.
    pub return_to: String,
    /// Time at which the login request was created.
    pub created_at: OffsetDateTime,
    /// The deadline for consuming this login request.
    pub expires_at: OffsetDateTime,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// Failure to read or change BFF authentication state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SessionError {
    /// The session hash is already in use.
    #[error("session hash already exists")]
    SessionExists,
    /// The login state hash is already in use.
    #[error("login state hash already exists")]
    LoginRequestExists,
    /// The local user account does not exist.
    #[error("unknown user")]
    UnknownUser,
    /// The minimum touch interval exceeds PostgreSQL's representable interval.
    #[error("touch interval is out of range")]
    InvalidTouchInterval,
    /// An unexpected database failure.
    #[error("session database operation failed")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for SessionError {
    fn from(error: sqlx::Error) -> Self {
        match crate::error::constraint(&error) {
            Some("ui_sessions_pkey") => Self::SessionExists,
            Some("ui_login_requests_pkey") => Self::LoginRequestExists,
            Some("ui_sessions_user_fkey") => Self::UnknownUser,
            _ => Self::Database(error),
        }
    }
}

/// Persists authentication state without managing the caller's transaction.
pub trait SessionRepository {
    /// Stores a session under the hash of its token.
    ///
    /// # Errors
    ///
    /// Returns an error if the hash is in use, the user does not exist, or PostgreSQL fails.
    fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        session: NewSession<'_>,
    ) -> impl Future<Output = Result<(), SessionError>> + Send;

    /// Reads a session only while the session itself is unexpired.
    ///
    /// Access-token expiry does not expire the session: the API can refresh the token.
    ///
    /// # Errors
    ///
    /// Returns an error if the database read fails.
    fn get_live(
        &self,
        conn: &mut PgConnection,
        id_hash: SessionHash,
    ) -> impl Future<Output = Result<Option<Session>, SessionError>> + Send;

    /// Updates last-seen time if the session is live and the minimum interval has elapsed.
    ///
    /// Returns `true` if the timestamp was updated.
    ///
    /// # Errors
    ///
    /// Returns an error if the interval is out of range or the database write fails.
    fn touch(
        &self,
        tx: &mut PgTransaction<'_>,
        id_hash: SessionHash,
        min_interval: Duration,
    ) -> impl Future<Output = Result<bool, SessionError>> + Send;

    /// Replaces all token fields, but only in a live session.
    ///
    /// Passing `None` clears a sealed token. If the IdP did not issue a new ID token,
    /// pass the previous sealed ID token to retain it.
    /// Returns `true` if the session was updated.
    ///
    /// # Errors
    ///
    /// Returns an error if the database write fails.
    fn update_tokens(
        &self,
        tx: &mut PgTransaction<'_>,
        id_hash: SessionHash,
        tokens: SessionTokens<'_>,
    ) -> impl Future<Output = Result<bool, SessionError>> + Send;

    /// Revokes a session by token hash, returning whether it existed.
    ///
    /// # Errors
    ///
    /// Returns an error if the database delete fails.
    fn revoke(
        &self,
        tx: &mut PgTransaction<'_>,
        id_hash: SessionHash,
    ) -> impl Future<Output = Result<bool, SessionError>> + Send;

    /// Revokes sessions for the exact IdP session identifier and returns the number deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the database delete fails.
    fn revoke_by_idp_sid(
        &self,
        tx: &mut PgTransaction<'_>,
        idp_sid: &str,
    ) -> impl Future<Output = Result<u64, SessionError>> + Send;

    /// Revokes all sessions of a local user and returns the number deleted.
    ///
    /// # Errors
    ///
    /// Returns an error if the database delete fails.
    fn revoke_all_for_user(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
    ) -> impl Future<Output = Result<u64, SessionError>> + Send;

    /// Deletes up to `limit` expired sessions or login requests, skipping locked records.
    ///
    /// # Errors
    ///
    /// Returns an error if the database delete fails.
    fn delete_expired(
        &self,
        tx: &mut PgTransaction<'_>,
        limit: u32,
    ) -> impl Future<Output = Result<u64, SessionError>> + Send;

    /// Stores a login request while it awaits the IdP callback.
    ///
    /// # Errors
    ///
    /// Returns an error if the state hash is in use or the database write fails.
    fn create_login_request(
        &self,
        tx: &mut PgTransaction<'_>,
        request: NewLoginRequest<'_>,
    ) -> impl Future<Output = Result<(), SessionError>> + Send;

    /// Consumes a login request and returns its credentials only if they have not expired.
    ///
    /// Commit the transaction before acting on the returned credentials to prevent replay.
    ///
    /// # Errors
    ///
    /// Returns an error if the database delete fails.
    fn take_login_request(
        &self,
        tx: &mut PgTransaction<'_>,
        state_hash: LoginStateHash,
    ) -> impl Future<Output = Result<Option<LoginRequest>, SessionError>> + Send;
}

/// Stateless PostgreSQL implementation of [`SessionRepository`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PgSessions;

impl SessionRepository for PgSessions {
    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        session: NewSession<'_>,
    ) -> Result<(), SessionError> {
        sqlx::query!(
            "INSERT INTO ui_sessions
             (id_hash, user_id, csrf_secret, refresh_token_sealed, access_expires_at, idp_sid,
              expires_at, id_token_sealed)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &session.id_hash.0[..],
            session.user_id,
            session.csrf_secret,
            session.tokens.refresh_token_sealed,
            session.tokens.access_expires_at,
            session.tokens.idp_sid,
            session.expires_at,
            session.tokens.id_token_sealed,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn get_live(
        &self,
        conn: &mut PgConnection,
        id_hash: SessionHash,
    ) -> Result<Option<Session>, SessionError> {
        Ok(sqlx::query_as!(
            Session,
            "SELECT user_id, csrf_secret, refresh_token_sealed, access_expires_at, idp_sid,
                    created_at, last_seen_at, expires_at, id_token_sealed
             FROM ui_sessions WHERE id_hash = $1 AND expires_at > clock_timestamp()",
            &id_hash.0[..],
        )
        .fetch_optional(conn)
        .await?)
    }

    async fn touch(
        &self,
        tx: &mut PgTransaction<'_>,
        id_hash: SessionHash,
        min_interval: Duration,
    ) -> Result<bool, SessionError> {
        let micros = i64::try_from(min_interval.as_nanos().div_ceil(1_000))
            .map_err(|_| SessionError::InvalidTouchInterval)?;
        let result = sqlx::query!(
            r"
            WITH locked AS MATERIALIZED (
                SELECT id_hash, last_seen_at, expires_at FROM ui_sessions
                WHERE id_hash = $1 AND expires_at > clock_timestamp()
                  AND clock_timestamp() - last_seen_at >= $2::bigint * interval '1 microsecond'
                FOR NO KEY UPDATE
            )
            UPDATE ui_sessions s SET last_seen_at = clock_timestamp()
            FROM locked WHERE s.id_hash = locked.id_hash AND locked.expires_at > clock_timestamp()
              AND clock_timestamp() - locked.last_seen_at >= $2::bigint * interval '1 microsecond'
            ",
            &id_hash.0[..],
            micros,
        )
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected() != 0)
    }

    async fn update_tokens(
        &self,
        tx: &mut PgTransaction<'_>,
        id_hash: SessionHash,
        tokens: SessionTokens<'_>,
    ) -> Result<bool, SessionError> {
        // Check expiry after taking the lock: waiting on a writer may outlast the session.
        let result = sqlx::query!(
            r"
            WITH locked AS MATERIALIZED (
                SELECT id_hash, expires_at FROM ui_sessions
                WHERE id_hash = $1 AND expires_at > clock_timestamp()
                FOR NO KEY UPDATE
            )
            UPDATE ui_sessions s
            SET refresh_token_sealed = $2, access_expires_at = $3, idp_sid = $4, id_token_sealed = $5
            FROM locked WHERE s.id_hash = locked.id_hash AND locked.expires_at > clock_timestamp()
            ",
            &id_hash.0[..],
            tokens.refresh_token_sealed,
            tokens.access_expires_at,
            tokens.idp_sid,
            tokens.id_token_sealed,
        )
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected() != 0)
    }

    async fn revoke(
        &self,
        tx: &mut PgTransaction<'_>,
        id_hash: SessionHash,
    ) -> Result<bool, SessionError> {
        let result = sqlx::query!("DELETE FROM ui_sessions WHERE id_hash = $1", &id_hash.0[..])
            .execute(&mut **tx)
            .await?;
        Ok(result.rows_affected() != 0)
    }

    async fn revoke_by_idp_sid(
        &self,
        tx: &mut PgTransaction<'_>,
        idp_sid: &str,
    ) -> Result<u64, SessionError> {
        let result = sqlx::query!("DELETE FROM ui_sessions WHERE idp_sid = $1", idp_sid)
            .execute(&mut **tx)
            .await?;
        Ok(result.rows_affected())
    }

    async fn revoke_all_for_user(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
    ) -> Result<u64, SessionError> {
        let result = sqlx::query!("DELETE FROM ui_sessions WHERE user_id = $1", user_id)
            .execute(&mut **tx)
            .await?;
        Ok(result.rows_affected())
    }

    async fn delete_expired(
        &self,
        tx: &mut PgTransaction<'_>,
        limit: u32,
    ) -> Result<u64, SessionError> {
        let deleted = sqlx::query_scalar!(
            r#"
            WITH sessions AS (
                DELETE FROM ui_sessions WHERE id_hash IN (
                    SELECT id_hash FROM ui_sessions WHERE expires_at <= statement_timestamp()
                    ORDER BY expires_at, id_hash LIMIT $1 FOR UPDATE SKIP LOCKED
                ) RETURNING 1
            ), requests AS (
                DELETE FROM ui_login_requests WHERE state_hash IN (
                    SELECT state_hash FROM ui_login_requests WHERE expires_at <= statement_timestamp()
                    ORDER BY expires_at, state_hash
                    LIMIT ($1 - (SELECT count(*) FROM sessions)) FOR UPDATE SKIP LOCKED
                ) RETURNING 1
            )
            SELECT (SELECT count(*) FROM sessions) + (SELECT count(*) FROM requests) AS "deleted!"
            "#,
            i64::from(limit),
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(deleted as u64)
    }

    async fn create_login_request(
        &self,
        tx: &mut PgTransaction<'_>,
        request: NewLoginRequest<'_>,
    ) -> Result<(), SessionError> {
        sqlx::query!(
            "INSERT INTO ui_login_requests
             (state_hash, pkce_verifier_sealed, nonce, return_to, expires_at) VALUES ($1, $2, $3, $4, $5)",
            &request.state_hash.0[..],
            request.pkce_verifier_sealed,
            request.nonce,
            request.return_to,
            request.expires_at,
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn take_login_request(
        &self,
        tx: &mut PgTransaction<'_>,
        state_hash: LoginStateHash,
    ) -> Result<Option<LoginRequest>, SessionError> {
        // Filter after DELETE so a request that expires while waiting is also discarded.
        Ok(sqlx::query_as!(
            LoginRequest,
            r#"
            WITH consumed AS (
                DELETE FROM ui_login_requests WHERE state_hash = $1
                RETURNING pkce_verifier_sealed, nonce, return_to, created_at, expires_at
            )
            SELECT pkce_verifier_sealed AS "pkce_verifier_sealed!", nonce AS "nonce!",
                   return_to AS "return_to!", created_at AS "created_at!", expires_at AS "expires_at!"
            FROM consumed WHERE expires_at > clock_timestamp()
            "#,
            &state_hash.0[..],
        )
        .fetch_optional(&mut **tx)
        .await?)
    }
}
