use std::{sync::Arc, time::Duration};

use axum::http::{HeaderValue, StatusCode, header};
use obsr_db::{
    advisory,
    auth::{
        sessions::{PgSessions, Session, SessionHash, SessionRepository, SessionTokens},
        users::{PgUsers, User, UserRepository},
    },
};
use obsr_model::types::GlobalRole;
use obsr_oidc::{RpError, TokenSet, VerifiedToken};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::{
    sync::Mutex,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

use super::{Bff, seal};
use crate::{
    app::AppState,
    auth::{Credential, Principal, PrincipalKind},
    error::ApiError,
};

pub(super) const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
const REFRESH_AHEAD: Duration = Duration::from_secs(30);
const REFRESH_BUDGET: Duration = Duration::from_secs(30);
pub(super) const REFRESH_LABEL: &[u8] = b"refresh";
pub(super) const ID_TOKEN_LABEL: &[u8] = b"id_token";

#[derive(Clone)]
pub(super) struct LiveSession {
    pub(super) hash: SessionHash,
    pub(super) row: Arc<Session>,
}

pub(super) struct Account {
    pub(super) user: User,
    pub(super) roles: Vec<GlobalRole>,
}

impl Account {
    pub(super) fn principal(&self) -> Principal {
        Principal::User {
            user_id: self.user.id,
            login: self.user.login.clone(),
            global_roles: self.roles.clone(),
            kind: PrincipalKind::Human,
            credential: Credential::Session,
        }
    }
}

pub(super) async fn account(bff: &Bff, pool: &PgPool, id: i64) -> Result<Arc<Account>, ApiError> {
    bff.accounts
        .try_get_with(id, async {
            let mut conn = pool.acquire().await.map_err(ApiError::internal)?;
            let user = PgUsers
                .get_by_id(&mut conn, id)
                .await
                .map_err(ApiError::internal)?
                .filter(|user| user.suspended_at.is_none())
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::FORBIDDEN,
                        "inactive_user",
                        "Your account is not active",
                    )
                })?;
            let roles = PgUsers
                .global_roles(&mut conn, id)
                .await
                .map_err(ApiError::internal)?;
            Ok(Arc::new(Account { user, roles }))
        })
        .await
        .map_err(Arc::unwrap_or_clone)
}

pub(super) fn expired() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "session_expired",
        "Session expired",
    )
}

pub(super) fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "identity_provider_unavailable",
        "Identity provider unavailable",
    )
    .header(header::RETRY_AFTER, HeaderValue::from_static("30"))
}

pub(super) fn idle(bff: &Bff, session: &Session, now: OffsetDateTime) -> bool {
    now - session.last_seen_at > bff.idle_timeout
}

pub(super) fn needs_refresh(session: &Session, now: OffsetDateTime) -> bool {
    now + REFRESH_AHEAD >= session.access_expires_at
}

pub(super) fn access_expiry(
    now: OffsetDateTime,
    expires_in: Option<u64>,
    verified: &VerifiedToken,
) -> OffsetDateTime {
    let reported = now + Duration::from_secs(expires_in.unwrap_or(300).clamp(60, 900));
    verified
        .expires_at
        .map_or(reported, |date| reported.min(OffsetDateTime::from(date)))
}

pub(super) async fn verify(
    state: &AppState,
    bff: &Bff,
    tokens: &TokenSet,
) -> Result<VerifiedToken, ApiError> {
    let token = state
        .bearer
        .verifier
        .verify(&tokens.access_token)
        .await
        .map_err(|error| {
            if error.is_unavailable() {
                unavailable()
            } else {
                invalid_token()
            }
        })?;
    // Check both claims even if the general bearer path preferred one of them.
    let client_matches = ["client_id", "azp"].into_iter().all(|claim| {
        token
            .claims
            .get(claim)
            .is_none_or(|value| value.as_str() == Some(&bff.client_id))
    });
    if token.audiences.is_empty()
        || !client_matches
        || tokens
            .id_token
            .as_ref()
            .is_some_and(|id| id.subject != token.subject)
    {
        return Err(invalid_token());
    }
    Ok(token)
}

pub(super) fn invalid_token() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "invalid_token",
        "Invalid identity provider token",
    )
}

pub(super) async fn revoke(pool: &PgPool, hash: SessionHash) -> Result<(), ApiError> {
    let mut tx = pool.begin().await.map_err(ApiError::internal)?;
    PgSessions
        .revoke(&mut tx, hash)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)
}

async fn expire(
    mut tx: PgTransaction<'_>,
    hash: SessionHash,
    error: ApiError,
) -> Result<Session, ApiError> {
    PgSessions
        .revoke(&mut tx, hash)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    Err(error)
}

pub(super) async fn refresh(
    state: AppState,
    hash: SessionHash,
    previous_expiry: OffsetDateTime,
) -> Result<Session, ApiError> {
    // Dropping the request must not cancel a grant after the IdP rotates its token.
    tokio::spawn(refresh_inner(state, hash, previous_expiry).in_current_span())
        .await
        .map_err(ApiError::internal)?
}

async fn refresh_inner(
    state: AppState,
    hash: SessionHash,
    previous_expiry: OffsetDateTime,
) -> Result<Session, ApiError> {
    let bff = state.ui.as_ref().ok_or_else(expired)?;
    let lock = bff
        .refresh_locks
        .get_with(hash, async { Arc::new(Mutex::new(())) })
        .await;
    let _local = lock.lock().await;
    let _permit = bff
        .refresh_permits
        .acquire()
        .await
        .map_err(ApiError::internal)?;
    let mut tx = state.pool.begin().await.map_err(ApiError::internal)?;
    advisory::xact_lock(&mut tx, "ui_session_refresh", &seal::encode(&hash.0))
        .await
        .map_err(ApiError::internal)?;
    let mut row = PgSessions
        .get_live(&mut tx, hash)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(expired)?;
    let now = OffsetDateTime::now_utc();
    if idle(bff, &row, now) {
        return expire(tx, hash, expired()).await;
    }
    if !needs_refresh(&row, now)
        || (row.access_expires_at != previous_expiry && row.access_expires_at > now)
    {
        tx.commit().await.map_err(ApiError::internal)?;
        bff.accounts.invalidate(&row.user_id).await;
        return Ok(row);
    }
    let Some(refresh) = row
        .refresh_token_sealed
        .as_deref()
        .and_then(|sealed| bff.keys.open(REFRESH_LABEL, &hash.0, sealed).ok())
    else {
        return expire(tx, hash, expired()).await;
    };
    let deadline = Instant::now() + REFRESH_BUDGET;
    let response = match timeout_at(deadline, bff.rp.refresh(&refresh)).await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) if error.is_unavailable() || matches!(error, RpError::Rejected(_)) => {
            return Err(unavailable());
        }
        Err(_) => return Err(unavailable()),
        Ok(Err(_)) => return expire(tx, hash, expired()).await,
    };
    let rotated = response
        .refresh_token()
        .map(|token| bff.keys.seal(REFRESH_LABEL, &hash.0, token))
        .transpose()
        .inspect_err(|error| tracing::warn!(%error, "could not seal rotated refresh token"));
    let grant = timeout_at(deadline, async {
        let tokens = bff.rp.verify_refresh(response).await.map_err(|error| {
            if error.is_unavailable() {
                unavailable()
            } else {
                expired()
            }
        })?;
        let verified = verify(&state, bff, &tokens).await?;
        Ok::<_, ApiError>((tokens, verified))
    })
    .await
    .unwrap_or_else(|_| Err(unavailable()));
    let (tokens, verified) = match grant {
        Ok(result) => result,
        Err(error) if error.status() == StatusCode::SERVICE_UNAVAILABLE => {
            return retain(tx, hash, &row, rotated, error).await;
        }
        Err(_) => return expire(tx, hash, expired()).await,
    };
    let expiry = access_expiry(now, tokens.expires_in, &verified);
    if expiry <= OffsetDateTime::now_utc() {
        return expire(tx, hash, expired()).await;
    }
    let authz_changed = match state
        .bearer
        .identity
        .refresh_session(&mut tx, &verified, row.user_id)
        .await
    {
        Ok(Some(changed)) => changed,
        Err(error) if error.status().is_server_error() => {
            return retain(tx, hash, &row, rotated, error).await;
        }
        Err(error) if error.code() == "inactive_user" => return expire(tx, hash, error).await,
        Ok(None) | Err(_) => return expire(tx, hash, expired()).await,
    };

    row.access_expires_at = expiry;
    if let Some(sealed) = rotated.map_err(ApiError::internal)? {
        row.refresh_token_sealed = Some(sealed);
    }
    if let Some(id) = tokens.id_token {
        row.id_token_sealed = Some(
            bff.keys
                .seal(ID_TOKEN_LABEL, &hash.0, &id.raw)
                .map_err(ApiError::internal)?,
        );
        row.idp_sid = id.sid;
    }
    let updated = PgSessions
        .update_tokens(&mut tx, hash, session_tokens(&row))
        .await
        .map_err(ApiError::internal)?;
    if !updated {
        return Err(expired());
    }
    if authz_changed {
        state
            .authz
            .commit_and_invalidate(tx)
            .await
            .map_err(ApiError::internal)?;
    } else {
        tx.commit().await.map_err(ApiError::internal)?;
    }
    bff.accounts.invalidate(&row.user_id).await;
    state.bearer.identity.invalidate(verified).await;
    Ok(row)
}

fn session_tokens(row: &Session) -> SessionTokens<'_> {
    SessionTokens {
        refresh_token_sealed: row.refresh_token_sealed.as_deref(),
        id_token_sealed: row.id_token_sealed.as_deref(),
        access_expires_at: row.access_expires_at,
        idp_sid: row.idp_sid.as_deref(),
    }
}

// Commit only the opaque credential under the refresh lock. The old expiry
// forces the next request to refresh and verify before granting access.
async fn retain(
    mut tx: PgTransaction<'_>,
    hash: SessionHash,
    row: &Session,
    rotated: anyhow::Result<Option<Vec<u8>>>,
    error: ApiError,
) -> Result<Session, ApiError> {
    let Ok(Some(sealed)) = rotated else {
        return Err(error);
    };
    let tokens = SessionTokens {
        refresh_token_sealed: Some(&sealed),
        ..session_tokens(row)
    };
    match PgSessions.update_tokens(&mut tx, hash, tokens).await {
        Ok(false) => return Err(expired()),
        Ok(true) => {
            if let Err(cause) = tx.commit().await {
                tracing::warn!(%cause, "could not commit rotated refresh token");
            }
        }
        Err(cause) => tracing::warn!(%cause, "could not persist rotated refresh token"),
    }
    Err(error)
}

pub(crate) async fn cleanup(pool: &PgPool, shutdown: CancellationToken) {
    const BATCH: u32 = 500;
    let mut interval = tokio::time::interval(Duration::from_secs(300));
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = interval.tick() => {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => break,
                    result = async {
                        for _ in 0..20 {
                            let mut tx = pool.begin().await?;
                            let count = PgSessions.delete_expired(&mut tx, BATCH).await?;
                            tx.commit().await?;
                            if count < u64::from(BATCH) {
                                break;
                            }
                        }
                        Ok::<(), obsr_db::auth::sessions::SessionError>(())
                    } => if let Err(error) = result {
                        tracing::warn!(%error, "browser session cleanup failed");
                    }
                }
            }
        }
    }
}
