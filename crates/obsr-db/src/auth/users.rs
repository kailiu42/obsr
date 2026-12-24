//! Local user profiles, OIDC bindings, and site-wide roles.

use std::fmt;
use std::future::Future;

use futures_util::TryStreamExt as _;
use obsr_model::types::{GlobalRole, Login, NameError};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::{advisory, error::constraint};

/// The case-sensitive subject of an authenticated OIDC issuer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OidcIdentity<'a> {
    /// The authenticated issuer, verbatim.
    pub issuer: &'a str,
    /// The authenticated subject, verbatim.
    pub subject: &'a str,
}

impl fmt::Debug for OidcIdentity<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcIdentity").finish_non_exhaustive()
    }
}

/// The current profile fields supplied by the IdP.
#[derive(Clone, Copy, Default)]
pub struct UserProfile<'a> {
    /// Display name.
    pub realname: Option<&'a str>,
    /// Contact address.
    pub email: Option<&'a str>,
}

impl fmt::Debug for UserProfile<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserProfile").finish_non_exhaustive()
    }
}

/// A local user account, independent of its OIDC bindings.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct User {
    /// Stable database identifier.
    pub id: i64,
    /// Immutable, case-sensitive OBS login.
    pub login: Login,
    /// Display name.
    pub realname: Option<String>,
    /// Contact address.
    pub email: Option<String>,
    /// When the account was suspended, or `None` if active.
    pub suspended_at: Option<OffsetDateTime>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("suspended_at", &self.suspended_at)
            .finish_non_exhaustive()
    }
}

pub(super) struct UserRow {
    pub(super) id: i64,
    pub(super) login: String,
    pub(super) realname: Option<String>,
    pub(super) email: Option<String>,
    pub(super) suspended_at: Option<OffsetDateTime>,
}

impl TryFrom<UserRow> for User {
    type Error = NameError;

    fn try_from(row: UserRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            login: row.login.try_into()?,
            realname: row.realname,
            email: row.email,
            suspended_at: row.suspended_at,
        })
    }
}

/// An administrative change to account access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suspension {
    /// Suspend the account, preserving its original suspension time if already suspended.
    Suspend,
    /// Restore access to the account.
    Lift,
}

/// Failure to read or change a local user account.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UserError {
    /// The requested login already belongs to another account.
    #[error("login is already in use")]
    LoginConflict,
    /// Either the identity is bound elsewhere or this account has another subject for this issuer.
    #[error("OIDC identity binding conflicts with an existing binding")]
    IdentityConflict,
    /// The requested account does not exist.
    #[error("unknown user")]
    UnknownUser,
    /// The login of an existing account cannot be changed.
    #[error("user login is immutable")]
    Immutable,
    /// A custom role cannot be stored as one of the supported global roles.
    #[error("unsupported global role")]
    UnsupportedGlobalRole,
    /// A stored login does not pass domain validation.
    #[error("invalid stored login")]
    InvalidLogin(#[from] NameError),
    /// An unexpected database failure.
    #[error("user database operation failed")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for UserError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some("users_login_key") => Self::LoginConflict,
            Some("user_identities_pkey" | "user_identities_user_issuer_key") => {
                Self::IdentityConflict
            }
            Some("user_identities_user_fkey" | "user_global_roles_user_fkey") => Self::UnknownUser,
            Some("users_login_immutable") => Self::Immutable,
            Some("user_global_roles_role_check") => Self::UnsupportedGlobalRole,
            _ => Self::Database(error),
        }
    }
}

/// Persistence operations for authenticated identities and local accounts.
pub trait UserRepository {
    /// Refreshes the bound account's profile, or provisions a new account with an unused login.
    ///
    /// The preferred login is used only for provisioning. An occupied login never binds an identity.
    /// The caller must enforce the returned account's suspension state before granting access.
    ///
    /// # Errors
    ///
    /// Returns [`UserError::LoginConflict`] when an unbound identity requests an occupied login,
    /// or an error if the database operation fails.
    fn login_upsert(
        &self,
        tx: &mut PgTransaction<'_>,
        identity: OidcIdentity<'_>,
        preferred_login: &Login,
        profile: UserProfile<'_>,
    ) -> impl Future<Output = Result<User, UserError>> + Send;

    /// Reads the account bound to this exact issuer and subject, including suspended accounts.
    ///
    /// An unbound identity returns `None`. This lookup does not provision or refresh the account
    /// and can run in a read-only transaction.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or the stored login is invalid.
    fn get_by_identity(
        &self,
        conn: &mut PgConnection,
        identity: OidcIdentity<'_>,
    ) -> impl Future<Output = Result<Option<User>, UserError>> + Send;

    /// Reads a user by its exact login spelling.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or the stored login is invalid.
    fn get_by_login(
        &self,
        conn: &mut PgConnection,
        login: &Login,
    ) -> impl Future<Output = Result<Option<User>, UserError>> + Send;

    /// Reads an account by its stable ID, including suspended accounts.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or the stored login is invalid.
    fn get_by_id(
        &self,
        conn: &mut PgConnection,
        user_id: i64,
    ) -> impl Future<Output = Result<Option<User>, UserError>> + Send;

    /// Finds all users with a case-insensitively matching contact address, in login order.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a stored login is invalid.
    fn find_by_email(
        &self,
        conn: &mut PgConnection,
        email: &str,
    ) -> impl Future<Output = Result<Vec<User>, UserError>> + Send;

    /// Suspends a user or lifts its suspension.
    ///
    /// # Errors
    ///
    /// Returns [`UserError::UnknownUser`] if the account does not exist, or a database error.
    fn set_suspended(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        suspension: Suspension,
    ) -> impl Future<Output = Result<(), UserError>> + Send;

    /// Replaces every explicitly assigned global role. The implicit `User` role is not stored.
    ///
    /// # Errors
    ///
    /// Returns an error if the account does not exist, a role is unsupported, or PostgreSQL fails.
    fn replace_global_roles(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        roles: &[GlobalRole],
    ) -> impl Future<Output = Result<(), UserError>> + Send;

    /// Reads explicit global roles in title order, excluding the implicit `User` role.
    ///
    /// # Errors
    ///
    /// Returns an error if the database read fails.
    fn global_roles(
        &self,
        conn: &mut PgConnection,
        user_id: i64,
    ) -> impl Future<Output = Result<Vec<GlobalRole>, UserError>> + Send;

    /// Explicitly binds an authenticated identity to a local account for administrative use.
    ///
    /// Repeating an existing binding is harmless. It never moves or replaces a binding.
    ///
    /// # Errors
    ///
    /// Returns an error if either side conflicts with an existing binding, if the account does
    /// not exist, or if PostgreSQL fails.
    fn bind_identity(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        identity: OidcIdentity<'_>,
    ) -> impl Future<Output = Result<(), UserError>> + Send;
}

/// Stateless PostgreSQL implementation of [`UserRepository`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PgUsers;

impl PgUsers {
    /// Finds active user logins by literal, ASCII case-insensitive prefix.
    ///
    /// Preserves spelling and sorts by ASCII-folded login, then original login.
    /// Returns no results for a blank prefix, a NUL, or a limit outside `1..=20`.
    /// Otherwise the prefix is used as provided.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a matching stored login is invalid.
    pub async fn search_logins(
        &self,
        conn: &mut PgConnection,
        prefix: &str,
        limit: u8,
    ) -> Result<Vec<Login>, UserError> {
        if !super::valid_candidate_search(prefix, limit) {
            return Ok(Vec::new());
        }

        sqlx::query_scalar!(
            r#"
            SELECT login FROM users
            WHERE suspended_at IS NULL
              AND starts_with(lower(login COLLATE "C"), lower($1::text COLLATE "C"))
            ORDER BY lower(login COLLATE "C"), login COLLATE "C"
            LIMIT $2
            "#,
            prefix,
            i64::from(limit),
        )
        .fetch(conn)
        .map_err(UserError::from)
        .and_then(|login| async move { Login::try_from(login).map_err(UserError::from) })
        .try_collect()
        .await
    }
}

impl UserRepository for PgUsers {
    async fn login_upsert(
        &self,
        tx: &mut PgTransaction<'_>,
        identity: OidcIdentity<'_>,
        preferred_login: &Login,
        profile: UserProfile<'_>,
    ) -> Result<User, UserError> {
        lock_identity(tx, identity).await?;
        let user = if let Some(user_id) = bound_user(tx, identity).await? {
            sqlx::query_as!(
                UserRow,
                "UPDATE users SET realname = $2, email = $3 WHERE id = $1
                 RETURNING id, login, realname, email, suspended_at",
                user_id,
                profile.realname,
                profile.email,
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(UserError::UnknownUser)?
        } else {
            let user = sqlx::query_as!(
                UserRow,
                "INSERT INTO users (login, realname, email) VALUES ($1, $2, $3)
                 ON CONFLICT ON CONSTRAINT users_login_key DO NOTHING
                 RETURNING id, login, realname, email, suspended_at",
                preferred_login.as_str(),
                profile.realname,
                profile.email,
            )
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(UserError::LoginConflict)?;
            insert_binding(tx, user.id, identity).await?;
            user
        };
        Ok(user.try_into()?)
    }

    async fn get_by_identity(
        &self,
        conn: &mut PgConnection,
        identity: OidcIdentity<'_>,
    ) -> Result<Option<User>, UserError> {
        Ok(sqlx::query_as!(
            UserRow,
            "SELECT u.id, u.login, u.realname, u.email, u.suspended_at
             FROM user_identities AS i
             JOIN users AS u ON u.id = i.user_id
             WHERE i.issuer = $1 AND i.subject = $2",
            identity.issuer,
            identity.subject,
        )
        .fetch_optional(conn)
        .await?
        .map(User::try_from)
        .transpose()?)
    }

    async fn get_by_login(
        &self,
        conn: &mut PgConnection,
        login: &Login,
    ) -> Result<Option<User>, UserError> {
        Ok(sqlx::query_as!(
            UserRow,
            "SELECT id, login, realname, email, suspended_at FROM users WHERE login = $1",
            login.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(User::try_from)
        .transpose()?)
    }

    async fn get_by_id(
        &self,
        conn: &mut PgConnection,
        user_id: i64,
    ) -> Result<Option<User>, UserError> {
        Ok(sqlx::query_as!(
            UserRow,
            "SELECT id, login, realname, email, suspended_at FROM users WHERE id = $1",
            user_id,
        )
        .fetch_optional(conn)
        .await?
        .map(User::try_from)
        .transpose()?)
    }

    async fn find_by_email(
        &self,
        conn: &mut PgConnection,
        email: &str,
    ) -> Result<Vec<User>, UserError> {
        Ok(sqlx::query_as!(
            UserRow,
            "SELECT id, login, realname, email, suspended_at FROM users WHERE email = $1 ORDER BY login",
            email,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(User::try_from)
        .collect::<Result<_, _>>()?)
    }

    async fn set_suspended(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        suspension: Suspension,
    ) -> Result<(), UserError> {
        let result = sqlx::query!(
            "UPDATE users
             SET suspended_at = CASE WHEN $2 THEN coalesce(suspended_at, statement_timestamp()) END
             WHERE id = $1",
            user_id,
            suspension == Suspension::Suspend,
        )
        .execute(&mut **tx)
        .await?;
        if result.rows_affected() == 0 {
            return Err(UserError::UnknownUser);
        }
        Ok(())
    }

    async fn replace_global_roles(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        roles: &[GlobalRole],
    ) -> Result<(), UserError> {
        if roles
            .iter()
            .any(|role| matches!(role, GlobalRole::Other(_)))
        {
            return Err(UserError::UnsupportedGlobalRole);
        }
        if !lock_user(tx, user_id).await? {
            return Err(UserError::UnknownUser);
        }
        sqlx::query!(
            r"
            WITH requested AS (
                SELECT role FROM (VALUES ('Admin', $2::bool), ('Moderator', $3::bool),
                                         ('Staff', $4::bool)) AS roles(role, assigned)
                WHERE assigned
            ), removed AS (
                DELETE FROM user_global_roles
                WHERE user_id = $1 AND role NOT IN (SELECT role FROM requested)
            )
            INSERT INTO user_global_roles (user_id, role)
            SELECT $1, role FROM requested
            ON CONFLICT ON CONSTRAINT user_global_roles_pkey DO NOTHING
            ",
            user_id,
            roles.contains(&GlobalRole::Admin),
            roles.contains(&GlobalRole::Moderator),
            roles.contains(&GlobalRole::Staff),
        )
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn global_roles(
        &self,
        conn: &mut PgConnection,
        user_id: i64,
    ) -> Result<Vec<GlobalRole>, UserError> {
        Ok(sqlx::query_scalar!(
            "SELECT role FROM user_global_roles WHERE user_id = $1 ORDER BY role",
            user_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(GlobalRole::from)
        .collect())
    }

    async fn bind_identity(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        identity: OidcIdentity<'_>,
    ) -> Result<(), UserError> {
        lock_identity(tx, identity).await?;
        match bound_user(tx, identity).await? {
            Some(bound) if bound == user_id => Ok(()),
            Some(_) => Err(UserError::IdentityConflict),
            None => insert_binding(tx, user_id, identity).await,
        }
    }
}

// All identity writers serialize before reading the binding. At READ COMMITTED the
// post-lock query can see the winner's commit even if this login asked for another name.
async fn lock_identity(
    tx: &mut PgTransaction<'_>,
    identity: OidcIdentity<'_>,
) -> Result<(), sqlx::Error> {
    let key = format!(
        "{}:{}{}",
        identity.issuer.len(),
        identity.issuer,
        identity.subject
    );
    advisory::xact_lock(tx, "oidc-identity", &key).await
}

async fn bound_user(
    tx: &mut PgTransaction<'_>,
    identity: OidcIdentity<'_>,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar!(
        "SELECT user_id FROM user_identities WHERE issuer = $1 AND subject = $2",
        identity.issuer,
        identity.subject,
    )
    .fetch_optional(&mut **tx)
    .await
}

async fn insert_binding(
    tx: &mut PgTransaction<'_>,
    user_id: i64,
    identity: OidcIdentity<'_>,
) -> Result<(), UserError> {
    sqlx::query!(
        "INSERT INTO user_identities (issuer, subject, user_id) VALUES ($1, $2, $3)",
        identity.issuer,
        identity.subject,
        user_id,
    )
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(super) async fn lock_user(
    tx: &mut PgTransaction<'_>,
    user_id: i64,
) -> Result<bool, sqlx::Error> {
    let id = sqlx::query_scalar!(
        "SELECT id FROM users WHERE id = $1 FOR NO KEY UPDATE",
        user_id
    )
    .fetch_optional(&mut **tx)
    .await?;
    Ok(id.is_some())
}
