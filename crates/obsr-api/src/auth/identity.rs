use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use axum::http::StatusCode;
use moka::future::Cache;
use moka::ops::compute::Op;
use obsr_config::sections::{ApiOidcConfig, ClaimsConfig, GlobalRolesConfig};
use obsr_db::auth::groups::{GroupError, GroupRepository, PgGroups};
use obsr_db::auth::users::{OidcIdentity, PgUsers, User, UserError, UserProfile, UserRepository};
use obsr_db::error::is_retryable;
use obsr_model::types::{GlobalRole, GroupTitle, Login};
use obsr_oidc::VerifiedToken;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Connection, PgPool, PgTransaction};

use super::principal::{Credential, Principal, PrincipalKind};
use crate::authz::{Authz, Denial};
use crate::error::ApiError;

const MAX_CACHED_IDENTITIES: u64 = 10_000;
const MAX_GROUP_CLAIMS: usize = 1_000;
const MAX_DB_RETRIES: usize = 2;

/// Resolves verified OIDC identities through the local users and groups repositories.
pub(crate) struct Identity {
    pool: PgPool,
    authz: Authz,
    claims: ClaimsConfig,
    roles: GlobalRolesConfig,
    client_logins: BTreeMap<String, String>,
    cache: Cache<(String, String), Arc<CachedIdentity>>,
}

struct CachedIdentity {
    fingerprint: [u8; 32],
    account: Account,
}

struct Account {
    user_id: i64,
    login: Login,
    global_roles: Vec<GlobalRole>,
    kind: PrincipalKind,
}

#[derive(Clone, Copy)]
enum Mapping<'a> {
    Human {
        login: &'a str,
        profile: UserProfile<'a>,
        groups: &'a [Value],
    },
    Machine {
        login: &'a str,
    },
}

impl Identity {
    /// Configures account mapping and the maximum staleness of cached local privileges.
    pub(crate) fn new(pool: PgPool, config: &ApiOidcConfig, authz: Authz) -> Self {
        Self {
            pool,
            authz,
            claims: config.claims.clone(),
            roles: config.global_roles.clone(),
            client_logins: config.client_logins.clone(),
            cache: Cache::builder()
                .max_capacity(MAX_CACHED_IDENTITIES)
                .time_to_live(config.identity_cache_ttl.as_std())
                .build(),
        }
    }

    /// Resolves the token to an active account and synchronizes a changed human identity.
    ///
    /// # Errors
    ///
    /// Rejects invalid logins, conflicting bindings, suspended accounts, and database failures.
    pub(crate) async fn resolve(&self, token: VerifiedToken) -> Result<Principal, ApiError> {
        let mapping = self.mapping(&token)?;
        let fingerprint = mapping.fingerprint();
        let key = (token.issuer.clone(), token.subject.clone());
        let cached = match self.cache.get(&key).await {
            Some(entry) if entry.fingerprint == fingerprint => entry,
            _ => {
                let oidc = OidcIdentity {
                    issuer: &token.issuer,
                    subject: &token.subject,
                };
                // Serialize refreshes per binding so a late cache write cannot supersede a
                // more recent database update. An unchanged entry keeps its original expiry.
                let result = self
                    .cache
                    .entry(key)
                    .and_try_compute_with(|entry| async move {
                        if entry.is_some_and(|entry| entry.value().fingerprint == fingerprint) {
                            return Ok(Op::Nop);
                        }
                        let account = self.refresh(oidc, mapping).await?;
                        Ok::<_, ApiError>(Op::Put(Arc::new(CachedIdentity {
                            fingerprint,
                            account,
                        })))
                    })
                    .await?;
                result
                    .into_entry()
                    .expect("successful identity refresh always has a cached account")
                    .into_value()
            }
        };
        let account = &cached.account;
        Ok(Principal::User {
            user_id: account.user_id,
            login: account.login.clone(),
            global_roles: account.global_roles.clone(),
            kind: account.kind,
            credential: Credential::Bearer(token),
        })
    }

    /// Synchronizes a refresh inside the session transaction. Roll back profile and
    /// group changes if the new OAuth identity does not match the existing session.
    /// On match, returns whether authorization facts changed.
    pub(crate) async fn refresh_session(
        &self,
        tx: &mut PgTransaction<'_>,
        token: &VerifiedToken,
        expected_user: i64,
    ) -> Result<Option<bool>, ApiError> {
        let Mapping::Human {
            login,
            profile,
            groups,
        } = self.mapping(token)?
        else {
            return Ok(None);
        };
        let login = login.parse::<Login>().map_err(|_| invalid_login())?;
        self.reject_reserved_login(&login)?;
        let oidc = OidcIdentity {
            issuer: &token.issuer,
            subject: &token.subject,
        };
        let mut savepoint = tx.begin().await.map_err(ApiError::internal)?;
        let user = match PgUsers
            .login_upsert(&mut savepoint, oidc, &login, profile)
            .await
        {
            Ok(user) => user,
            Err(error) => {
                savepoint.rollback().await.map_err(ApiError::internal)?;
                return Err(SyncError::from(error).into_api_error());
            }
        };
        if user.id != expected_user {
            savepoint.rollback().await.map_err(ApiError::internal)?;
            return Ok(None);
        }
        let roles = self.global_roles(groups);
        let changed = match self
            .sync_human_privileges(&mut savepoint, &user, &group_titles(groups), &roles)
            .await
        {
            Ok(changed) => changed,
            Err(error) => {
                savepoint.rollback().await.map_err(ApiError::internal)?;
                return Err(error.into_api_error());
            }
        };
        savepoint.commit().await.map_err(ApiError::internal)?;
        Ok(Some(changed))
    }

    pub(crate) async fn invalidate(&self, token: VerifiedToken) {
        self.cache.invalidate(&(token.issuer, token.subject)).await;
    }

    fn mapping<'a>(&'a self, token: &'a VerifiedToken) -> Result<Mapping<'a>, ApiError> {
        if let Some(login) = token
            .client_id
            .as_ref()
            .and_then(|id| self.client_logins.get(id))
        {
            return Ok(Mapping::Machine { login });
        }

        let claims = &token.claims;
        let login = claim_string(claims, &self.claims.login).ok_or_else(invalid_login)?;
        let profile = UserProfile {
            realname: claim_string(claims, "name"),
            email: if claims.get("email_verified").and_then(Value::as_bool) == Some(false) {
                None
            } else {
                claim_string(claims, "email")
            },
        };
        let groups = claims
            .get(&self.claims.groups)
            .and_then(Value::as_array)
            .map_or(&[][..], |groups| {
                &groups[..groups.len().min(MAX_GROUP_CLAIMS)]
            });
        Ok(Mapping::Human {
            login,
            profile,
            groups,
        })
    }

    async fn refresh(
        &self,
        oidc: OidcIdentity<'_>,
        mapping: Mapping<'_>,
    ) -> Result<Account, ApiError> {
        match mapping {
            Mapping::Human {
                login,
                profile,
                groups,
            } => {
                let login = login.parse::<Login>().map_err(|_| invalid_login())?;
                self.reject_reserved_login(&login)?;
                let global_roles = self.global_roles(groups);
                let groups = group_titles(groups);
                let user = retry_database(|| {
                    self.sync_human(oidc, &login, profile, &groups, &global_roles)
                })
                .await?;
                Ok(Account {
                    user_id: user.id,
                    login: user.login,
                    global_roles,
                    kind: PrincipalKind::Human,
                })
            }
            Mapping::Machine { login } => {
                let login = login.parse::<Login>().map_err(|_| invalid_login())?;
                let (user, global_roles) =
                    retry_database(|| self.sync_machine(oidc, &login)).await?;
                Ok(Account {
                    user_id: user.id,
                    login: user.login,
                    global_roles,
                    kind: PrincipalKind::Machine,
                })
            }
        }
    }

    async fn sync_human(
        &self,
        oidc: OidcIdentity<'_>,
        login: &Login,
        profile: UserProfile<'_>,
        groups: &[GroupTitle],
        roles: &[GlobalRole],
    ) -> Result<User, SyncError> {
        let mut tx = self.pool.begin().await?;
        let user = PgUsers.login_upsert(&mut tx, oidc, login, profile).await?;
        if self
            .sync_human_privileges(&mut tx, &user, groups, roles)
            .await?
        {
            self.authz.commit_and_invalidate(tx).await?;
        } else {
            tx.commit().await?;
        }
        Ok(user)
    }

    async fn sync_human_privileges(
        &self,
        tx: &mut PgTransaction<'_>,
        user: &User,
        groups: &[GroupTitle],
        roles: &[GlobalRole],
    ) -> Result<bool, SyncError> {
        // A changed claim does not rename the bound account. Check its immutable login too.
        self.reject_reserved_login(&user.login)
            .map_err(SyncError::Rejected)?;
        require_active(user)?;
        let previous_groups = PgGroups.groups_of(tx, user.id).await?;
        let previous_roles = PgUsers.global_roles(tx, user.id).await?;
        for title in groups {
            match PgGroups.sync_from_idp(tx, title, None).await {
                // `sync_memberships` ignores these same conflicts using byte-exact matching;
                // it also reports mismatches and removes stale memberships in one operation.
                Ok(_) | Err(GroupError::TitleConflict) => {}
                Err(error) => return Err(error.into()),
            }
        }
        PgGroups.sync_memberships(tx, user.id, groups).await?;
        PgUsers.replace_global_roles(tx, user.id, roles).await?;
        let current_groups = PgGroups.groups_of(tx, user.id).await?;
        let current_roles = PgUsers.global_roles(tx, user.id).await?;
        Ok(!previous_groups
            .iter()
            .map(|g| g.id)
            .eq(current_groups.iter().map(|g| g.id))
            || previous_roles != current_roles)
    }

    async fn sync_machine(
        &self,
        oidc: OidcIdentity<'_>,
        login: &Login,
    ) -> Result<(User, Vec<GlobalRole>), SyncError> {
        let mut tx = self.pool.begin().await?;
        let user = match PgUsers.get_by_login(&mut tx, login).await? {
            Some(user) => user,
            None => match PgUsers
                .login_upsert(&mut tx, oidc, login, UserProfile::default())
                .await
            {
                Ok(user) => user,
                Err(UserError::LoginConflict) => PgUsers
                    .get_by_login(&mut tx, login)
                    .await?
                    .ok_or(UserError::IdentityConflict)?,
                Err(error) => return Err(error.into()),
            },
        };
        // `login_upsert` may return a previously bound account instead of creating this login.
        if user.login != *login {
            return Err(UserError::IdentityConflict.into());
        }
        require_active(&user)?;
        PgUsers.bind_identity(&mut tx, user.id, oidc).await?;
        let global_roles = PgUsers.global_roles(&mut tx, user.id).await?;
        tx.commit().await?;
        Ok((user, global_roles))
    }

    fn reject_reserved_login(&self, login: &Login) -> Result<(), ApiError> {
        if self
            .client_logins
            .values()
            .any(|reserved| reserved == login.as_str())
        {
            Err(login_conflict())
        } else {
            Ok(())
        }
    }

    fn global_roles(&self, groups: &[Value]) -> Vec<GlobalRole> {
        [
            (GlobalRole::Admin, &self.roles.admin),
            (GlobalRole::Moderator, &self.roles.moderator),
            (GlobalRole::Staff, &self.roles.staff),
        ]
        .into_iter()
        .filter(|(_, allowed)| !allowed.is_empty())
        .filter_map(|(role, allowed)| {
            groups
                .iter()
                .filter_map(Value::as_str)
                .any(|group| allowed.iter().any(|configured| configured == group))
                .then_some(role)
        })
        .collect()
    }
}

impl Mapping<'_> {
    fn fingerprint(self) -> [u8; 32] {
        let mut hash = Sha256::new();
        match self {
            Self::Human {
                login,
                profile,
                groups,
            } => {
                hash.update([0]);
                hash_string(&mut hash, Some(login));
                hash_string(&mut hash, profile.realname);
                hash_string(&mut hash, profile.email);
                for group in groups {
                    hash_string(&mut hash, group.as_str());
                }
            }
            Self::Machine { login } => {
                hash.update([1]);
                hash_string(&mut hash, Some(login));
            }
        }
        hash.finalize().into()
    }
}

fn hash_string(hash: &mut Sha256, value: Option<&str>) {
    match value {
        Some(value) => {
            hash.update([1]);
            hash.update(value.len().to_be_bytes());
            hash.update(value.as_bytes());
        }
        None => hash.update([0]),
    }
}

fn claim_string<'a>(claims: &'a Value, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

fn group_titles(groups: &[Value]) -> Vec<GroupTitle> {
    let titles = groups
        .iter()
        .filter_map(|claim| claim.as_str().and_then(|name| name.parse().ok()));
    let mut titles: Vec<_> = titles.collect();
    let ignored = groups.len() - titles.len();
    if ignored > 0 {
        tracing::warn!(ignored, "ignoring invalid identity provider group claims");
        metrics::counter!("obsr_api_identity_invalid_group_claims_total").increment(ignored as u64);
    }
    // Use a fixed bytewise order when different identities lock overlapping groups.
    titles.sort_unstable();
    titles.dedup();
    titles
}

fn invalid_login() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "invalid_login",
        "The identity does not have a valid OBS login.",
    )
}

fn login_conflict() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        "login_conflict",
        "This OBS login is already in use or reserved. Talk to your OBS Admin.",
    )
}

fn require_active(user: &User) -> Result<(), SyncError> {
    if user.suspended_at.is_some() {
        Err(SyncError::Rejected(Denial::InactiveUser.into()))
    } else {
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum SyncError {
    #[error("identity mapping rejected")]
    Rejected(ApiError),
    #[error(transparent)]
    User(#[from] UserError),
    #[error(transparent)]
    Group(#[from] GroupError),
    #[error("identity transaction failed")]
    Database(#[from] sqlx::Error),
}

impl SyncError {
    fn is_retryable(&self) -> bool {
        match self {
            Self::Database(error)
            | Self::User(UserError::Database(error))
            | Self::Group(GroupError::Database(error)) => is_retryable(error),
            _ => false,
        }
    }

    fn into_api_error(self) -> ApiError {
        match self {
            Self::Rejected(error) => error,
            Self::User(UserError::LoginConflict) => login_conflict(),
            Self::User(UserError::IdentityConflict) => ApiError::new(
                StatusCode::FORBIDDEN,
                "identity_conflict",
                "The OIDC identity conflicts with an existing OBS account binding.",
            ),
            error => ApiError::internal(error),
        }
    }
}

async fn retry_database<T, F>(mut transaction: impl FnMut() -> F) -> Result<T, ApiError>
where
    F: Future<Output = Result<T, SyncError>>,
{
    let mut retries = 0;
    loop {
        match transaction().await {
            Err(error) if retries < MAX_DB_RETRIES && error.is_retryable() => retries += 1,
            result => return result.map_err(SyncError::into_api_error),
        }
    }
}

#[cfg(test)]
mod tests;
