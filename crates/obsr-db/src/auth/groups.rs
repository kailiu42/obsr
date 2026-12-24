//! IdP group mirror and fail-closed claim synchronization.

use std::fmt;
use std::future::Future;

use futures_util::TryStreamExt as _;
use obsr_model::types::{GroupTitle, NameError};
use sqlx::{PgConnection, PgTransaction};

use super::users::{User, UserRow, lock_user};

/// A locally mirrored IdP group.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Group {
    /// Stable database identifier.
    pub id: i64,
    /// Original IdP spelling, which is significant when processing claims.
    pub title: GroupTitle,
    /// Contact address.
    pub email: Option<String>,
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Group")
            .field("id", &self.id)
            .field("title", &self.title)
            .finish_non_exhaustive()
    }
}

struct GroupRow {
    id: i64,
    title: String,
    email: Option<String>,
}

impl TryFrom<GroupRow> for Group {
    type Error = NameError;

    fn try_from(row: GroupRow) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            title: row.title.try_into()?,
            email: row.email,
        })
    }
}

/// Failure to read or synchronize mirrored groups.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GroupError {
    /// A different spelling already occupies the case-insensitive group title.
    #[error("group title conflicts with an existing spelling")]
    TitleConflict,
    /// The user whose memberships are being replaced does not exist.
    #[error("unknown user")]
    UnknownUser,
    /// A group was removed while memberships were being synchronized.
    #[error("unknown group")]
    UnknownGroup,
    /// A stored user login or group title does not pass domain validation.
    #[error("invalid stored user or group name")]
    InvalidName(#[from] NameError),
    /// An unexpected database failure.
    #[error("group database operation failed")]
    Database(#[source] sqlx::Error),
}

impl From<sqlx::Error> for GroupError {
    fn from(error: sqlx::Error) -> Self {
        match crate::error::constraint(&error) {
            Some("groups_title_key") => Self::TitleConflict,
            Some("group_members_user_fkey") => Self::UnknownUser,
            Some("group_members_group_fkey") => Self::UnknownGroup,
            _ => Self::Database(error),
        }
    }
}

/// Persistence for groups maintained by the IdP, not by end users.
pub trait GroupRepository {
    /// Mirrors an authoritative IdP group, preserving its id and original spelling on update.
    ///
    /// # Errors
    ///
    /// Returns [`GroupError::TitleConflict`] for a collation-equal but byte-distinct title,
    /// or an error if the database write fails.
    fn sync_from_idp(
        &self,
        tx: &mut PgTransaction<'_>,
        title: &GroupTitle,
        email: Option<&str>,
    ) -> impl Future<Output = Result<Group, GroupError>> + Send;

    /// Replaces a user's memberships with the byte-exact matches from authenticated IdP claims.
    ///
    /// Unknown claims are ignored; collation-equal but byte-distinct matches are reported
    /// in logs and metrics and never confer membership.
    ///
    /// # Errors
    ///
    /// Returns [`GroupError::UnknownUser`] if the account does not exist, or a database error.
    fn sync_memberships(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        titles: &[GroupTitle],
    ) -> impl Future<Output = Result<(), GroupError>> + Send;

    /// Finds a mirrored group by case-insensitive title; not for authenticating membership claims.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a stored title is invalid.
    fn get_by_title(
        &self,
        conn: &mut PgConnection,
        title: &GroupTitle,
    ) -> impl Future<Output = Result<Option<Group>, GroupError>> + Send;

    /// Lists mirrored groups matching a literal title prefix, in title collation order.
    ///
    /// Ties are broken by bytewise title order.
    /// `None` and `Some("")` match every title. Uppercase and lowercase ASCII letters
    /// match each other. The match is equivalent to taking
    /// `title.as_bytes().get(..prefix.len())` and testing the slice, if it exists, against
    /// `prefix.as_bytes()` with `eq_ignore_ascii_case`.
    ///
    /// Unlike upstream's unescaped `LIKE`, `%`, `_`, and `\` are literal characters.
    /// A prefix containing NUL cannot match any stored title and returns no groups
    /// without querying PostgreSQL. The prefix filter uses a full scan.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a stored title is invalid.
    fn list(
        &self,
        conn: &mut PgConnection,
        prefix: Option<&str>,
    ) -> impl Future<Output = Result<Vec<Group>, GroupError>> + Send;

    /// Lists a group's members in exact login order.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a stored login is invalid.
    fn members_of(
        &self,
        conn: &mut PgConnection,
        group_id: i64,
    ) -> impl Future<Output = Result<Vec<User>, GroupError>> + Send;

    /// Lists the user's mirrored groups in title order.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a stored title is invalid.
    fn groups_of(
        &self,
        conn: &mut PgConnection,
        user_id: i64,
    ) -> impl Future<Output = Result<Vec<Group>, GroupError>> + Send;
}

/// Stateless PostgreSQL implementation of [`GroupRepository`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PgGroups;

impl PgGroups {
    /// Finds mirrored group titles by literal, ASCII case-insensitive prefix.
    ///
    /// Preserves spelling and sorts by ASCII-folded title, then original title.
    /// Returns no results for a blank prefix, a NUL, or a limit outside `1..=20`.
    /// Otherwise the prefix is used as provided.
    ///
    /// # Errors
    ///
    /// Returns an error if PostgreSQL fails or a matching stored title is invalid.
    pub async fn search_titles(
        &self,
        conn: &mut PgConnection,
        prefix: &str,
        limit: u8,
    ) -> Result<Vec<GroupTitle>, GroupError> {
        if !super::valid_candidate_search(prefix, limit) {
            return Ok(Vec::new());
        }

        sqlx::query_scalar!(
            r#"
            SELECT title FROM groups
            WHERE starts_with(lower(title COLLATE "C"), lower($1::text COLLATE "C"))
            ORDER BY lower(title COLLATE "C"), title COLLATE "C"
            LIMIT $2
            "#,
            prefix,
            i64::from(limit),
        )
        .fetch(conn)
        .map_err(GroupError::from)
        .and_then(|title| async move { GroupTitle::try_from(title).map_err(GroupError::from) })
        .try_collect()
        .await
    }
}

impl GroupRepository for PgGroups {
    async fn sync_from_idp(
        &self,
        tx: &mut PgTransaction<'_>,
        title: &GroupTitle,
        email: Option<&str>,
    ) -> Result<Group, GroupError> {
        let group = sqlx::query_as!(
            GroupRow,
            r#"
            INSERT INTO groups (title, email) VALUES ($1, $2)
            ON CONFLICT ON CONSTRAINT groups_title_key DO UPDATE SET email = EXCLUDED.email
                WHERE groups.title COLLATE "C" = EXCLUDED.title COLLATE "C"
            RETURNING id, title, email
            "#,
            title.as_str(),
            email,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(GroupError::TitleConflict)?;
        Ok(group.try_into()?)
    }

    async fn sync_memberships(
        &self,
        tx: &mut PgTransaction<'_>,
        user_id: i64,
        titles: &[GroupTitle],
    ) -> Result<(), GroupError> {
        if !lock_user(tx, user_id).await? {
            return Err(GroupError::UnknownUser);
        }
        let titles: Vec<_> = titles.iter().map(GroupTitle::as_str).collect();
        let mismatches = sqlx::query_scalar!(
            r#"
            WITH matched AS MATERIALIZED (
                SELECT g.id, g.title COLLATE "C" = claim.title AS exact
                FROM (
                    SELECT DISTINCT title COLLATE "C" AS title
                    FROM unnest($2::text[]) AS requested(title)
                ) AS claim
                JOIN groups g ON g.title = claim.title COLLATE obsr_ci
            ), removed AS (
                DELETE FROM group_members gm WHERE gm.user_id = $1
                  AND NOT EXISTS (SELECT 1 FROM matched WHERE id = gm.group_id AND exact)
            ), added AS (
                INSERT INTO group_members (user_id, group_id)
                SELECT $1, id FROM matched WHERE exact
                ON CONFLICT ON CONSTRAINT group_members_pkey DO NOTHING
            )
            SELECT count(*) AS "mismatches!" FROM matched WHERE NOT exact
            "#,
            user_id,
            &titles as _,
        )
        .fetch_one(&mut **tx)
        .await?;
        if mismatches > 0 {
            tracing::warn!(
                user_id,
                mismatches,
                "ignored group claims without an exact spelling match"
            );
            metrics::counter!("obsr_db_group_claim_spelling_mismatches_total")
                .increment(mismatches as u64);
        }
        Ok(())
    }

    async fn get_by_title(
        &self,
        conn: &mut PgConnection,
        title: &GroupTitle,
    ) -> Result<Option<Group>, GroupError> {
        Ok(sqlx::query_as!(
            GroupRow,
            "SELECT id, title, email FROM groups WHERE title = $1",
            title.as_str(),
        )
        .fetch_optional(conn)
        .await?
        .map(Group::try_from)
        .transpose()?)
    }

    async fn list(
        &self,
        conn: &mut PgConnection,
        prefix: Option<&str>,
    ) -> Result<Vec<Group>, GroupError> {
        let prefix = prefix.unwrap_or_default();
        if prefix.as_bytes().contains(&0) {
            return Ok(Vec::new());
        }
        let lowercase;
        let prefix = if prefix.bytes().any(|byte| byte.is_ascii_uppercase()) {
            lowercase = prefix.to_ascii_lowercase();
            lowercase.as_str()
        } else {
            prefix
        };

        Ok(sqlx::query_as!(
            GroupRow,
            r#"
            SELECT id, title, email FROM groups
            WHERE starts_with(lower(title COLLATE "C"), $1)
            ORDER BY title, title COLLATE "C"
            "#,
            prefix,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(Group::try_from)
        .collect::<Result<_, _>>()?)
    }

    async fn members_of(
        &self,
        conn: &mut PgConnection,
        group_id: i64,
    ) -> Result<Vec<User>, GroupError> {
        Ok(sqlx::query_as!(
            UserRow,
            "SELECT u.id, u.login, u.realname, u.email, u.suspended_at
             FROM group_members gm JOIN users u ON u.id = gm.user_id
             WHERE gm.group_id = $1 ORDER BY u.login",
            group_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(User::try_from)
        .collect::<Result<_, _>>()?)
    }

    async fn groups_of(
        &self,
        conn: &mut PgConnection,
        user_id: i64,
    ) -> Result<Vec<Group>, GroupError> {
        Ok(sqlx::query_as!(
            GroupRow,
            "SELECT g.id, g.title, g.email FROM group_members gm JOIN groups g ON g.id = gm.group_id
             WHERE gm.user_id = $1 ORDER BY g.title",
            user_id,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(Group::try_from)
        .collect::<Result<_, _>>()?)
    }
}
