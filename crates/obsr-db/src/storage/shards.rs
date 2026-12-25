use std::future::Future;

use futures_util::TryStreamExt;
use obsr_model::types::ProjectName;
use regex::Regex;
use sqlx::{PgConnection, PgTransaction};

use crate::advisory;
use crate::error::constraint;

const WRITE_LOCK_NAMESPACE: &str = "storage-shards";
const CACHE_KIND: &str = "cache";

/// The service that owns a shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
pub enum ShardKind {
    /// Source artifacts.
    Src,
    /// Built repository artifacts.
    Repo,
}

impl ShardKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Src => "src",
            Self::Repo => "repo",
        }
    }
}

/// How a registration affects fallback routing for its shard kind.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ShardDefault {
    /// Preserve the current default (if any).
    #[default]
    Keep,
    /// Make this shard the default instead of the current default (if any).
    Promote,
}

/// Addresses to register under a stable `(kind, name)` pair.
#[derive(Debug, Clone, Copy)]
pub struct NewStorageShard<'a> {
    /// Service that owns the shard.
    pub kind: ShardKind,
    /// Service-defined shard name.
    pub name: &'a str,
    /// Address for internal service requests.
    pub internal_url: &'a str,
    /// Address exposed to external clients.
    pub external_url: &'a str,
    /// Whether to make the shard the routing fallback.
    pub default: ShardDefault,
}

/// A registered storage endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StorageShard {
    /// Stable identifier used in routing assignments and rules.
    pub id: i64,
    /// Service that owns the shard.
    pub kind: ShardKind,
    /// Service-defined shard name.
    pub name: String,
    /// Address for internal service requests.
    pub internal_url: String,
    /// Address exposed to external clients.
    pub external_url: String,
    /// Whether this shard is the fallback for projects matching no rule.
    pub is_default: bool,
}

/// Addresses to register for a cachestore shard.
#[derive(Debug, Clone, Copy)]
pub struct NewCacheShard<'a> {
    /// Stable cachestore shard name.
    pub name: &'a str,
    /// Address for internal service requests.
    pub internal_url: &'a str,
    /// Address exposed to external clients.
    pub external_url: &'a str,
    /// Whether to make this shard the cachestore fallback.
    pub default: ShardDefault,
}

/// A registered cachestore endpoint, independent of project storage assignments.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheShard {
    /// Stable identifier for references to cached objects.
    pub id: i64,
    /// Cachestore shard name.
    pub name: String,
    /// Address for internal service requests.
    pub internal_url: String,
    /// Address exposed to external clients.
    pub external_url: String,
    /// Whether this shard is the cachestore fallback.
    pub is_default: bool,
}

/// A project-name match whose scope always begins at the start of the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardMatcher<'a> {
    /// Exact, case-sensitive text at the start of the name.
    Prefix(&'a str),
    /// Rust regular expression implicitly anchored at the start of the name.
    Regex(&'a str),
}

/// A routing rule; its position in the supplied rule list controls precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShardRule<'a> {
    /// Match applied to the project name.
    pub matcher: ShardMatcher<'a>,
    /// Target shard, which must be of the configured rule kind.
    pub shard_id: i64,
}

/// Fixed storage assignments of an existing project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectShards {
    /// Source shard.
    pub src_shard_id: i64,
    /// Repository shard.
    pub repo_shard_id: i64,
}

/// Failures registering or resolving storage shards.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ShardError {
    /// No rule matched the project and no default shard exists for the kind.
    #[error("no matching rule or default for {} storage", kind.as_str())]
    Unresolvable { kind: ShardKind },
    /// The expression could not be compiled as an anchored Rust regular expression.
    #[error("invalid shard rule regex: {0}")]
    InvalidRegex(#[from] regex::Error),
    /// A rule refers to a shard not registered under that kind.
    #[error("a rule does not target a registered {} shard", kind.as_str())]
    ShardKindMismatch { kind: ShardKind },
    /// A database operation failed.
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Registers storage endpoints and maps projects to shards.
pub trait StorageShardRepository: Send + Sync {
    /// Upserts the endpoint without changing its identifier or any existing assignments.
    ///
    /// # Errors
    ///
    /// Returns a database error if registration fails.
    fn register_shard(
        &self,
        tx: &mut PgTransaction<'_>,
        shard: NewStorageShard<'_>,
    ) -> impl Future<Output = Result<StorageShard, ShardError>> + Send;

    /// Lists registered source and repository endpoints by kind, then by name.
    ///
    /// # Errors
    ///
    /// Returns a database error if the endpoints cannot be read.
    fn list(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<Vec<StorageShard>, ShardError>> + Send;

    /// Replaces one kind's ordered rules. An empty list clears its rules.
    ///
    /// # Errors
    ///
    /// Returns [`ShardError::InvalidRegex`] before making changes if any expression is invalid,
    /// or [`ShardError::ShardKindMismatch`] if a rule targets a shard absent from that kind.
    fn replace_rules(
        &self,
        tx: &mut PgTransaction<'_>,
        kind: ShardKind,
        rules: &[ShardRule<'_>],
    ) -> impl Future<Output = Result<(), ShardError>> + Send;

    /// Resolves the first matching rule or default for a newly created project.
    ///
    /// # Errors
    ///
    /// Returns [`ShardError::Unresolvable`] when neither a rule nor a default applies.
    fn resolve(
        &self,
        conn: &mut PgConnection,
        kind: ShardKind,
        name: &ProjectName,
    ) -> impl Future<Output = Result<i64, ShardError>> + Send;

    /// Reads a live project's persisted assignments without re-evaluating rules.
    ///
    /// # Errors
    ///
    /// Returns a database error if the assignments cannot be read.
    fn shards_of(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> impl Future<Output = Result<Option<ProjectShards>, ShardError>> + Send;
}

/// Stateless PostgreSQL implementation of [`StorageShardRepository`].
#[derive(Debug, Default, Clone, Copy)]
pub struct PgStorageShards;

impl PgStorageShards {
    /// Registers a cachestore endpoint without changing its identifier.
    ///
    /// # Errors
    ///
    /// Returns a database error if registration fails.
    pub async fn register_cache_shard(
        &self,
        tx: &mut PgTransaction<'_>,
        shard: NewCacheShard<'_>,
    ) -> Result<CacheShard, ShardError> {
        let (id, is_default) = register_endpoint(
            tx,
            CACHE_KIND,
            shard.name,
            shard.internal_url,
            shard.external_url,
            shard.default,
        )
        .await?;
        Ok(CacheShard {
            id,
            name: shard.name.into(),
            internal_url: shard.internal_url.into(),
            external_url: shard.external_url.into(),
            is_default,
        })
    }

    /// Lists cachestore endpoints by name.
    ///
    /// # Errors
    ///
    /// Returns a database error if the endpoints cannot be read.
    pub async fn list_cache_shards(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Vec<CacheShard>, ShardError> {
        Ok(sqlx::query_as!(
            CacheShard,
            "SELECT id, name, internal_url, external_url, is_default
             FROM storage_shards WHERE kind = 'cache' ORDER BY name",
        )
        .fetch_all(conn)
        .await?)
    }

    /// Looks up a cachestore endpoint for a persisted shard ID.
    ///
    /// # Errors
    ///
    /// Returns a database error if the endpoint cannot be read.
    pub async fn cache_shard(
        &self,
        conn: &mut PgConnection,
        id: i64,
    ) -> Result<Option<CacheShard>, ShardError> {
        Ok(sqlx::query_as!(
            CacheShard,
            "SELECT id, name, internal_url, external_url, is_default
             FROM storage_shards WHERE kind = 'cache' AND id = $1",
            id,
        )
        .fetch_optional(conn)
        .await?)
    }

    /// Reads the configured cachestore default, if any.
    ///
    /// # Errors
    ///
    /// Returns a database error if the default cannot be read.
    pub async fn default_cache_shard(
        &self,
        conn: &mut PgConnection,
    ) -> Result<Option<CacheShard>, ShardError> {
        Ok(sqlx::query_as!(
            CacheShard,
            "SELECT id, name, internal_url, external_url, is_default
             FROM storage_shards WHERE kind = 'cache' AND is_default",
        )
        .fetch_optional(conn)
        .await?)
    }
}

async fn register_endpoint(
    tx: &mut PgTransaction<'_>,
    kind: &str,
    name: &str,
    internal_url: &str,
    external_url: &str,
    default: ShardDefault,
) -> Result<(i64, bool), ShardError> {
    let promote = default == ShardDefault::Promote;
    // There might be no default row to lock before changing the fallback.
    advisory::xact_lock(tx, WRITE_LOCK_NAMESPACE, kind).await?;
    if promote {
        sqlx::query!(
            "UPDATE storage_shards
             SET is_default = false
             WHERE kind = $1 AND is_default AND name <> $2",
            kind,
            name,
        )
        .execute(&mut **tx)
        .await?;
    }
    let row = sqlx::query!(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (kind, name) DO UPDATE
         SET internal_url = EXCLUDED.internal_url, external_url = EXCLUDED.external_url,
             is_default = storage_shards.is_default OR EXCLUDED.is_default
         RETURNING id, is_default",
        kind,
        name,
        internal_url,
        external_url,
        promote,
    )
    .fetch_one(&mut **tx)
    .await?;
    Ok((row.id, row.is_default))
}

impl StorageShardRepository for PgStorageShards {
    async fn register_shard(
        &self,
        tx: &mut PgTransaction<'_>,
        shard: NewStorageShard<'_>,
    ) -> Result<StorageShard, ShardError> {
        let (id, is_default) = register_endpoint(
            tx,
            shard.kind.as_str(),
            shard.name,
            shard.internal_url,
            shard.external_url,
            shard.default,
        )
        .await?;
        Ok(StorageShard {
            id,
            kind: shard.kind,
            name: shard.name.into(),
            internal_url: shard.internal_url.into(),
            external_url: shard.external_url.into(),
            is_default,
        })
    }

    async fn list(&self, conn: &mut PgConnection) -> Result<Vec<StorageShard>, ShardError> {
        Ok(sqlx::query_as!(
            StorageShard,
            r#"SELECT id, kind AS "kind: ShardKind", name, internal_url, external_url, is_default
               FROM storage_shards WHERE kind IN ('src', 'repo') ORDER BY kind, name"#,
        )
        .fetch_all(conn)
        .await?)
    }

    async fn replace_rules(
        &self,
        tx: &mut PgTransaction<'_>,
        kind: ShardKind,
        rules: &[ShardRule<'_>],
    ) -> Result<(), ShardError> {
        for rule in rules {
            if let ShardMatcher::Regex(pattern) = rule.matcher {
                Regex::new(pattern)?;
            }
        }
        // Replacements must serialize even when the old rule list is empty.
        advisory::xact_lock(tx, WRITE_LOCK_NAMESPACE, kind.as_str()).await?;
        sqlx::query!(
            "DELETE FROM storage_shard_rules WHERE kind = $1",
            kind.as_str(),
        )
        .execute(&mut **tx)
        .await?;
        if rules.is_empty() {
            return Ok(());
        }
        let mut matches = Vec::with_capacity(rules.len());
        let mut patterns = Vec::with_capacity(rules.len());
        let mut shard_ids = Vec::with_capacity(rules.len());
        for rule in rules {
            let (matcher, pattern) = match rule.matcher {
                ShardMatcher::Prefix(prefix) => ("prefix", prefix),
                ShardMatcher::Regex(regex) => ("regex", regex),
            };
            matches.push(matcher);
            patterns.push(pattern);
            shard_ids.push(rule.shard_id);
        }
        sqlx::query!(
            "INSERT INTO storage_shard_rules (kind, position, match, pattern, shard_id)
             SELECT $1, position - 1, matcher, pattern, shard_id
             FROM unnest($2::text[], $3::text[], $4::bigint[]) WITH ORDINALITY
                  AS input(matcher, pattern, shard_id, position)",
            kind.as_str(),
            &matches[..] as _,
            &patterns[..] as _,
            &shard_ids[..],
        )
        .execute(&mut **tx)
        .await
        .map_err(|error| match constraint(&error) {
            Some("storage_shard_rules_shard_kind_fkey") => ShardError::ShardKindMismatch { kind },
            _ => error.into(),
        })?;
        Ok(())
    }

    async fn resolve(
        &self,
        conn: &mut PgConnection,
        kind: ShardKind,
        name: &ProjectName,
    ) -> Result<i64, ShardError> {
        resolve_candidates(conn, Some(kind), name)
            .await?
            .require(kind)
    }

    async fn shards_of(
        &self,
        conn: &mut PgConnection,
        project_id: i64,
    ) -> Result<Option<ProjectShards>, ShardError> {
        Ok(sqlx::query_as!(
            ProjectShards,
            "SELECT src_shard_id, repo_shard_id
             FROM projects WHERE id = $1 AND deleted_at IS NULL",
            project_id,
        )
        .fetch_optional(conn)
        .await?)
    }
}

pub(crate) async fn resolve_project_shards(
    conn: &mut PgConnection,
    name: &ProjectName,
) -> Result<(i64, i64), ShardError> {
    let assignments = resolve_candidates(conn, None, name).await?;
    Ok((
        assignments.require(ShardKind::Src)?,
        assignments.require(ShardKind::Repo)?,
    ))
}

#[derive(Default)]
struct ResolvedCandidates {
    src: Option<i64>,
    repo: Option<i64>,
}

impl ResolvedCandidates {
    fn require(&self, kind: ShardKind) -> Result<i64, ShardError> {
        match kind {
            ShardKind::Src => self.src,
            ShardKind::Repo => self.repo,
        }
        .ok_or(ShardError::Unresolvable { kind })
    }
}

#[derive(sqlx::Type)]
#[sqlx(type_name = "text", rename_all = "lowercase")]
enum CandidateMatch {
    Prefix,
    Regex,
    Default,
}

struct Candidate {
    kind: ShardKind,
    matcher: CandidateMatch,
    pattern: String,
    shard_id: i64,
}

async fn resolve_candidates(
    conn: &mut PgConnection,
    kind: Option<ShardKind>,
    name: &ProjectName,
) -> Result<ResolvedCandidates, ShardError> {
    let filter = kind.map(ShardKind::as_str);
    let mut resolved = ResolvedCandidates::default();
    // One statement reads both kinds' rule sets and defaults from the same snapshot.
    let mut candidates = sqlx::query_as!(
        Candidate,
        r#"SELECT kind AS "kind!: ShardKind", matcher AS "matcher!: CandidateMatch",
                  pattern AS "pattern!", shard_id AS "shard_id!"
           FROM (
               SELECT kind, position, match AS matcher, pattern, shard_id
               FROM storage_shard_rules
               WHERE kind IN ('src', 'repo') AND ($1::text IS NULL OR kind = $1)
               UNION ALL
               SELECT kind, NULL, 'default', '', id
               FROM storage_shards
               WHERE kind IN ('src', 'repo') AND is_default AND ($1::text IS NULL OR kind = $1)
           ) AS candidates
           ORDER BY kind, position NULLS LAST"#,
        filter,
    )
    .fetch(conn);
    let mut remaining = if kind.is_some() { 1 } else { 2 };
    while let Some(candidate) = candidates.try_next().await? {
        let target = match candidate.kind {
            ShardKind::Src => &mut resolved.src,
            ShardKind::Repo => &mut resolved.repo,
        };
        if target.is_some() {
            continue;
        }
        let matched = match candidate.matcher {
            CandidateMatch::Prefix => name.as_str().starts_with(&candidate.pattern),
            // Require a match at byte zero without rewriting an operator's regex
            // (for example, an extended-mode pattern ending in a comment).
            CandidateMatch::Regex => Regex::new(&candidate.pattern)?
                .find(name.as_str())
                .is_some_and(|matched| matched.start() == 0),
            CandidateMatch::Default => true,
        };
        if matched {
            *target = Some(candidate.shard_id);
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }
    Ok(resolved)
}
