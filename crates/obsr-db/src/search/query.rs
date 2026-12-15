//! Count and read one authorized page in the same PostgreSQL snapshot.

mod roots;
#[cfg(all(test, feature = "testing"))]
mod tests;

use obsr_model::search::{Page, Predicate, Resource};
use sea_query::{Expr, PostgresQueryBuilder, QueryBuilder, SqlWriterValues, Value, Values};
use sqlx::{Arguments, AssertSqlSafe, PgConnection, postgres::PgArguments, types::Json};

use super::{predicate, visibility};
use crate::source::projects::ProjectViewer;

pub use roots::{Details, Flag, Link, Repository, Role, Target};

/// Invalid inputs are distinct from an authorized but oversized full result.
#[derive(Debug, thiserror::Error)]
pub enum SearchError {
    #[error("unsupported or invalid search expression")]
    InvalidPredicate,
    #[error("invalid search page")]
    InvalidPage,
    #[error("{matches} visible matches exceed the full result limit of {limit}")]
    TooManyResults { matches: i64, limit: u32 },
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// Resource identity and its visible facts. Issues are global tracker/name pairs.
#[derive(Debug, PartialEq, Eq)]
pub struct SearchRow {
    pub name: String,
    pub project: Option<String>,
    pub details: Details,
}

/// Total before pagination, truncation indicator and stable page of results.
#[derive(Debug, PartialEq, Eq)]
pub struct SearchPage {
    pub matches: i64,
    pub limited: bool,
    pub rows: Vec<SearchRow>,
}

/// Searches take an idle connection. The API must authenticate active viewers
/// and determine the full-result cap before passing them to this repository.
#[derive(Debug, Clone, Copy)]
pub struct PgSearch;

impl PgSearch {
    /// Search the bounded XPath subset. No raw XPath or SQL crosses this boundary.
    pub async fn search(
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        resource: Resource,
        predicate: &Predicate,
        page: Page,
    ) -> Result<SearchPage, SearchError> {
        let filter =
            predicate::compile(resource, predicate).map_err(|_| SearchError::InvalidPredicate)?;
        Search::new(viewer, resource, Filter::Literal(filter), page)?
            .execute(conn)
            .await
    }

    /// Separate ranked full-text lookup. Literal XPath never goes through FTS.
    pub async fn full_text(
        conn: &mut PgConnection,
        viewer: ProjectViewer,
        resource: Resource,
        text: &str,
        page: Page,
    ) -> Result<SearchPage, SearchError> {
        if text.trim().is_empty() || text.len() > 8192 || text.contains('\0') {
            return Err(SearchError::InvalidPredicate);
        }
        Search::new(viewer, resource, Filter::Text(text), page)?
            .execute(conn)
            .await
    }
}

enum Filter<'a> {
    Literal(Expr),
    Text(&'a str),
}

struct Search {
    count: String,
    rows: String,
    args: PgArguments,
    limit: i64,
    offset: i64,
    full_limit: Option<u32>,
}

// Only server-owned fragments enter these strings. SeaQuery numbers all
// expression parameters, including the viewer, in one writer. Never fall
// back to formatting a value when the compiler gains a new bind type.
fn arguments(values: Values) -> Result<PgArguments, SearchError> {
    let mut args = PgArguments::default();
    for value in values.0 {
        match value {
            Value::String(value) => args.add(value),
            Value::Bool(value) => args.add(value),
            Value::BigInt(value) => args.add(value),
            _ => return Err(SearchError::InvalidPredicate),
        }
        .map_err(sqlx::Error::Encode)?;
    }
    Ok(args)
}

impl Search {
    fn new(
        viewer: ProjectViewer,
        resource: Resource,
        filter: Filter<'_>,
        page: Page,
    ) -> Result<Self, SearchError> {
        let limit = page.limit.unwrap_or(1000);
        let offset = i64::try_from(page.offset).map_err(|_| SearchError::InvalidPage)?;
        if !(1..=10_000).contains(&limit) {
            return Err(SearchError::InvalidPage);
        }
        let root = roots::root(resource, page.full_limit.is_some());
        let (admin, uid) = visibility::viewer_params(viewer);
        let mut writer = SqlWriterValues::new("$", true);
        let scope = Expr::cust_with_values(
            visibility::VISIBLE,
            [Value::Bool(Some(admin)), Value::BigInt(uid)],
        );
        PostgresQueryBuilder.prepare_expr(&scope, &mut writer);
        let mut order = std::borrow::Cow::Borrowed(root.order);
        let (join, condition) = match filter {
            Filter::Literal(expr) => ("", expr),
            Filter::Text(text) => {
                let document = match resource {
                    Resource::Project => "p.name || ' ' || p.title || ' ' || p.description",
                    Resource::Package => "k.name || ' ' || k.title || ' ' || k.description",
                    _ => return Err(SearchError::InvalidPredicate),
                };
                order = format!(
                    "(SELECT sum(ts_rank(v, terms)) FROM search_vectors({document}) v) DESC, {order}"
                ).into();
                PostgresQueryBuilder.prepare_expr(&Expr::cust_with_values(
                    ", search_input AS (SELECT plainto_tsquery('pg_catalog.simple', q) AS terms,
                        tsvector_to_array(to_tsvector('pg_catalog.simple', q)) AS lexemes
                        FROM (VALUES ($1::text)) input(q))", [text]), &mut writer);
                (
                    "CROSS JOIN search_input",
                    Expr::cust(format!(
                        "cardinality(lexemes) > 0 AND search_lexemes({document}) @> lexemes"
                    )),
                )
            }
        };
        // Keep the CTE separate from the FROM fragment without re-numbering
        // placeholders or interpolating any viewer-provided values.
        let prefix = writer.to_string();
        PostgresQueryBuilder.prepare_expr(&condition, &mut writer);
        let (sql, values) = writer.into_parts();
        let condition = &sql[prefix.len()..];
        let source = format!(
            "{} {join} WHERE {} AND ({condition})",
            root.from, root.guard
        );
        let count = format!("{prefix} SELECT {} {source}", root.count);
        let n = values.0.len();
        let rows = format!(
            "{prefix} SELECT {} {source} ORDER BY {order} LIMIT ${} OFFSET ${}",
            root.select,
            n + 1,
            n + 2
        );
        Ok(Self {
            count,
            rows,
            args: arguments(values)?,
            limit: i64::from(limit),
            offset,
            full_limit: page.full_limit,
        })
    }

    async fn execute(self, conn: &mut PgConnection) -> Result<SearchPage, SearchError> {
        self.count(conn).await?.fetch().await
    }

    async fn count(self, conn: &mut PgConnection) -> Result<Counted<'_>, SearchError> {
        let mut tx = super::read_snapshot(conn).await?;
        let matches = sqlx::query_scalar_with(AssertSqlSafe(self.count), self.args.clone())
            .persistent(false)
            .fetch_one(&mut *tx)
            .await?;
        if let Some(limit) = self.full_limit
            && matches > i64::from(limit)
        {
            return Err(SearchError::TooManyResults { matches, limit });
        }
        Ok(Counted {
            tx,
            matches,
            remaining: matches - self.offset,
            rows: self.rows,
            args: self.args,
            limit: self.limit,
            offset: self.offset,
        })
    }
}

// The page cannot be fetched on a different connection or after ending the
// transaction that counted it.
struct Counted<'a> {
    tx: sqlx::PgTransaction<'a>,
    matches: i64,
    remaining: i64,
    rows: String,
    args: PgArguments,
    limit: i64,
    offset: i64,
}

impl Counted<'_> {
    async fn fetch(mut self) -> Result<SearchPage, SearchError> {
        let rows = if self.remaining > 0 {
            sqlx::query_with(AssertSqlSafe(self.rows), self.args)
                .bind(self.limit)
                .bind(self.offset)
                .persistent(false)
                .try_map(|row: sqlx::postgres::PgRow| {
                    use sqlx::Row;
                    Ok(SearchRow {
                        name: row.try_get(0)?,
                        project: row.try_get(1)?,
                        details: row.try_get::<Json<Details>, _>(2)?.0,
                    })
                })
                .fetch_all(&mut *self.tx)
                .await?
        } else {
            Vec::new()
        };
        self.tx.commit().await?;
        Ok(SearchPage {
            matches: self.matches,
            limited: self.remaining > self.limit,
            rows,
        })
    }
}
