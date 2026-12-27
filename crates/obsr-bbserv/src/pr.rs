//! BitBake package revision commands.

use obsr_db::yocto::pr;
use serde_json::{Value, json};
use sqlx::{PgConnection, PgPool, PgTransaction};

use crate::{CommandError, SessionAccess, begin_read, begin_write, storage_error, text};

#[derive(Clone, Copy)]
enum Query<'a> {
    Get(&'a str),
    Test(&'a str),
    Package,
    Max,
}

impl<'a> Query<'a> {
    fn allocation_checksum(self, can_write: bool) -> Option<&'a str> {
        match self {
            Self::Get(checksum) if can_write => Some(checksum),
            _ => None,
        }
    }

    fn lookup(self) -> Lookup<'a> {
        match self {
            Self::Test(checksum) => Lookup::Checksum(checksum),
            Self::Get(_) | Self::Package | Self::Max => Lookup::Series,
        }
    }

    fn response(self, value: Option<i64>) -> Value {
        match self {
            Self::Package => json!({ "value": value.is_some() }),
            _ => json!({ "value": value }),
        }
    }
}

#[derive(Clone, Copy)]
enum Lookup<'a> {
    Checksum(&'a str),
    Series,
}

struct Series<'a> {
    version: &'a str,
    pkgarch: &'a str,
}

impl Lookup<'_> {
    async fn local(
        self,
        conn: &mut PgConnection,
        domain_id: i64,
        series: &Series<'_>,
    ) -> Result<Option<i64>, CommandError> {
        match self {
            Self::Checksum(checksum) => {
                pr::test_pr(conn, domain_id, series.version, series.pkgarch, checksum).await
            }
            Self::Series => {
                pr::max_package_pr(conn, domain_id, series.version, series.pkgarch).await
            }
        }
        .map_err(storage_error)
    }
}

async fn visible(
    tx: &mut PgTransaction<'_>,
    access: &SessionAccess,
    series: &Series<'_>,
    lookup: Lookup<'_>,
) -> Result<Option<(i64, i64)>, CommandError> {
    if let Some(value) = lookup.local(tx, access.domain_id, series).await? {
        if access.scope.is_some() {
            access.ancestors(tx).await?;
        }
        return Ok(Some((access.domain_id, value)));
    }
    for domain in access.ancestors(tx).await? {
        if let Some(value) = lookup.local(tx, domain.id, series).await? {
            return Ok(Some((domain.id, value)));
        }
    }
    Ok(None)
}

pub(crate) async fn execute(
    pool: &PgPool,
    access: &SessionAccess,
    command: &str,
    args: &Value,
) -> Result<Value, CommandError> {
    let query = match command {
        "ping" => return Ok(json!({ "alive": true })),
        "is-readonly" => return Ok(json!({ "readonly": !access.can_write() })),
        "get-pr" => Query::Get(text(args, "checksum")?),
        "test-pr" => Query::Test(text(args, "checksum")?),
        "test-package" => Query::Package,
        "max-package-pr" => Query::Max,
        _ => return Err(CommandError::Unsupported),
    };
    let series = Series {
        version: text(args, "version")?,
        pkgarch: text(args, "pkgarch")?,
    };
    let domain_id = access.domain_id;

    if let Some(checksum) = query.allocation_checksum(access.can_write()) {
        let mut tx = begin_write(pool).await?;
        let value = pr::get_pr(&mut tx, domain_id, series.version, series.pkgarch, checksum)
            .await
            .map_err(storage_error)?;
        tx.commit().await.map_err(storage_error)?;
        return Ok(query.response(Some(value)));
    }

    let mut tx = begin_read(pool).await?;
    let found = visible(&mut tx, access, &series, query.lookup()).await?;
    let value = match query {
        // Use the nearest entire series, not a historical matching checksum
        // in this domain or in an ancestor.
        Query::Get(checksum) => {
            let series_domain = found.map_or(domain_id, |(id, _)| id);
            Some(
                pr::predict_pr(
                    &mut tx,
                    series_domain,
                    series.version,
                    series.pkgarch,
                    checksum,
                )
                .await
                .map_err(storage_error)?,
            )
        }
        _ => found.map(|(_, value)| value),
    };
    tx.commit().await.map_err(storage_error)?;
    Ok(query.response(value))
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(12)]
fn allocation_requires_get_pr_and_write_access() {
    let operation: u8 = kani::any();
    let can_write: bool = kani::any();
    kani::assume(operation < 4);
    let query = match operation {
        0 => Query::Get("checksum"),
        1 => Query::Test("checksum"),
        2 => Query::Package,
        _ => Query::Max,
    };

    assert_eq!(
        query.allocation_checksum(can_write),
        if operation == 0 && can_write {
            Some("checksum")
        } else {
            None
        },
    );
}
