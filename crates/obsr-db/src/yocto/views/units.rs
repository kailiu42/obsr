use futures_util::{StreamExt as _, TryStreamExt as _};
use obsr_model::types::{MultibuildName, PackageCode, ProjectName, Sha256};
use obsr_model::yocto::{LayerPath, YoctoAppend, YoctoCause, YoctoChangeOrigin};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::build::prpa_state::PackageStatus;

use super::{ViewError, check_limit, decode_json, decode_optional_json, decode_text};

/// Filters and cursor for a page of units from one retained plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitFilter {
    /// Match the package status code. With this filter, historical plans return no units.
    pub status: Option<PackageCode>,
    /// Match the unit's recorded root cause by name.
    pub root: Option<MultibuildName>,
    /// Return only unit names strictly after this name in C collation order.
    pub after: Option<MultibuildName>,
    /// Maximum units to return, between 1 and [`super::MAX_PAGE`] inclusive.
    pub limit: u32,
}

/// A unit in a plan's paginated index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRow {
    /// Unit name, including a multibuild flavor when applicable.
    pub unit: MultibuildName,
    /// Original BitBake recipe name (`PN`).
    pub pn: String,
    /// Project containing the recipe's layer.
    pub layer: ProjectName,
    /// Package status from the matching current-plan scheduler snapshot, if present.
    pub status: Option<PackageStatus>,
    /// Unit identified as the root cause of this unit's signature change, if known.
    pub root_unit: Option<MultibuildName>,
}

/// A unit's recipe, signature, and attribution in a retained plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitDetail {
    /// Unit name, including a multibuild flavor when applicable.
    pub unit: MultibuildName,
    /// Original BitBake recipe name (`PN`).
    pub pn: String,
    /// Project containing the recipe's layer.
    pub layer: ProjectName,
    /// Recipe path relative to its layer's source tree.
    pub recipe_path: LayerPath,
    /// Applied `.bbappend` files in their stored plan order.
    pub appends: Vec<YoctoAppend>,
    /// Unit signature recorded by the plan.
    pub signature: Sha256,
    /// Attribution of the unit's signature change, if recorded.
    pub reason: Option<YoctoCause>,
    /// Package status from the matching current-plan scheduler snapshot, if present.
    pub status: Option<PackageStatus>,
    /// Last successful signature, visible only with a matching current-plan snapshot.
    pub last_success_signature: Option<Sha256>,
}

/// Units attributed to a shared root cause in one plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootGroup {
    /// Root unit name, or `None` for units with no identified root.
    pub root_unit: Option<MultibuildName>,
    /// Number of units with a recorded reason attributed to this root.
    pub affected: u64,
    /// Origin recorded on the root unit itself, if known.
    pub origin: Option<YoctoChangeOrigin>,
}

/// Lists units in ascending C collation order using an exclusive name cursor.
///
/// Returns `None` for a missing or pruned plan and `Some(vec![])` for a retained
/// plan with no matching units. Only the current plan with a matching scheduler
/// checkpoint can provide package status.
///
/// # Errors
///
/// Returns an error for an invalid page limit, malformed stored values, or a
/// database failure.
pub async fn units(
    conn: &mut PgConnection,
    plan_id: i64,
    filter: &UnitFilter,
) -> Result<Option<Vec<UnitRow>>, ViewError> {
    let limit = check_limit(filter.limit)?;
    let mut rows = sqlx::query(include_str!("units.sql"))
        .bind(plan_id)
        .bind(filter.status.as_ref().map(PackageCode::as_str))
        .bind(filter.root.as_ref().map(MultibuildName::as_str))
        .bind(filter.after.as_ref().map(MultibuildName::as_str))
        .bind(limit)
        .fetch(conn);
    let Some(first) = rows.try_next().await? else {
        return Ok(None);
    };

    // The outer join preserves a retained plan even when its page is empty.
    let mut page = Vec::new();
    if let Some(unit) = first.try_get::<Option<String>, _>("unit")? {
        page.push(read_unit_row(&first, unit)?);
    }
    while let Some(row) = rows.try_next().await? {
        page.push(read_unit_row(&row, row.try_get("unit")?)?);
    }
    Ok(Some(page))
}

/// Reads a unit from a retained plan, or returns `None` if either is missing.
///
/// Live package status and the last successful signature are only visible when
/// the plan is current and the scheduler checkpoint names that same plan.
///
/// # Errors
///
/// Returns an error for malformed stored values or a database failure.
pub async fn unit(
    conn: &mut PgConnection,
    plan_id: i64,
    name: &MultibuildName,
) -> Result<Option<UnitDetail>, ViewError> {
    let row = sqlx::query(include_str!("unit.sql"))
        .bind(plan_id)
        .bind(name.as_str())
        .fetch_optional(conn)
        .await?;
    row.map(|row| {
        Ok(UnitDetail {
            unit: decode_text(row.try_get("unit")?)?,
            pn: row.try_get("pn")?,
            layer: decode_text(row.try_get("layer")?)?,
            recipe_path: decode_text(row.try_get("recipe_path")?)?,
            appends: decode_json(&row, "appends")?,
            signature: decode_text(row.try_get("signature")?)?,
            reason: decode_optional_json(&row, "reason")?,
            status: decode_optional_json(&row, "status")?,
            last_success_signature: row
                .try_get::<Option<String>, _>("last_success_signature")?
                .map(decode_text)
                .transpose()?,
        })
    })
    .transpose()
}

/// Lists up to `limit` root groups, including an unknown-root group if present.
///
/// Only units with recorded reasons are counted. Groups are sorted by descending
/// affected count, then by ascending root name in C collation order, with an
/// unknown root last among groups with an equal count. Missing plans return no groups.
///
/// # Errors
///
/// Returns an error for an invalid page limit, malformed stored values, or a
/// database failure.
pub async fn root_groups(
    conn: &mut PgConnection,
    plan_id: i64,
    limit: u32,
) -> Result<Vec<RootGroup>, ViewError> {
    let limit = check_limit(limit)?;
    sqlx::query(include_str!("root_groups.sql"))
        .bind(plan_id)
        .bind(limit)
        .fetch(conn)
        .map(|row| {
            let row = row?;
            let affected: i64 = row.try_get("affected")?;
            Ok(RootGroup {
                root_unit: decode_optional_json(&row, "root_unit")?,
                affected: affected.cast_unsigned(),
                origin: decode_optional_json(&row, "origin")?,
            })
        })
        .try_collect()
        .await
}

fn read_unit_row(row: &PgRow, unit: String) -> Result<UnitRow, ViewError> {
    Ok(UnitRow {
        unit: decode_text(unit)?,
        pn: row.try_get("pn")?,
        layer: decode_text(row.try_get("layer")?)?,
        status: decode_optional_json(row, "status")?,
        root_unit: decode_optional_json(row, "root_unit")?,
    })
}
