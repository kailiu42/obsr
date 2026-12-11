use obsr_model::types::Arch;
use sqlx::{PgConnection, PgTransaction};

use super::ConfigError;

/// A catalogued architecture and its current scheduling availability.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Architecture {
    /// Case-sensitive architecture name.
    pub name: Arch,
    /// Whether the architecture is available for scheduling.
    pub available: bool,
}

/// Scheduling availability of a catalogued architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchitectureAvailability {
    /// The architecture can be scheduled.
    Available,
    /// The architecture remains in the catalog but cannot be scheduled.
    Unavailable,
}

pub(super) async fn list(conn: &mut PgConnection) -> Result<Vec<Architecture>, ConfigError> {
    let rows = sqlx::query!("SELECT name, available FROM architectures ORDER BY name")
        .fetch_all(conn)
        .await?;
    rows.into_iter()
        .map(|row| {
            Ok(Architecture {
                name: Arch::try_from(row.name)?,
                available: row.available,
            })
        })
        .collect()
}

pub(super) async fn set_available(
    tx: &mut PgTransaction<'_>,
    name: &Arch,
    availability: ArchitectureAvailability,
) -> Result<(), ConfigError> {
    let changed = sqlx::query!(
        "UPDATE architectures SET available = $2 WHERE name = $1",
        name.as_str(),
        availability == ArchitectureAvailability::Available,
    )
    .execute(&mut **tx)
    .await?;
    if changed.rows_affected() == 0 {
        return Err(ConfigError::UnknownArch);
    }
    Ok(())
}
