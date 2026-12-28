//! Persistent worker registration and administrative state, independent of sessions.

use std::{collections::BTreeSet, future::Future};

use obsr_model::types::{Arch, ExecutionClass, ResourceVector};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::BuildError;
use crate::error::constraint;
use crate::wakeup::{self, Topic};

/// Hardware advertised by a worker.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerHardware {
    /// CPU feature flags the worker can satisfy.
    pub cpu_flags: Vec<String>,
    /// Number of processors available to the worker.
    pub processors: u32,
    /// Maximum build parallelism.
    pub jobs: u32,
    /// Available memory in bytes.
    pub memory: u64,
    /// Available swap in bytes.
    pub swap: u64,
    /// Available disk space in bytes.
    pub disk: u64,
    /// Whether the worker can only build natively.
    pub nativeonly: bool,
}

/// Linux kernel characteristics advertised by a worker.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerLinux {
    /// Linux kernel version.
    pub version: String,
    /// Linux kernel flavor.
    pub flavor: String,
}

/// Durable capabilities reported by `Hello`, excluding session resume requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerHello {
    /// Stable worker identifier.
    pub worker_id: String,
    /// Pool to which the worker belongs.
    pub pool: String,
    /// Native host architecture.
    pub host_arch: Arch,
    /// Architectures the worker can build.
    pub build_arches: Vec<Arch>,
    /// Advertised hardware, if reported.
    pub hardware: Option<WorkerHardware>,
    /// Advertised sandbox type.
    pub sandbox: String,
    /// Advertised labels used to match build constraints.
    pub host_labels: Vec<String>,
    /// Advertised Linux kernel information, if reported.
    pub linux: Option<WorkerLinux>,
    /// Worker software version.
    pub worker_version: String,
    /// Protocol revision advertised by the worker.
    pub protocol_revision: u32,
    /// Number of advertised build slots.
    pub slots: u32,
    /// Explicit total worker capacity, if reported.
    pub capacity: Option<ResourceVector>,
    /// Advertised execution technology, if recognized.
    pub execution_class: Option<ExecutionClass>,
    /// Advertised capability names.
    pub capabilities: BTreeSet<String>,
}

impl WorkerHello {
    /// Returns complete advertised capacity.
    ///
    /// Legacy hardware is used only when explicit capacity is absent.
    #[must_use]
    pub fn effective_capacity(&self) -> Option<ResourceVector> {
        let capacity = match self.capacity {
            Some(capacity) => capacity,
            None => {
                let hardware = self.hardware.as_ref()?;
                // KVM reports guest RAM/disk per slot; podman reports host-wide capacity.
                let scale = match self.sandbox.as_str() {
                    "kvm" => u64::from(self.slots),
                    "podman" => 1,
                    _ => return None,
                };
                ResourceVector {
                    cpu_millis: u64::from(hardware.processors) * 1_000,
                    memory_bytes: hardware.memory.saturating_mul(scale),
                    disk_bytes: hardware.disk.saturating_mul(scale),
                }
            }
        };
        (capacity.cpu_millis != 0 && capacity.memory_bytes != 0 && capacity.disk_bytes != 0)
            .then_some(capacity)
    }
}

/// Stored registration for a worker, not evidence that it is online.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Worker {
    /// Most recently persisted capabilities.
    pub hello: WorkerHello,
    /// Authenticated OIDC subject permanently bound to the ID.
    pub auth_subject: String,
    /// When the worker was disabled, if it is currently disabled.
    pub disabled_at: Option<OffsetDateTime>,
    /// Optional administrator explanation for disabling the worker.
    pub disabled_reason: Option<String>,
    /// When the worker ID was first registered.
    pub first_seen_at: OffsetDateTime,
    /// When the registration last changed, not when a heartbeat was received.
    pub registered_at: OffsetDateTime,
}

/// Administrative action on an existing worker registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerAvailability<'a> {
    /// Clear the administrative disable.
    Enabled,
    /// Keep the worker unavailable for assignments.
    Disabled {
        /// Optional operator explanation.
        reason: Option<&'a str>,
    },
}

/// Worker registry in PostgreSQL, excluding online status and routing.
pub trait WorkerRepository: Sync {
    /// Creates or updates a worker bound to the authenticated `subject`.
    ///
    /// Returns whether durable capabilities changed or the registration was new.
    /// An identical `Hello` does not rewrite the row or change its timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Conflict`] if the ID is already bound to another
    /// subject, [`BuildError::InvalidInput`] for a malformed ID, empty subject,
    /// or input containing a NUL byte, or a database error if storage fails.
    fn register(
        &self,
        tx: &mut PgTransaction<'_>,
        hello: &WorkerHello,
        subject: &str,
    ) -> impl Future<Output = Result<bool, BuildError>> + Send;

    /// Returns the registration for a worker ID, if it exists.
    ///
    /// # Errors
    ///
    /// Returns an error if the registration cannot be read or decoded.
    fn get(
        &self,
        conn: &mut PgConnection,
        worker_id: &str,
    ) -> impl Future<Output = Result<Option<Worker>, BuildError>> + Send;

    /// Lists all registrations, ordered by worker ID.
    ///
    /// # Errors
    ///
    /// Returns an error if the registrations cannot be read or decoded.
    fn list(
        &self,
        conn: &mut PgConnection,
    ) -> impl Future<Output = Result<Vec<Worker>, BuildError>> + Send;

    /// Changes administrative availability without touching registration times.
    ///
    /// Returns `false` if the ID does not exist or availability is unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] if the ID or reason contains a NUL
    /// byte, or a database error if the change cannot be stored.
    fn set_disabled(
        &self,
        tx: &mut PgTransaction<'_>,
        worker_id: &str,
        availability: WorkerAvailability<'_>,
    ) -> impl Future<Output = Result<bool, BuildError>> + Send;
}

/// PostgreSQL worker registry.
#[derive(Debug, Default, Clone, Copy)]
pub struct PgWorkers;

impl PgWorkers {
    /// Records an explicit incarnation and clears prior badhost exclusions if it changed.
    ///
    /// Call only after successful registration in the same transaction, while it
    /// holds the worker row lock. An absent incarnation leaves the stored value
    /// and generation unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for an empty incarnation, one over
    /// 128 UTF-8 bytes, or one containing NUL; returns a database error if the
    /// update fails.
    pub async fn register_incarnation(
        &self,
        tx: &mut PgTransaction<'_>,
        worker_id: &str,
        incarnation: Option<&str>,
    ) -> Result<(), BuildError> {
        let Some(incarnation) = incarnation else {
            return Ok(());
        };
        if incarnation.is_empty() || incarnation.len() > 128 || incarnation.contains('\0') {
            return Err(BuildError::InvalidInput);
        }
        sqlx::query(
            "UPDATE workers
             SET incarnation = $2, badhost_generation = badhost_generation + 1
             WHERE worker_id = $1 AND incarnation IS DISTINCT FROM $2",
        )
        .bind(worker_id)
        .bind(incarnation)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Clears prior badhost exclusions by advancing the worker's generation.
    ///
    /// Returns the new generation, or `None` for an unknown worker ID. On
    /// commit, notifies the dispatcher to reconsider that worker. Does not
    /// change worker availability or leases.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for an ID containing NUL, or a
    /// database error if the update or notification fails.
    pub async fn clear_badhost(
        &self,
        tx: &mut PgTransaction<'_>,
        worker_id: &str,
    ) -> Result<Option<i64>, BuildError> {
        if worker_id.contains('\0') {
            return Err(BuildError::InvalidInput);
        }
        let generation = sqlx::query_scalar(
            "UPDATE workers SET badhost_generation = badhost_generation + 1
             WHERE worker_id = $1 RETURNING badhost_generation",
        )
        .bind(worker_id)
        .fetch_optional(&mut **tx)
        .await?;
        if generation.is_some() {
            wakeup::notify(tx, Topic::Dispatch, &format!("badhost-cleared:{worker_id}")).await?;
        }
        Ok(generation)
    }
}

/// Assigns a display-cache generation while the worker's registration row is locked.
///
/// Call only after successful registration in the same transaction. This fence
/// does not change the durable capabilities timestamp or govern build leases.
///
/// # Errors
///
/// Returns a database error if the generation cannot be recorded.
pub async fn next_component_registration(
    tx: &mut PgTransaction<'_>,
    worker_id: &str,
) -> Result<i64, BuildError> {
    Ok(sqlx::query_scalar(
        "UPDATE workers SET component_registration = nextval('worker_component_registration_seq')
         WHERE worker_id = $1 RETURNING component_registration",
    )
    .bind(worker_id)
    .fetch_one(&mut **tx)
    .await?)
}

/// Worker fields used by the component view, excluding credentials and routing data.
#[derive(Debug)]
#[non_exhaustive]
pub struct WorkerComponentRegistration {
    /// Registered instance ID.
    pub worker_id: String,
    /// Native host architecture.
    pub host_arch: Arch,
    /// Advertised build slots.
    pub slots: u32,
    /// Most recently advertised version, not yet validated for display.
    pub worker_version: String,
    /// Display-cache fence, absent before a component-aware registration.
    pub generation: Option<i64>,
}

/// Lists registrations and their display-cache fences in one PostgreSQL snapshot.
///
/// # Errors
///
/// Returns an error if the query fails or a stored architecture or slot count is invalid.
pub async fn component_registrations(
    conn: &mut PgConnection,
) -> Result<Vec<WorkerComponentRegistration>, BuildError> {
    let rows: Vec<(String, String, i64, String, Option<i64>)> = sqlx::query_as(
        "SELECT worker_id, host_arch, slots, worker_version, component_registration
         FROM workers ORDER BY worker_id",
    )
    .fetch_all(conn)
    .await?;
    rows.into_iter()
        .map(|(worker_id, arch, slots, worker_version, generation)| {
            Ok(WorkerComponentRegistration {
                worker_id,
                host_arch: arch.try_into().map_err(|_| BuildError::InvalidInput)?,
                slots: slots.try_into().map_err(|_| BuildError::InvalidInput)?,
                worker_version,
                generation,
            })
        })
        .collect()
}

/// Checks a bounded SemVer string before exposing untrusted worker build information.
pub fn is_component_version(version: &str) -> bool {
    if version.len() > 128 {
        return false;
    }
    fn numeric(id: &str) -> bool {
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_digit())
            && (id.len() == 1 || !id.starts_with('0'))
    }
    fn identifiers(value: &str, prerelease: bool) -> bool {
        value.split('.').all(|id| {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && (!prerelease || !id.bytes().all(|b| b.is_ascii_digit()) || numeric(id))
        })
    }
    let (base, build) = version
        .split_once('+')
        .map_or((version, None), |(base, rest)| (base, Some(rest)));
    let (core, pre) = base
        .split_once('-')
        .map_or((base, None), |(core, rest)| (core, Some(rest)));
    let mut numbers = core.split('.');
    numbers.by_ref().take(3).filter(|id| numeric(id)).count() == 3
        && numbers.next().is_none()
        && pre.is_none_or(|value| identifiers(value, true))
        && build.is_none_or(|value| identifiers(value, false))
}

struct WorkerRow {
    worker_id: String,
    auth_subject: String,
    pool: String,
    host_arch: String,
    build_arches: Vec<String>,
    hardware: Option<Json<WorkerHardware>>,
    sandbox: String,
    host_labels: Vec<String>,
    linux: Option<Json<WorkerLinux>>,
    worker_version: String,
    protocol_revision: i64,
    slots: i64,
    capacity: Option<Json<ResourceVector>>,
    execution_class: Option<String>,
    capabilities: Vec<String>,
    disabled_at: Option<OffsetDateTime>,
    disabled_reason: Option<String>,
    first_seen_at: OffsetDateTime,
    registered_at: OffsetDateTime,
}

impl TryFrom<WorkerRow> for Worker {
    type Error = BuildError;

    fn try_from(row: WorkerRow) -> Result<Self, Self::Error> {
        Ok(Self {
            hello: WorkerHello {
                worker_id: row.worker_id,
                pool: row.pool,
                host_arch: row
                    .host_arch
                    .try_into()
                    .map_err(|_| BuildError::InvalidInput)?,
                build_arches: row
                    .build_arches
                    .into_iter()
                    .map(Arch::try_from)
                    .collect::<Result<_, _>>()
                    .map_err(|_| BuildError::InvalidInput)?,
                hardware: row.hardware.map(|hardware| hardware.0),
                sandbox: row.sandbox,
                host_labels: row.host_labels,
                linux: row.linux.map(|linux| linux.0),
                worker_version: row.worker_version,
                protocol_revision: u32::try_from(row.protocol_revision)
                    .map_err(|_| BuildError::InvalidInput)?,
                slots: u32::try_from(row.slots).map_err(|_| BuildError::InvalidInput)?,
                capacity: row.capacity.map(|capacity| capacity.0),
                execution_class: row.execution_class.and_then(|class| class.parse().ok()),
                capabilities: row.capabilities.into_iter().collect(),
            },
            auth_subject: row.auth_subject,
            disabled_at: row.disabled_at,
            disabled_reason: row.disabled_reason,
            first_seen_at: row.first_seen_at,
            registered_at: row.registered_at,
        })
    }
}

impl WorkerRepository for PgWorkers {
    async fn register(
        &self,
        tx: &mut PgTransaction<'_>,
        hello: &WorkerHello,
        subject: &str,
    ) -> Result<bool, BuildError> {
        if [
            hello.worker_id.as_str(),
            subject,
            hello.pool.as_str(),
            hello.sandbox.as_str(),
            hello.worker_version.as_str(),
        ]
        .into_iter()
        .any(|value| value.contains('\0'))
            || hello.host_labels.iter().any(|label| label.contains('\0'))
            || hello
                .capabilities
                .iter()
                .any(|capability| capability.contains('\0'))
            || hello
                .hardware
                .as_ref()
                .is_some_and(|hardware| hardware.cpu_flags.iter().any(|flag| flag.contains('\0')))
            || hello
                .linux
                .as_ref()
                .is_some_and(|linux| linux.version.contains('\0') || linux.flavor.contains('\0'))
        {
            return Err(BuildError::InvalidInput);
        }
        let build_arches: Vec<_> = hello.build_arches.iter().map(Arch::as_str).collect();
        let capabilities: Vec<_> = hello.capabilities.iter().map(String::as_str).collect();
        let changed = sqlx::query!(
            "INSERT INTO workers
                 (worker_id, auth_subject, pool, host_arch, build_arches, hardware, sandbox,
                  host_labels, linux, worker_version, protocol_revision, slots, capacity,
                  execution_class, capabilities)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
             ON CONFLICT (worker_id) DO UPDATE
             SET pool = EXCLUDED.pool, host_arch = EXCLUDED.host_arch,
                 build_arches = EXCLUDED.build_arches, hardware = EXCLUDED.hardware,
                 sandbox = EXCLUDED.sandbox, host_labels = EXCLUDED.host_labels,
                 linux = EXCLUDED.linux, worker_version = EXCLUDED.worker_version,
                 protocol_revision = EXCLUDED.protocol_revision, slots = EXCLUDED.slots,
                 capacity = EXCLUDED.capacity, execution_class = EXCLUDED.execution_class,
                 capabilities = EXCLUDED.capabilities,
                 registered_at = clock_timestamp()
             WHERE workers.auth_subject = EXCLUDED.auth_subject AND
                   (workers.pool, workers.host_arch, workers.build_arches, workers.hardware,
                    workers.sandbox, workers.host_labels, workers.linux, workers.worker_version,
                    workers.protocol_revision, workers.slots, workers.capacity,
                    workers.execution_class, workers.capabilities) IS DISTINCT FROM
                   (EXCLUDED.pool, EXCLUDED.host_arch, EXCLUDED.build_arches, EXCLUDED.hardware,
                    EXCLUDED.sandbox, EXCLUDED.host_labels, EXCLUDED.linux, EXCLUDED.worker_version,
                    EXCLUDED.protocol_revision, EXCLUDED.slots, EXCLUDED.capacity,
                    EXCLUDED.execution_class, EXCLUDED.capabilities)",
            hello.worker_id,
            subject,
            hello.pool,
            hello.host_arch.as_str(),
            &build_arches as _,
            hello.hardware.as_ref().map(Json) as _,
            hello.sandbox,
            &hello.host_labels,
            hello.linux.as_ref().map(Json) as _,
            hello.worker_version,
            i64::from(hello.protocol_revision),
            i64::from(hello.slots),
            hello.capacity.map(Json) as _,
            hello.execution_class.map(ExecutionClass::as_str),
            &capabilities as _,
        )
        .execute(&mut **tx)
        .await
        .map_err(|error| match constraint(&error) {
            Some("workers_id_check" | "workers_subject_check") => BuildError::InvalidInput,
            _ => error.into(),
        })?;
        if changed.rows_affected() != 0 {
            sqlx::query!(
                "DELETE FROM dispatch_reservations
                 WHERE worker_id = $1 AND (pool <> $2 OR arch <> ALL($3))",
                hello.worker_id,
                hello.pool,
                &build_arches as _,
            )
            .execute(&mut **tx)
            .await?;
            return Ok(true);
        }

        // The upsert locks the conflicting row even when its WHERE predicate
        // rejects the update. A fresh statement can also see an insert we waited for.
        let same_subject = sqlx::query_scalar!(
            r#"SELECT auth_subject = $2 AS "same_subject!"
               FROM workers WHERE worker_id = $1"#,
            hello.worker_id,
            subject,
        )
        .fetch_one(&mut **tx)
        .await?;
        if same_subject {
            Ok(false)
        } else {
            Err(BuildError::Conflict)
        }
    }

    async fn get(
        &self,
        conn: &mut PgConnection,
        worker_id: &str,
    ) -> Result<Option<Worker>, BuildError> {
        sqlx::query_as!(
            WorkerRow,
            r#"SELECT worker_id, auth_subject, pool, host_arch, build_arches,
                      hardware AS "hardware: Json<WorkerHardware>", sandbox, host_labels,
                      linux AS "linux: Json<WorkerLinux>", worker_version, protocol_revision,
                      slots, capacity AS "capacity: Json<ResourceVector>", execution_class,
                      capabilities, disabled_at, disabled_reason, first_seen_at, registered_at
               FROM workers WHERE worker_id = $1"#,
            worker_id,
        )
        .fetch_optional(conn)
        .await?
        .map(Worker::try_from)
        .transpose()
    }

    async fn list(&self, conn: &mut PgConnection) -> Result<Vec<Worker>, BuildError> {
        sqlx::query_as!(
            WorkerRow,
            r#"SELECT worker_id, auth_subject, pool, host_arch, build_arches,
                      hardware AS "hardware: Json<WorkerHardware>", sandbox, host_labels,
                      linux AS "linux: Json<WorkerLinux>", worker_version, protocol_revision,
                      slots, capacity AS "capacity: Json<ResourceVector>", execution_class,
                      capabilities, disabled_at, disabled_reason, first_seen_at, registered_at
               FROM workers ORDER BY worker_id"#,
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(Worker::try_from)
        .collect()
    }

    async fn set_disabled(
        &self,
        tx: &mut PgTransaction<'_>,
        worker_id: &str,
        availability: WorkerAvailability<'_>,
    ) -> Result<bool, BuildError> {
        let (disabled, reason) = match availability {
            WorkerAvailability::Enabled => (false, None),
            WorkerAvailability::Disabled { reason } => (true, reason),
        };
        if worker_id.contains('\0') || reason.is_some_and(|reason| reason.contains('\0')) {
            return Err(BuildError::InvalidInput);
        }
        let changed = sqlx::query!(
            "UPDATE workers
             SET disabled_at = CASE WHEN $2 THEN COALESCE(disabled_at, clock_timestamp()) END,
                 disabled_reason = $3
             WHERE worker_id = $1
               AND (disabled_at IS NOT NULL, disabled_reason) IS DISTINCT FROM ($2, $3::text)",
            worker_id,
            disabled,
            reason,
        )
        .execute(&mut **tx)
        .await?;
        Ok(changed.rows_affected() != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPLICIT: ResourceVector = ResourceVector {
        cpu_millis: 250,
        memory_bytes: 512,
        disk_bytes: 2_048,
    };

    fn hello(sandbox: &str, hardware: Option<WorkerHardware>) -> WorkerHello {
        WorkerHello {
            worker_id: "worker".into(),
            pool: "pool".into(),
            host_arch: "x86_64".parse().unwrap(),
            build_arches: vec![],
            hardware,
            sandbox: sandbox.into(),
            host_labels: vec![],
            linux: None,
            worker_version: String::new(),
            protocol_revision: 1,
            slots: 3,
            capacity: None,
            execution_class: None,
            capabilities: BTreeSet::new(),
        }
    }

    fn hardware() -> WorkerHardware {
        WorkerHardware {
            processors: 8,
            memory: 2_048,
            disk: 1_024,
            ..WorkerHardware::default()
        }
    }

    #[test]
    fn capacity_prefers_explicit_capacity_over_legacy_hardware() {
        let mut worker = hello("kvm", Some(hardware()));
        worker.capacity = Some(EXPLICIT);
        assert_eq!(worker.effective_capacity(), Some(EXPLICIT));

        let mut worker = hello("other", None);
        worker.capacity = Some(EXPLICIT);
        assert_eq!(worker.effective_capacity(), Some(EXPLICIT));
    }

    #[test]
    fn incomplete_explicit_capacity_does_not_fall_back() {
        let mut worker = hello("kvm", Some(hardware()));
        for capacity in [
            ResourceVector {
                cpu_millis: 0,
                ..EXPLICIT
            },
            ResourceVector {
                memory_bytes: 0,
                ..EXPLICIT
            },
            ResourceVector {
                disk_bytes: 0,
                ..EXPLICIT
            },
        ] {
            worker.capacity = Some(capacity);
            assert_eq!(worker.effective_capacity(), None, "{capacity:?}");
        }
    }

    #[test]
    fn legacy_capacity_scales_guest_resources_but_not_host_resources() {
        let hardware = WorkerHardware {
            memory: u64::MAX,
            ..hardware()
        };
        let guest = hello("kvm", Some(hardware.clone())).effective_capacity();
        let host = hello("podman", Some(hardware)).effective_capacity();
        assert_eq!(
            guest,
            Some(ResourceVector {
                cpu_millis: 8_000,
                memory_bytes: u64::MAX,
                disk_bytes: 3_072,
            })
        );
        assert_eq!(
            host,
            Some(ResourceVector {
                cpu_millis: 8_000,
                memory_bytes: u64::MAX,
                disk_bytes: 1_024,
            })
        );
    }

    #[test]
    fn legacy_capacity_needs_all_dimensions_and_a_supported_sandbox() {
        let complete = hardware();
        assert!(hello("podman", None).effective_capacity().is_none());
        assert!(
            hello("other", Some(complete.clone()))
                .effective_capacity()
                .is_none()
        );
        for hardware in [
            WorkerHardware {
                processors: 0,
                ..complete.clone()
            },
            WorkerHardware {
                memory: 0,
                ..complete.clone()
            },
            WorkerHardware {
                disk: 0,
                ..complete
            },
        ] {
            assert!(hello("kvm", Some(hardware)).effective_capacity().is_none());
        }
    }
}
