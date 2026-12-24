use std::collections::BTreeMap;
use std::time::Duration;

use obsr_db::redis::{DaemonKind, DaemonState, DaemonStatus, RedisOp, best_effort};
use obsr_db::storage::{PgStorageShards, ShardKind, StorageShardRepository};
use obsr_model::types::Arch;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::time::timeout;

use super::{DiagnosticError, Diagnostics, Snapshot, Source, SourceState};

const SOURCE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_VOLUME_SAMPLE_AGE: time::Duration = time::Duration::seconds(15);
const MAX_REPORTED_VERSIONS: usize = 8;
const MAX_VERSION_BYTES: usize = 128;

/// Maximum number of registered shards per diagnostics page.
pub const MAX_STORAGE_PAGE: u32 = 100;

/// A backend role monitored by the operator diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonRole {
    /// Source storage.
    Srcstore,
    /// Repository storage.
    Repostore,
    /// Architecture-specific build scheduling.
    Scheduler,
    /// Build dispatch.
    Dispatcher,
    /// Repository publication.
    Publisher,
    /// Artifact signing.
    Signer,
}

impl DaemonRole {
    const ALL: [Self; 6] = [
        Self::Srcstore,
        Self::Repostore,
        Self::Scheduler,
        Self::Dispatcher,
        Self::Publisher,
        Self::Signer,
    ];

    fn heartbeat_kind(self) -> DaemonKind {
        match self {
            Self::Srcstore => DaemonKind::Srcserver,
            Self::Repostore => DaemonKind::Repserver,
            Self::Scheduler => DaemonKind::Scheduler,
            Self::Dispatcher => DaemonKind::Dispatcher,
            Self::Publisher => DaemonKind::Publisher,
            Self::Signer => DaemonKind::Signer,
        }
    }

    fn storage(kind: ShardKind) -> Self {
        match kind {
            ShardKind::Src => Self::Srcstore,
            ShardKind::Repo => Self::Repostore,
        }
    }
}

/// Readiness observed on a configured management endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProbeState {
    /// The role reported ready.
    Healthy,
    /// The role reported unready.
    Degraded,
    /// A response could not be read or could not be attributed to this role.
    Unavailable,
}

/// Result of one configured `/internal/status` probe.
///
/// Callers must use trusted configuration, not diagnostic request parameters, to
/// choose endpoints; probe within a shared deadline, without redirects. A report
/// is attributable only when its response `name` matches the configured `role`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoleProbe<'a> {
    /// Expected role from management configuration.
    pub role: DaemonRole,
    /// Validated readiness or explicit probe failure.
    pub state: ProbeState,
    /// Receipt time for a successfully attributed response, if observed.
    pub observed_at: Option<OffsetDateTime>,
    /// Optional `version` field from an attributed response, not its commit or crate metadata.
    pub version: Option<&'a str>,
}

/// Epoch-tagged scheduler snapshot from the `obsr-scheduler-queue-age` status header.
///
/// Only accept this header from attributed status probes configured for the scheduler.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct SchedulerQueueAge {
    /// Scheduler architecture.
    pub arch: Arch,
    /// Leadership epoch reported by the responding process.
    pub epoch: i64,
    /// Observation time in Unix seconds.
    pub observed_at_unix_seconds: u64,
    /// Age of the oldest queued entry at observation, or `None` for an empty queue.
    pub oldest_queued_age_seconds: Option<u64>,
}

/// One daemon role projected without upstream IDs, commit metadata, or addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct DaemonHealth {
    /// Daemon role.
    pub role: DaemonRole,
    /// Heartbeat groups, absent when no heartbeat evidence was available.
    pub heartbeats: Option<Vec<HeartbeatGroup>>,
    /// Configured management target results, absent when the role was not configured.
    pub status_probes: Option<ProbeCounts>,
    /// Distinct release cores observed in attributed reports, with metadata and prerelease stripped.
    pub versions: Vec<String>,
    /// More distinct releases were observed than fit in this bounded projection.
    pub versions_truncated: bool,
}

/// Live and retained heartbeat registration by role and optional architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct HeartbeatGroup {
    /// Scheduler architecture; other roles have none.
    pub arch: Option<Arch>,
    /// Number of live instances reporting running.
    pub running: usize,
    /// Number of live instances reporting booting.
    pub booting: usize,
    /// Whole seconds since the last Valkey observation, absent when missing or in the future.
    pub heartbeat_age_seconds: Option<u64>,
    /// Registration freshness and last Valkey observation.
    pub source: Source,
}

/// Counts of attributed readiness reports and failed probes for one daemon role.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ProbeCounts {
    /// Targets that reported ready.
    pub healthy: usize,
    /// Targets that reported unready.
    pub degraded: usize,
    /// Targets with no attributable response.
    pub unavailable: usize,
}

/// Storage report from the `obsr-storage-volume` header of a configured status probe.
///
/// Only accept this header when both the response `name` and this report's `role`
/// match the configured role. Diagnostics verifies shard registration separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct StorageVolume {
    /// Registered PostgreSQL shard ID reported by the serving process.
    pub shard_id: i64,
    /// Storage role associated with the registered shard.
    pub role: DaemonRole,
    /// Filesystem bytes available to unprivileged writers.
    pub available_bytes: u64,
    /// Configured minimum free bytes.
    pub reserve_bytes: u64,
    /// Local sample time in Unix seconds.
    pub observed_at_unix_seconds: u64,
}

/// Kind of shard to select in a diagnostics request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    /// Source storage.
    Source,
    /// Repository storage.
    Repository,
}

impl From<ShardKind> for StorageKind {
    fn from(kind: ShardKind) -> Self {
        match kind {
            ShardKind::Src => Self::Source,
            ShardKind::Repo => Self::Repository,
        }
    }
}

/// Optional kind and exact registered shard ID constraints.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StorageFilter {
    /// Only shards of this storage kind.
    pub kind: Option<StorageKind>,
    /// Only the registered shard with this ID.
    pub shard_id: Option<i64>,
}

/// Capacity of a registered shard, with explicit provenance for its optional sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct ShardHealth {
    /// Stable shard ID, not a host or volume name.
    pub shard_id: i64,
    /// Storage role.
    pub role: DaemonRole,
    /// Whether the shard is the kind's default routing fallback.
    pub is_default: bool,
    /// Capacity evidence; absent values do not mean zero free space.
    pub volume: Option<VolumeCapacity>,
    /// Freshness of the sample from the management endpoint.
    pub source: Source,
}

/// Capacity and pressure from a single filesystem sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct VolumeCapacity {
    /// Bytes available to unprivileged writers.
    pub available_bytes: u64,
    /// Minimum free bytes left for the filesystem by the storage role.
    pub reserve_bytes: u64,
    /// Pressure relative to the configured reserve.
    pub pressure: StoragePressure,
}

/// How available capacity compares to the configured reserve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoragePressure {
    /// Space exceeds the configured reserve.
    AboveReserve,
    /// All available space is reserved, leaving no room for a growing write.
    AtReserve,
    /// The volume already has less space than the configured reserve.
    BelowReserve,
}

impl Diagnostics<'_> {
    /// Combines Valkey heartbeat groups with configured readiness probes for one or all roles.
    pub async fn daemons(
        &self,
        role: Option<DaemonRole>,
        probes: &[RoleProbe<'_>],
    ) -> Snapshot<Vec<DaemonHealth>> {
        let daemons = match self.backend.redis.as_ref() {
            Some(redis) => match timeout(SOURCE_TIMEOUT, redis.daemon_snapshot()).await {
                Ok(result) => best_effort(RedisOp::DaemonSnapshot, result),
                Err(_) => None,
            },
            None => None,
        };
        let (roles, sources) =
            daemon_health(daemons.as_deref(), probes, role, OffsetDateTime::now_utc());
        self.snapshot(roles, sources, None)
    }

    /// Reads one shard ID-ordered page and matches configured volume observations to registry IDs.
    ///
    /// Neither registered URLs nor request values are used to issue HTTP requests.
    ///
    /// # Errors
    ///
    /// Returns invalid input for an invalid limit, shard ID or cursor, and unavailable
    /// when the authoritative PostgreSQL registrations cannot be read.
    pub async fn storage(
        &self,
        filter: StorageFilter,
        after: Option<i64>,
        limit: u32,
        reports: &[StorageVolume],
    ) -> Result<Snapshot<Vec<ShardHealth>, i64>, DiagnosticError> {
        if !(1..=MAX_STORAGE_PAGE).contains(&limit)
            || after.is_some_and(|id| id <= 0)
            || filter.shard_id.is_some_and(|id| id <= 0)
        {
            return Err(DiagnosticError::InvalidInput);
        }
        let mut shards = timeout(SOURCE_TIMEOUT, async {
            let mut connection = self.backend.db.pool().acquire().await?;
            PgStorageShards.list(&mut connection).await
        })
        .await
        .map_err(|_| DiagnosticError::Unavailable)?
        .map_err(|_| DiagnosticError::Unavailable)?;
        let now = OffsetDateTime::now_utc();
        shards.retain(|shard| {
            after.is_none_or(|after| shard.id > after)
                && filter.shard_id.is_none_or(|id| shard.id == id)
                && filter
                    .kind
                    .is_none_or(|kind| StorageKind::from(shard.kind) == kind)
        });
        shards.sort_unstable_by_key(|shard| shard.id);
        let limit = limit as usize;
        let next_cursor = (shards.len() > limit).then(|| shards[limit - 1].id);
        shards.truncate(limit);
        let mut sources = vec![Source::new(
            "shard_registration",
            Some(now),
            SourceState::Fresh,
        )];
        if shards.is_empty() {
            return Ok(self.snapshot(Vec::new(), sources, None));
        }
        let samples = volume_samples(reports, now);
        let mut data = Vec::with_capacity(shards.len());
        for shard in shards {
            let role = DaemonRole::storage(shard.kind);
            let (volume, source) = volume_health(samples.get(&(shard.id, role)), now);
            data.push(ShardHealth {
                shard_id: shard.id,
                role,
                is_default: shard.is_default,
                volume,
                source,
            });
        }
        let state = combined_state(data.iter().map(|volume| volume.source.state));
        let observed_at = data
            .iter()
            .filter_map(|volume| volume.source.observed_at)
            .max();
        sources.push(Source::new("storage_volume", observed_at, state));
        Ok(self.snapshot(data, sources, next_cursor))
    }
}

fn unix_time(seconds: u64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(i64::try_from(seconds).ok()?).ok()
}

fn heartbeat_group(daemon: &DaemonStatus, now: OffsetDateTime) -> HeartbeatGroup {
    let running = daemon
        .instances
        .iter()
        .filter(|instance| instance.state == DaemonState::Running)
        .count();
    let observed_at = unix_time(daemon.last_seen);
    HeartbeatGroup {
        arch: daemon.arch.clone(),
        running,
        booting: daemon.instances.len() - running,
        heartbeat_age_seconds: observed_at
            .filter(|&when| when <= now)
            .and_then(|when| u64::try_from((now - when).whole_seconds()).ok()),
        source: Source::new(
            "daemon_heartbeat",
            observed_at,
            if daemon.instances.is_empty() {
                SourceState::Stale
            } else {
                SourceState::Fresh
            },
        ),
    }
}

fn daemon_health(
    daemons: Option<&[DaemonStatus]>,
    probes: &[RoleProbe<'_>],
    role_filter: Option<DaemonRole>,
    now: OffsetDateTime,
) -> (Vec<DaemonHealth>, Vec<Source>) {
    let mut roles = Vec::with_capacity(if role_filter.is_some() {
        1
    } else {
        DaemonRole::ALL.len()
    });
    let mut heartbeat_at = None;
    let mut probe_at = None;
    let mut failed = false;
    let mut any_configured = false;
    for role in DaemonRole::ALL
        .into_iter()
        .filter(|role| role_filter.is_none_or(|requested| requested == *role))
    {
        let heartbeats: Vec<_> = daemons
            .iter()
            .flat_map(|daemons| daemons.iter())
            .filter(|daemon| daemon.kind == role.heartbeat_kind())
            .map(|daemon| heartbeat_group(daemon, now))
            .collect();
        let mut counts = ProbeCounts::default();
        let mut configured = false;
        let mut versions = Vec::new();
        let mut versions_truncated = false;
        for probe in probes.iter().filter(|probe| probe.role == role) {
            configured = true;
            any_configured = true;
            match probe.state {
                ProbeState::Healthy => counts.healthy += 1,
                ProbeState::Degraded => counts.degraded += 1,
                ProbeState::Unavailable => {
                    counts.unavailable += 1;
                    failed = true;
                    continue;
                }
            }
            probe_at = probe_at.max(probe.observed_at);
            if let Some(version) = probe.version.and_then(release_core)
                && let Err(index) = versions.binary_search(&version)
            {
                if versions.len() == MAX_REPORTED_VERSIONS {
                    versions_truncated = true;
                    if index == MAX_REPORTED_VERSIONS {
                        continue;
                    }
                    versions.pop();
                }
                versions.insert(index, version);
            }
        }
        for group in &heartbeats {
            heartbeat_at = heartbeat_at.max(group.source.observed_at);
        }
        roles.push(DaemonHealth {
            role,
            heartbeats: (!heartbeats.is_empty()).then_some(heartbeats),
            status_probes: configured.then_some(counts),
            versions: versions.into_iter().map(str::to_owned).collect(),
            versions_truncated,
        });
    }
    let heartbeat_state = if daemons.is_none() {
        SourceState::Unavailable
    } else if roles
        .iter()
        .filter_map(|role| role.heartbeats.as_deref())
        .flatten()
        .any(|group| group.source.state == SourceState::Stale)
    {
        SourceState::Stale
    } else {
        SourceState::Fresh
    };
    let probe_state = if !any_configured || failed {
        SourceState::Unavailable
    } else {
        SourceState::Fresh
    };
    let sources = vec![
        Source::new("daemon_heartbeat", heartbeat_at, heartbeat_state),
        Source::new("internal_status", probe_at, probe_state),
    ];
    (roles, sources)
}

fn release_core(version: &str) -> Option<&str> {
    if version.len() > MAX_VERSION_BYTES {
        return None;
    }
    let (release, build) = version
        .split_once('+')
        .map_or((version, None), |(v, b)| (v, Some(b)));
    let (core, prerelease) = release
        .split_once('-')
        .map_or((release, None), |(v, p)| (v, Some(p)));
    let mut numbers = core.split('.');
    for _ in 0..3 {
        let number = numbers.next()?;
        if !canonical_number(number) || number.parse::<u64>().is_err() {
            return None;
        }
    }
    (numbers.next().is_none()
        && build.is_none_or(|suffix| valid_version_suffix(suffix, false))
        && prerelease.is_none_or(|suffix| valid_version_suffix(suffix, true)))
    .then_some(core)
}

fn canonical_number(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value.len() == 1 || !value.starts_with('0'))
}

fn valid_version_suffix(suffix: &str, prerelease: bool) -> bool {
    suffix.split('.').all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && (!prerelease
                || !part.bytes().all(|byte| byte.is_ascii_digit())
                || canonical_number(part))
    })
}

fn volume_samples(
    reports: &[StorageVolume],
    now: OffsetDateTime,
) -> BTreeMap<(i64, DaemonRole), (OffsetDateTime, &StorageVolume)> {
    let mut samples = BTreeMap::new();
    for report in reports {
        let Some(observed_at) = unix_time(report.observed_at_unix_seconds) else {
            continue;
        };
        if observed_at > now {
            continue;
        }
        let sample = samples
            .entry((report.shard_id, report.role))
            .or_insert((observed_at, report));
        if observed_at > sample.0 {
            *sample = (observed_at, report);
        }
    }
    samples
}

fn volume_health(
    report: Option<&(OffsetDateTime, &StorageVolume)>,
    now: OffsetDateTime,
) -> (Option<VolumeCapacity>, Source) {
    use std::cmp::Ordering;

    let Some(&(observed_at, report)) = report else {
        return (
            None,
            Source::new("storage_volume", None, SourceState::Unavailable),
        );
    };
    if now - observed_at > MAX_VOLUME_SAMPLE_AGE {
        return (
            None,
            Source::new("storage_volume", Some(observed_at), SourceState::Stale),
        );
    }
    let pressure = match report.available_bytes.cmp(&report.reserve_bytes) {
        Ordering::Less => StoragePressure::BelowReserve,
        Ordering::Equal => StoragePressure::AtReserve,
        Ordering::Greater => StoragePressure::AboveReserve,
    };
    (
        Some(VolumeCapacity {
            available_bytes: report.available_bytes,
            reserve_bytes: report.reserve_bytes,
            pressure,
        }),
        Source::new("storage_volume", Some(observed_at), SourceState::Fresh),
    )
}

fn combined_state(states: impl Iterator<Item = SourceState>) -> SourceState {
    let mut state = None;
    for next in states {
        state = Some(match (state, next) {
            (_, SourceState::Unavailable) => return SourceState::Unavailable,
            (Some(SourceState::Stale), _) | (_, SourceState::Stale) => SourceState::Stale,
            (_, SourceState::Fresh) => SourceState::Fresh,
        });
    }
    state.unwrap_or(SourceState::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_pressure_includes_equality_and_does_not_overflow() {
        let now = OffsetDateTime::UNIX_EPOCH;
        for (available_bytes, reserve_bytes, expected) in [
            (0, u64::MAX, StoragePressure::BelowReserve),
            (u64::MAX, u64::MAX, StoragePressure::AtReserve),
            (u64::MAX, 0, StoragePressure::AboveReserve),
        ] {
            let report = StorageVolume {
                shard_id: 13,
                role: DaemonRole::Srcstore,
                observed_at_unix_seconds: 0,
                available_bytes,
                reserve_bytes,
            };
            let (volume, source) = volume_health(Some(&(now, &report)), now);
            assert_eq!(volume.unwrap().pressure, expected);
            assert_eq!(source.state, SourceState::Fresh);
        }
    }

    #[test]
    fn wrong_role_future_samples_and_stale_samples_do_not_become_capacity() {
        let now = OffsetDateTime::from_unix_timestamp(60).unwrap();
        let stale = StorageVolume {
            shard_id: 9,
            role: DaemonRole::Srcstore,
            available_bytes: 0,
            reserve_bytes: 10,
            observed_at_unix_seconds: 1,
        };
        let reports = [
            stale,
            StorageVolume {
                observed_at_unix_seconds: 61,
                ..stale
            },
            StorageVolume {
                role: DaemonRole::Repostore,
                observed_at_unix_seconds: 60,
                ..stale
            },
        ];
        let samples = volume_samples(&reports, now);
        let (volume, source) = volume_health(samples.get(&(9, DaemonRole::Srcstore)), now);
        assert!(volume.is_none());
        assert_eq!(source.state, SourceState::Stale);
        let (volume, source) = volume_health(samples.get(&(8, DaemonRole::Repostore)), now);
        assert!(volume.is_none());
        assert_eq!(source.state, SourceState::Unavailable);
    }

    #[test]
    fn missing_heartbeats_and_failed_probes_do_not_hide_independent_readiness() {
        let (roles, sources) = daemon_health(
            None,
            &[
                RoleProbe {
                    role: DaemonRole::Srcstore,
                    state: ProbeState::Degraded,
                    observed_at: Some(OffsetDateTime::UNIX_EPOCH),
                    version: None,
                },
                RoleProbe {
                    role: DaemonRole::Srcstore,
                    state: ProbeState::Unavailable,
                    observed_at: None,
                    version: None,
                },
            ],
            None,
            OffsetDateTime::UNIX_EPOCH,
        );
        let srcstore = &roles[0];
        assert_eq!(srcstore.role, DaemonRole::Srcstore);
        assert!(srcstore.heartbeats.is_none());
        assert_eq!(
            srcstore.status_probes,
            Some(ProbeCounts {
                healthy: 0,
                degraded: 1,
                unavailable: 1
            })
        );
        assert_eq!(sources[0].state, SourceState::Unavailable);
        assert_eq!(sources[1].state, SourceState::Unavailable);
        assert_eq!(sources[1].observed_at, Some(OffsetDateTime::UNIX_EPOCH));
    }

    #[test]
    fn daemon_filter_and_release_projection_exclude_unattributed_or_unsafe_versions() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let probe = RoleProbe {
            role: DaemonRole::Scheduler,
            state: ProbeState::Healthy,
            observed_at: Some(now),
            version: Some("1.2.3-rc.1+private-host"),
        };
        let probes = [
            probe,
            RoleProbe {
                state: ProbeState::Degraded,
                version: Some("1.2.3"),
                ..probe
            },
            RoleProbe {
                version: Some("2.0.0+http://private-host"),
                ..probe
            },
            RoleProbe {
                version: Some("2.0.0-01"),
                ..probe
            },
            RoleProbe {
                version: Some("2.0.0"),
                state: ProbeState::Unavailable,
                ..probe
            },
            RoleProbe {
                version: Some("3.0.0"),
                role: DaemonRole::Signer,
                ..probe
            },
        ];
        let (roles, _) = daemon_health(None, &probes, Some(DaemonRole::Scheduler), now);
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].versions, ["1.2.3"]);
        assert!(!roles[0].versions_truncated);
    }

    #[test]
    fn rolling_versions_are_bounded_and_truncation_is_explicit() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let versions = [
            "1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8",
        ];
        let probes = versions.map(|version| RoleProbe {
            role: DaemonRole::Scheduler,
            state: ProbeState::Healthy,
            observed_at: Some(now),
            version: Some(version),
        });
        let (roles, _) = daemon_health(None, &probes, Some(DaemonRole::Scheduler), now);
        assert_eq!(roles[0].versions, versions[..8]);
        assert!(roles[0].versions_truncated);
    }

    #[test]
    fn heartbeat_age_is_not_zero_filled_for_future_or_invalid_observations() {
        let now = OffsetDateTime::from_unix_timestamp(60).unwrap();
        let mut status = DaemonStatus {
            kind: DaemonKind::Scheduler,
            arch: Some("x86_64".parse().unwrap()),
            last_seen: 54,
            instances: Vec::new(),
        };
        assert_eq!(heartbeat_group(&status, now).heartbeat_age_seconds, Some(6));
        status.last_seen = 61;
        assert_eq!(heartbeat_group(&status, now).heartbeat_age_seconds, None);
        status.last_seen = u64::MAX;
        assert_eq!(heartbeat_group(&status, now).heartbeat_age_seconds, None);
    }
}
