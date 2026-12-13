//! Daemon heartbeats used for status display, not leadership or fencing.

use std::collections::{BTreeMap, HashMap};

use ::redis::ErrorKind;
use obsr_model::types::Arch;
use serde::{Deserialize, Serialize};

use super::RedisResult;

// Lua errors do not roll back writes. Check expiration permissions before
// changing any keys and expire each key as soon as it has been populated.
pub(super) const SET_HEARTBEAT: &str = r"
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local live, docs, registry = KEYS[1], KEYS[2], KEYS[3]
local member, json, role, ttl, retention = ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5]
for _, key in ipairs(KEYS) do
    if not redis.acl_check_cmd('PEXPIRE', key, retention) then
        return redis.error_reply('NOPERM daemon heartbeat requires PEXPIRE')
    end
end
local timestamp = string.format('%.0f', now)
for _, expired in ipairs(redis.call('ZRANGEBYSCORE', live, '-inf', timestamp)) do
    redis.call('HDEL', docs, expired)
    redis.call('ZREM', live, expired)
end
redis.call('ZADD', live, string.format('%.0f', now + ttl), member)
redis.call('PEXPIRE', live, retention)
redis.call('HSET', docs, member, json)
redis.call('PEXPIRE', docs, retention)
redis.call('ZADD', registry, timestamp, role)
redis.call('PEXPIRE', registry, retention)
redis.call('ZREMRANGEBYSCORE', registry, '-inf', string.format('(%.0f', now - retention))
return redis.status_reply('OK')
";

/// A daemon type, ordered as in the daemon status response.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonKind {
    /// Source server.
    Srcserver,
    /// Service dispatcher.
    Servicedispatch,
    /// Source service runner.
    Service,
    /// Scheduler for a specific architecture.
    Scheduler,
    /// Repository server.
    Repserver,
    /// Build job dispatcher.
    Dispatcher,
    /// Repository publisher.
    Publisher,
    /// Artifact signer.
    Signer,
}

impl DaemonKind {
    /// Returns the daemon type spelling used in status responses and Valkey.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Srcserver => "srcserver",
            Self::Servicedispatch => "servicedispatch",
            Self::Service => "service",
            Self::Scheduler => "scheduler",
            Self::Repserver => "repserver",
            Self::Dispatcher => "dispatcher",
            Self::Publisher => "publisher",
            Self::Signer => "signer",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        use serde::de::value::{Error, StrDeserializer};
        Self::deserialize(StrDeserializer::<Error>::new(name)).ok()
    }
}

/// State reported by a live daemon. Death is inferred by readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DaemonState {
    /// The daemon is running.
    Running,
    /// The daemon is still starting.
    Booting,
}

/// The status document for a single daemon instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DaemonHeartbeat {
    /// Daemon type.
    pub kind: DaemonKind,
    /// Architecture, present if and only if this is a scheduler.
    pub arch: Option<Arch>,
    /// Nonempty instance identifier, typically the pod name.
    pub instance: String,
    /// Process start time, in Unix seconds.
    pub started_at: u64,
    /// Current state reported by the process.
    pub state: DaemonState,
    /// Statistics reported only by scheduler leaders.
    pub scheduler: Option<SchedulerStats>,
}

impl DaemonHeartbeat {
    pub(super) fn validate_identity(&self) -> RedisResult<()> {
        if self.instance.is_empty() {
            return Err((ErrorKind::Client, "daemon instance must be nonempty").into());
        }
        if (self.kind == DaemonKind::Scheduler) != self.arch.is_some() {
            return Err((
                ErrorKind::Client,
                "daemon architecture is required for schedulers and forbidden otherwise",
            )
                .into());
        }
        Ok(())
    }

    pub(super) fn validate(&self) -> RedisResult<()> {
        self.validate_identity()?;
        if let Some(stats) = &self.scheduler {
            if self.kind != DaemonKind::Scheduler {
                return Err((ErrorKind::Client, "daemon statistics require a scheduler").into());
            }
            if !stats.buildavg.is_finite() || stats.buildavg < 0.0 {
                return Err((
                    ErrorKind::Client,
                    "scheduler build average must be finite and nonnegative",
                )
                    .into());
            }
        }
        Ok(())
    }

    pub(super) fn member(&self) -> String {
        let kind = self.kind.as_str();
        let arch = self.arch.as_ref().map_or("", Arch::as_str);
        let instance = &self.instance;
        format!("{kind}:{arch}:{instance}")
    }

    pub(super) fn registry_member(&self) -> String {
        let kind = self.kind.as_str();
        match &self.arch {
            Some(arch) => format!("{kind}:{arch}"),
            None => kind.to_owned(),
        }
    }
}

/// Queue statistics published by a scheduler leader.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchedulerStats {
    /// Leadership epoch associated with this report.
    pub epoch: i64,
    /// Number of high-priority events.
    pub high: u64,
    /// Number of medium-priority events.
    pub med: u64,
    /// Number of low-priority events.
    pub low: u64,
    /// Number of events queued for the next pass.
    pub next: u64,
    /// Number of packages not ready to build.
    pub notready: u64,
    /// Finite, nonnegative build average.
    pub buildavg: f64,
}

/// Snapshot entry for a daemon type and, for schedulers, a specific architecture.
#[derive(Debug, Clone, PartialEq)]
pub struct DaemonStatus {
    /// Daemon type.
    pub kind: DaemonKind,
    /// Architecture, present only for schedulers.
    pub arch: Option<Arch>,
    /// Last observation according to Valkey, in Unix seconds.
    ///
    /// Uses the registry timestamp, or the snapshot time if only a live instance was found.
    pub last_seen: u64,
    /// Live instances sorted by instance name; empty if this daemon is dead.
    pub instances: Vec<DaemonHeartbeat>,
}

pub(super) fn group_snapshot(
    time: (u64, u64),
    live: Vec<(String, u64)>,
    registry: Vec<(String, u64)>,
    docs: HashMap<String, Vec<u8>>,
    retention_ms: u64,
) -> Vec<DaemonStatus> {
    let (seconds, micros) = time;
    let now_ms = seconds * 1_000 + micros / 1_000;
    let oldest_ms = now_ms.saturating_sub(retention_ms);

    // Borrow the architecture spelling from the member, so looking up a group
    // doesn't allocate an architecture for every instance.
    let mut statuses = BTreeMap::new();
    for (member, last_seen_ms) in &registry {
        if *last_seen_ms < oldest_ms {
            continue;
        }
        let (kind_name, arch_name) = member
            .split_once(':')
            .map_or((member.as_str(), None), |(kind, arch)| (kind, Some(arch)));
        let Some(kind) = DaemonKind::from_name(kind_name) else {
            tracing::warn!(%member, "unknown daemon registry kind");
            continue;
        };
        let arch = match (kind, arch_name) {
            (DaemonKind::Scheduler, Some(name)) => name.parse::<Arch>().ok().map(Some),
            (DaemonKind::Scheduler, None) | (_, Some(_)) => None,
            (_, None) => Some(None),
        };
        let Some(arch) = arch else {
            tracing::warn!(%member, "invalid daemon registry architecture");
            continue;
        };
        statuses.insert(
            (kind, arch_name),
            DaemonStatus {
                kind,
                arch,
                last_seen: last_seen_ms / 1_000,
                instances: Vec::new(),
            },
        );
    }

    for (member, deadline_ms) in &live {
        if *deadline_ms <= now_ms {
            continue;
        }
        let Some(doc) = docs.get(member) else {
            tracing::warn!(%member, "missing live daemon heartbeat document");
            continue;
        };
        let heartbeat: DaemonHeartbeat = match serde_json::from_slice(doc) {
            Ok(heartbeat) => heartbeat,
            Err(error) => {
                tracing::warn!(%member, %error, "invalid daemon heartbeat document");
                continue;
            }
        };
        if let Err(error) = heartbeat.validate() {
            tracing::warn!(%member, %error, "invalid daemon heartbeat document");
            continue;
        }

        // The instance is the entire suffix; it need not be free of colons.
        let mut fields = member.splitn(3, ':');
        let (kind_name, arch_name, instance) = (fields.next(), fields.next(), fields.next());
        if kind_name != Some(heartbeat.kind.as_str())
            || arch_name != Some(heartbeat.arch.as_ref().map_or("", Arch::as_str))
            || instance != Some(heartbeat.instance.as_str())
        {
            tracing::warn!(%member, "daemon heartbeat identity does not match its live member");
            continue;
        }

        statuses
            .entry((heartbeat.kind, arch_name.filter(|name| !name.is_empty())))
            .or_insert_with(|| DaemonStatus {
                kind: heartbeat.kind,
                arch: heartbeat.arch.clone(),
                last_seen: seconds,
                instances: Vec::new(),
            })
            .instances
            .push(heartbeat);
    }

    statuses
        .into_values()
        .map(|mut status| {
            status
                .instances
                .sort_unstable_by(|left, right| left.instance.cmp(&right.instance));
            status
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn heartbeat(kind: DaemonKind, arch: Option<&str>, instance: &str) -> DaemonHeartbeat {
        DaemonHeartbeat {
            kind,
            arch: arch.map(|name| name.parse().expect("valid fixture architecture")),
            instance: instance.to_owned(),
            started_at: 42,
            state: DaemonState::Running,
            scheduler: None,
        }
    }

    fn stats(buildavg: f64) -> SchedulerStats {
        SchedulerStats {
            epoch: 2,
            high: 3,
            med: 5,
            low: 7,
            next: 11,
            notready: 13,
            buildavg,
        }
    }

    fn document(hb: &DaemonHeartbeat) -> Vec<u8> {
        serde_json::to_vec(hb).expect("serialize heartbeat fixture")
    }

    #[test]
    fn heartbeat_validation_enforces_kind_shape_and_build_average() {
        use DaemonKind::{Publisher, Scheduler};

        let mut leader = heartbeat(Scheduler, Some("x86_64"), "leader");
        leader.state = DaemonState::Booting;
        leader.scheduler = Some(stats(0.0));
        leader.validate().expect("valid scheduler leader");

        let mut non_scheduler_with_stats = heartbeat(Publisher, None, "publisher");
        non_scheduler_with_stats.scheduler = Some(stats(1.0));
        let mut invalid = vec![
            heartbeat(Publisher, None, ""),
            heartbeat(Scheduler, None, "scheduler"),
            heartbeat(Publisher, Some("x86_64"), "publisher"),
            non_scheduler_with_stats,
        ];
        for buildavg in [-0.25, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            leader.scheduler = Some(stats(buildavg));
            leader
                .validate_identity()
                .expect("stats do not affect removal");
            invalid.push(leader.clone());
        }
        for hb in invalid {
            let error = hb.validate().expect_err("invalid daemon heartbeat");
            assert_eq!(error.kind(), ErrorKind::Client, "{hb:?}");
        }
    }

    #[test]
    fn snapshot_groups_retained_and_live_daemons_in_response_order() {
        use DaemonKind::{
            Dispatcher, Publisher, Repserver, Scheduler, Service, Servicedispatch, Signer,
            Srcserver,
        };

        let leader = DaemonHeartbeat {
            scheduler: Some(stats(1.25)),
            ..heartbeat(Scheduler, Some("x86_64"), "a:leader")
        };
        let standby = heartbeat(Scheduler, Some("x86_64"), "z-standby");
        let expired = heartbeat(Scheduler, Some("x86_64"), "expired");
        let live = vec![
            (standby.member(), 10_900),
            (expired.member(), 10_250),
            (leader.member(), 10_251),
        ];
        let docs = HashMap::from([
            (leader.member(), document(&leader)),
            (expired.member(), document(&expired)),
            (standby.member(), document(&standby)),
        ]);
        let registry = [
            ("scheduler:ppc64le", 7_499),
            ("publisher", 7_500),
            ("dispatcher", 8_000),
            ("repserver", 8_000),
            ("scheduler:aarch64", 8_000),
            ("service", 8_000),
            ("servicedispatch", 8_000),
            ("srcserver", 8_000),
            ("scheduler:x86_64", 9_000),
            ("signer", 8_000),
        ]
        .into_iter()
        .map(|(name, score)| (name.to_owned(), score))
        .collect();
        let result = group_snapshot((10, 250_999), live, registry, docs, 2_750);
        let identities: Vec<_> = result
            .iter()
            .map(|status| (status.kind, status.arch.as_ref().map(Arch::as_str)))
            .collect();
        assert_eq!(
            identities,
            [
                (Srcserver, None),
                (Servicedispatch, None),
                (Service, None),
                (Scheduler, Some("aarch64")),
                (Scheduler, Some("x86_64")),
                (Repserver, None),
                (Dispatcher, None),
                (Publisher, None),
                (Signer, None),
            ]
        );
        assert_eq!(result[4].instances, [leader, standby]);
        assert_eq!(result[4].last_seen, 9);
        assert!(result[3].instances.is_empty());
        assert_eq!(result[7].last_seen, 7);
    }

    #[test]
    fn snapshot_skips_corrupt_entries_without_losing_valid_live_only_groups() {
        let signer = heartbeat(DaemonKind::Signer, None, "signer");
        let scheduler = heartbeat(DaemonKind::Scheduler, Some("x86_64"), "scheduler");
        let mismatched_kind = heartbeat(DaemonKind::Publisher, None, "repo");
        let empty_instance = heartbeat(DaemonKind::Service, None, "");
        let live = [
            "srcserver::broken",
            "future::future",
            "repserver::repo",
            "scheduler:aarch64:scheduler",
            "scheduler:x86_64:other-instance",
            "dispatcher::missing",
            "service::",
            "signer::signer",
        ]
        .into_iter()
        .map(|name| (name.to_owned(), 13_000))
        .collect();
        let docs = HashMap::from([
            ("srcserver::broken".to_owned(), b"{garbage".to_vec()),
            (
                "future::future".to_owned(),
                br#"{"kind":"future","arch":null,"instance":"future","started_at":1,"state":"running","scheduler":null}"#
                    .to_vec(),
            ),
            ("repserver::repo".to_owned(), document(&mismatched_kind)),
            ("scheduler:aarch64:scheduler".to_owned(), document(&scheduler)),
            ("scheduler:x86_64:other-instance".to_owned(), document(&scheduler)),
            ("service::".to_owned(), document(&empty_instance)),
            (mismatched_kind.member(), document(&mismatched_kind)),
            (
                "signer::signer".to_owned(),
                br#"{"kind":"signer","arch":null,"instance":"signer","started_at":42,"state":"running","scheduler":null,"future_field":true}"#
                    .to_vec(),
            ),
        ]);
        let registry = [
            "future",
            "scheduler",
            "scheduler:",
            "scheduler:aarch64:extra",
            "publisher:",
            "repserver:x86_64",
            "service",
        ]
        .into_iter()
        .map(|name| (name.to_owned(), 11_000))
        .collect();

        assert_eq!(
            group_snapshot((12, 0), live, registry, docs, 4_000),
            [
                DaemonStatus {
                    kind: DaemonKind::Service,
                    arch: None,
                    last_seen: 11,
                    instances: Vec::new(),
                },
                DaemonStatus {
                    kind: DaemonKind::Signer,
                    arch: None,
                    last_seen: 12,
                    instances: vec![signer],
                },
            ]
        );
    }
}
