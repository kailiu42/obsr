//! Strict projection of the internal diagnostics response before it reaches a tool caller.

use std::fmt::{self, Write as _};
use std::marker::PhantomData;

use serde::{Deserialize, Deserializer, de};
use serde_json::Value;
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

use wire::*;

pub(crate) mod dev;

const PAGE: usize = 100;
const IDENTIFIER_BYTES: usize = 200;

pub(crate) fn summary(action: &str, data: &Value) -> Option<String> {
    match action {
        "scheduler_queues" => render(data, |out, _, queue: Option<Object<SchedulerQueue>>| {
            let Some(Object(queue)) = queue else {
                return out.write_str("调度队列无法判断");
            };
            write!(
                out,
                "调度队列（epoch {}）：高 {}、中 {}、低 {}、下一轮 {}、未就绪 {}",
                queue.epoch, queue.high, queue.med, queue.low, queue.next, queue.notready
            )?;
            oldest_wait(out, queue.oldest_wait_seconds)
        }),
        "scheduler_explain" => render(data, explain),
        "dispatcher_queue" => render(data, |out, _, Object(queue): Object<DispatcherQueue>| {
            write!(
                out,
                "分发队列：{} 个等待，本页 {} 个任务",
                queue.waiting,
                queue.jobs.0.len()
            )?;
            oldest_wait(out, queue.oldest_wait_seconds)
        }),
        "workers" => render(data, |out, _, workers: List<Object<Worker>, PAGE>| {
            let (mut online, mut offline, mut unknown) = (0, 0, 0);
            for Object(worker) in &workers.0 {
                match worker.reachability {
                    Reachability::Online => online += 1,
                    Reachability::Offline => offline += 1,
                    Reachability::Unknown => unknown += 1,
                }
            }
            write!(
                out,
                "Worker 本页：在线 {online}、离线 {offline}、未知 {unknown}"
            )
        }),
        "daemons" => render(data, |out, _, daemons: List<Object<Daemon>, 6>| {
            let observed = daemons
                .0
                .iter()
                .filter(|Object(daemon)| {
                    daemon.heartbeats.is_some() || daemon.status_probes.is_some()
                })
                .count();
            write!(out, "服务角色：{} 个，{observed} 个有观测", daemons.0.len())
        }),
        "storage" => render(data, |out, _, shards: List<Object<Shard>, PAGE>| {
            let sampled = shards
                .0
                .iter()
                .filter(|Object(shard)| shard.volume.is_some())
                .count();
            write!(
                out,
                "存储分片本页：{} 个，{sampled} 个有容量观测",
                shards.0.len()
            )
        }),
        "failures" => render(data, |out, _, Object(log): Object<Failures>| {
            write!(
                out,
                "失败日志：{}，扫描字节 {}..{}，{} 个标记",
                log.state.label(),
                log.offset,
                log.scanned_to,
                log.markers.0.len()
            )
        }),
        "metrics" => render(data, |out, _, Object(metric): Object<Metric>| {
            write!(
                out,
                "指标 {}（{}）：",
                metric.component.label(),
                metric.window.label()
            )?;
            match metric.value {
                Some(value) => write!(out, "{value} {}", metric.unit.label()),
                None => out.write_str("不可用"),
            }
        }),
        _ => None,
    }
}

fn render<'a, T: Deserialize<'a>>(
    data: &'a Value,
    detail: impl FnOnce(&mut String, &[Object<Source>], T) -> fmt::Result,
) -> Option<String> {
    let Object(snapshot) = Object::<Snapshot<T>>::deserialize(data).ok()?;
    let mut out = summary_prefix(snapshot.as_of)?;
    detail(&mut out, &snapshot.sources.0, snapshot.result).ok()?;
    if snapshot.partial {
        append_partial(&mut out);
    }
    for Object(source) in snapshot.sources.0 {
        let status = match source.state {
            SourceState::Fresh => continue,
            SourceState::Stale => "陈旧",
            SourceState::Unavailable => "不可用",
        };
        write!(out, "；{}：{status}", source.name.label()).ok()?;
    }
    Some(out)
}

fn summary_prefix(timestamp: UtcTimestamp) -> Option<String> {
    let beijing = timestamp
        .0
        .checked_to_offset(UtcOffset::from_hms(8, 0, 0).ok()?)?;
    Some(format!(
        "[北京时间 {} {:02}:{:02}:{:02}] ",
        beijing.date(),
        beijing.hour(),
        beijing.minute(),
        beijing.second()
    ))
}

fn append_partial(out: &mut String) {
    out.push_str("；部分数据（partial）");
}

fn explain(
    out: &mut String,
    sources: &[Object<Source>],
    Object(explanation): Object<Explain>,
) -> fmt::Result {
    if !sources.iter().any(|Object(source)| {
        source.name == SourceName::SchedulerDecision && source.state == SourceState::Fresh
    }) || explanation.result_code.is_none()
    {
        return write!(out, "修订 {} 的调度结果无法判断", explanation.rev);
    }
    write!(
        out,
        "修订 {} 的调度证据：{} 条原因{}",
        explanation.rev,
        explanation.reasons.0.len(),
        if explanation.truncated {
            "（已截断）"
        } else {
            ""
        }
    )
}

fn oldest_wait(out: &mut String, seconds: Option<impl fmt::Display>) -> fmt::Result {
    if let Some(seconds) = seconds {
        write!(out, "，最久等待 {seconds} 秒")?;
    }
    Ok(())
}

// Serde can otherwise read a JSON array as a struct's positional fields.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Map<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Map<T> {
            type Value = Object<T>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                out.write_str("a diagnostics object")
            }

            fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(Map(PhantomData))
    }
}

struct List<T, const MAX: usize>(Vec<T>);

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for List<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Seq<T, const MAX: usize>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>, const MAX: usize> de::Visitor<'de> for Seq<T, MAX> {
            type Value = List<T, MAX>;

            fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(out, "at most {MAX} diagnostics entries")
            }

            fn visit_seq<S: de::SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let size = seq.size_hint().unwrap_or(0);
                if size > MAX {
                    return Err(de::Error::invalid_length(size, &self));
                }
                let mut values = Vec::with_capacity(size);
                while values.len() < MAX {
                    let Some(value) = seq.next_element()? else {
                        return Ok(List(values));
                    };
                    values.push(value);
                }
                if seq.next_element::<de::IgnoredAny>()?.is_some() {
                    return Err(de::Error::invalid_length(MAX + 1, &self));
                }
                Ok(List(values))
            }
        }

        deserializer.deserialize_seq(Seq(PhantomData))
    }
}

struct Text<const MAX: usize>;

impl<'de, const MAX: usize> Deserialize<'de> for Text<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <&str>::deserialize(deserializer)?;
        if value.len() > MAX || value.chars().any(char::is_control) {
            return Err(de::Error::custom("invalid diagnostics text"));
        }
        Ok(Self)
    }
}

struct Checksum<const HEX: usize>;

impl<'de, const HEX: usize> Deserialize<'de> for Checksum<HEX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <&str>::deserialize(deserializer)?;
        if !(value.len() == HEX || (HEX == 40 && value.len() == 32))
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(de::Error::custom("invalid diagnostics checksum"));
        }
        Ok(Self)
    }
}

struct Alias<const WORKER: bool>;
type WorkerAlias = Alias<true>;
type PoolAlias = Alias<false>;

impl<'de, const WORKER: bool> Deserialize<'de> for Alias<WORKER> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <&str>::deserialize(deserializer)?;
        let prefix = if WORKER { "worker-" } else { "pool-" };
        if !value.strip_prefix(prefix).is_some_and(|alias| {
            alias.len() == 43
                && alias
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        }) {
            return Err(de::Error::custom("invalid diagnostics alias"));
        }
        Ok(Self)
    }
}

struct UtcTimestamp(OffsetDateTime);

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <&str>::deserialize(deserializer)?;
        if value.len() > 35 || !(value.ends_with('Z') || value.ends_with("+00:00")) {
            return Err(de::Error::custom("expected a UTC RFC3339 timestamp"));
        }
        OffsetDateTime::parse(value, &Rfc3339)
            .map(Self)
            .map_err(de::Error::custom)
    }
}

struct DependencyText<const MAX: usize>;

impl<'de, const MAX: usize> Deserialize<'de> for DependencyText<MAX> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = <&str>::deserialize(deserializer)?;
        // API-generated aliases already fit the same RFC-0007 grammar and bounds.
        if value.is_empty()
            || value.len() > MAX
            || value.contains("//")
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b" ._+-~^:/(),<>=!*".contains(&byte))
        {
            return Err(de::Error::custom("invalid diagnostics dependency text"));
        }
        Ok(Self)
    }
}

// Mirrors the backend's v1 Serialize types, with the API's alias and reason redactions.
// Option-valued fields are present on the wire: explicit null is not an absent field.
#[expect(
    dead_code,
    reason = "some wire fields are validated without appearing in the summary"
)]
mod wire {
    use super::*;

    macro_rules! labels {
        ($name:ident { $($variant:ident: $label:literal),+ $(,)? }) => {
            #[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
            pub(super) enum $name {
                $(#[serde(rename = $label)] $variant),+
            }

            impl $name {
                pub(super) fn label(self) -> &'static str {
                    match self {
                        $(Self::$variant => $label),+
                    }
                }
            }
        };
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
    pub(super) struct Snapshot<T> {
        pub(super) as_of: UtcTimestamp,
        pub(super) sources: List<Object<Source>, 4>,
        pub(super) partial: bool,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) result: T,
    }

    labels!(SourceName {
        SchedulerHeartbeat: "scheduler_heartbeat",
        SchedulerQueueAge: "scheduler_queue_age",
        SchedulerDecision: "scheduler_decision",
        CurrentBuildinfo: "current_buildinfo",
        DispatcherQueue: "dispatcher_queue",
        WorkerRegistry: "worker_registry",
        WorkerGrants: "worker_grants",
        WorkerHeartbeats: "worker_heartbeats",
        DaemonHeartbeat: "daemon_heartbeat",
        InternalStatus: "internal_status",
        ShardRegistration: "shard_registration",
        StorageVolume: "storage_volume",
        Postgresql: "postgresql",
        Valkey: "valkey",
        Repostore: "repostore",
        Prometheus: "prometheus",
    });

    #[derive(Deserialize, PartialEq, Eq)]
    #[serde(rename_all = "snake_case")]
    pub(super) enum SourceState {
        Fresh,
        Stale,
        Unavailable,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Source {
        pub(super) name: SourceName,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        observed_at: Option<UtcTimestamp>,
        pub(super) state: SourceState,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct SchedulerQueue {
        pub(super) epoch: i64,
        pub(super) high: u64,
        pub(super) med: u64,
        pub(super) low: u64,
        pub(super) next: u64,
        pub(super) notready: u64,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) oldest_wait_seconds: Option<u64>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Explain {
        pub(super) rev: u64,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        input_version: Option<Checksum<64>>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) result_code: Option<Text<IDENTIFIER_BYTES>>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        epoch: Option<i64>,
        pub(super) reasons: List<Object<Reason>, 64>,
        pub(super) truncated: bool,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        job: Option<Object<Job>>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        current_buildinfo: Option<Object<BuildInfo>>,
    }

    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub(super) enum Reason {
        BlockedBy {
            repository_id: i64,
            package: Text<IDENTIFIER_BYTES>,
        },
        MissingProvider {
            capability: DependencyText<200>,
            #[serde(deserialize_with = "Deserialize::deserialize")]
            constraint: Option<DependencyText<128>>,
        },
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BuildInfo {
        #[serde(deserialize_with = "Deserialize::deserialize")]
        srcmd5: Option<Checksum<40>>,
        dependency_count: usize,
        calculation_failed: bool,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Job {
        id: i64,
        attempt: u32,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct DispatcherQueue {
        pub(super) waiting: u64,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) oldest_wait_seconds: Option<i64>,
        pub(super) jobs: List<Object<DispatcherJob>, PAGE>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct DispatcherJob {
        job: Object<Job>,
        project: Text<IDENTIFIER_BYTES>,
        repository: Text<IDENTIFIER_BYTES>,
        arch: Text<IDENTIFIER_BYTES>,
        package: Text<IDENTIFIER_BYTES>,
        state: JobState,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pool: Option<PoolAlias>,
        ready_at: UtcTimestamp,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        last_wait_reason: Option<WaitReason>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        worker_id: Option<WorkerAlias>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        lease_expires_at: Option<UtcTimestamp>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum JobState {
        Scheduled,
        Dispatched,
        Building,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum WaitReason {
        NoWorker,
        Isolation,
        WorkerPool,
        Capabilities,
        Capacity,
        Combined,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Worker {
        worker_id: WorkerAlias,
        pool: PoolAlias,
        host_arch: Text<IDENTIFIER_BYTES>,
        build_arches: List<Text<IDENTIFIER_BYTES>, 256>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        disabled_at: Option<UtcTimestamp>,
        pub(super) reachability: Reachability,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        last_seen_at: Option<UtcTimestamp>,
        slots: u32,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        total_capacity: Option<Object<Capacity>>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        charged_capacity: Option<Object<Capacity>>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        available_capacity: Option<Object<Capacity>>,
        priced_jobs: u64,
        unpriced_jobs: u64,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub(super) enum Reachability {
        Online,
        Offline,
        Unknown,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Capacity {
        cpu_millis: u64,
        memory_bytes: u64,
        disk_bytes: u64,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Daemon {
        role: DaemonRole,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) heartbeats: Option<List<Object<HeartbeatGroup>, 256>>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) status_probes: Option<Object<ProbeCounts>>,
        versions: List<Text<128>, 8>,
        versions_truncated: bool,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum DaemonRole {
        Srcstore,
        Repostore,
        Scheduler,
        Dispatcher,
        Publisher,
        Signer,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct HeartbeatGroup {
        #[serde(deserialize_with = "Deserialize::deserialize")]
        arch: Option<Text<IDENTIFIER_BYTES>>,
        running: usize,
        booting: usize,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        heartbeat_age_seconds: Option<u64>,
        source: Object<Source>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct ProbeCounts {
        healthy: usize,
        degraded: usize,
        unavailable: usize,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Shard {
        shard_id: i64,
        role: StorageRole,
        is_default: bool,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) volume: Option<Object<Volume>>,
        source: Object<Source>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum StorageRole {
        Srcstore,
        Repostore,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Volume {
        available_bytes: u64,
        reserve_bytes: u64,
        pressure: Pressure,
    }

    #[derive(Deserialize)]
    enum Pressure {
        #[serde(rename = "above_reserve")]
        Above,
        #[serde(rename = "at_reserve")]
        At,
        #[serde(rename = "below_reserve")]
        Below,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Failures {
        #[serde(deserialize_with = "Deserialize::deserialize")]
        outcome: Option<Outcome>,
        pub(super) offset: u64,
        pub(super) scanned_to: u64,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        log_end: Option<u64>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        log_source: Option<LogSource>,
        pub(super) state: FailureState,
        pub(super) markers: List<Object<FailureMarker>, 64>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Outcome {
        Succeeded,
        Failed,
        Unchanged,
        Badhost,
        Genbuildreqs,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum LogSource {
        Valkey,
        Repostore,
    }

    labels!(FailureState {
        More: "more",
        LiveTail: "live_tail",
        Eof: "eof",
        Gap: "gap",
        Expired: "expired",
        Unavailable: "unavailable",
    });

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct FailureMarker {
        kind: FailureKind,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        stage: Option<ExitStage>,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        line_number: Option<u64>,
        offset: u64,
        end_offset: u64,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum FailureKind {
        RpmScriptExit,
        CompilerError,
        LinkerError,
        CommandFailed,
        OutOfMemory,
        NoSpace,
        Error,
    }

    #[derive(Deserialize)]
    enum ExitStage {
        #[serde(rename = "%prep")]
        Prep,
        #[serde(rename = "%generate_buildrequires")]
        GenerateBuildRequires,
        #[serde(rename = "%build")]
        Build,
        #[serde(rename = "%install")]
        Install,
        #[serde(rename = "%check")]
        Check,
        #[serde(rename = "%clean")]
        Clean,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(super) struct Metric {
        pub(super) component: MetricComponent,
        pub(super) window: MetricWindow,
        pub(super) unit: MetricUnit,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        pub(super) value: Option<f64>,
    }

    labels!(MetricComponent {
        Queue: "queue",
        Failure: "failure",
        Schedule: "schedule",
        Reject: "reject",
        MatchSkips: "match_skips",
        Redis: "redis",
        Space: "space",
        Requests: "requests",
    });
    labels!(MetricWindow {
        FiveMinutes: "5m",
        FifteenMinutes: "15m",
        OneHour: "1h",
    });
    labels!(MetricUnit {
        Count: "count",
        Seconds: "seconds",
        Bytes: "bytes"
    });
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const AS_OF: &str = "2026-12-31T16:31:42.123456789Z";

    fn data(result: Value) -> Value {
        json!({
            "as_of": AS_OF,
            "sources": [],
            "partial": false,
            "result": result,
        })
    }

    fn source(name: &str, state: &str) -> Value {
        json!({"name": name, "observed_at": null, "state": state})
    }

    fn scheduler_queue() -> Value {
        json!({
            "epoch": 12, "high": 1, "med": 2, "low": 3, "next": 4,
            "notready": 5, "oldest_wait_seconds": 30
        })
    }

    fn explanation() -> Value {
        json!({
            "rev": 4, "input_version": "a".repeat(64), "result_code": "blocked", "epoch": 12,
            "reasons": [
                {"kind": "blocked_by", "repository_id": 1, "package": "dep:flavor"},
                {"kind": "missing_provider", "capability": "absent", "constraint": ">= 2"}
            ],
            "truncated": false, "job": {"id": 39, "attempt": 0},
            "current_buildinfo": {"srcmd5": "a".repeat(40), "dependency_count": 3, "calculation_failed": false},
        })
    }

    fn dispatcher_job() -> Value {
        json!({
            "job": {"id": 39, "attempt": 0}, "project": "devel:example", "repository": "main",
            "arch": "x86_64", "package": "example", "state": "scheduled", "pool": null,
            "ready_at": AS_OF, "last_wait_reason": "capacity", "worker_id": null, "lease_expires_at": null
        })
    }

    fn worker() -> Value {
        json!({
            "worker_id": format!("worker-{}", "A".repeat(43)),
            "pool": format!("pool-{}", "A".repeat(43)),
            "host_arch": "x86_64", "build_arches": ["x86_64", "i586"], "disabled_at": null,
            "reachability": "unknown", "last_seen_at": AS_OF, "slots": 2,
            "total_capacity": {"cpu_millis": 1_000, "memory_bytes": 2_000, "disk_bytes": 3_000},
            "charged_capacity": null, "available_capacity": null, "priced_jobs": 0, "unpriced_jobs": 2
        })
    }

    #[test]
    fn all_eight_result_shapes_render() {
        let fixtures = [
            ("scheduler_queues", scheduler_queue(), "最久等待 30 秒"),
            ("scheduler_explain", explanation(), "调度结果无法判断"),
            (
                "dispatcher_queue",
                json!({"waiting": 1, "oldest_wait_seconds": 4, "jobs": [dispatcher_job()]}),
                "1 个等待，本页 1 个任务",
            ),
            ("workers", json!([worker()]), "在线 0、离线 0、未知 1"),
            (
                "daemons",
                json!([{
                    "role": "scheduler", "versions": ["1.2.3"], "versions_truncated": false,
                    "status_probes": {"healthy": 0, "degraded": 1, "unavailable": 0},
                    "heartbeats": [{
                        "arch": "x86_64", "running": 1, "booting": 0, "heartbeat_age_seconds": 3,
                        "source": source("daemon_heartbeat", "fresh"),
                    }],
                }]),
                "1 个，1 个有观测",
            ),
            (
                "storage",
                json!([{
                    "shard_id": 1, "role": "repostore", "is_default": true,
                    "volume": {"available_bytes": 1, "reserve_bytes": 2, "pressure": "below_reserve"},
                    "source": source("storage_volume", "fresh"),
                }]),
                "1 个，1 个有容量观测",
            ),
            (
                "failures",
                json!({
                    "outcome": "failed", "offset": 0, "scanned_to": 10, "log_end": 10,
                    "log_source": "repostore", "state": "eof",
                    "markers": [{"kind": "rpm_script_exit", "stage": "%build", "line_number": 1, "offset": 0, "end_offset": 10}],
                }),
                "eof，扫描字节 0..10，1 个标记",
            ),
            (
                "metrics",
                json!({"component": "match_skips", "window": "5m", "unit": "count", "value": 2.5}),
                "match_skips（5m）：2.5 count",
            ),
        ];
        for (action, result, expected) in fixtures {
            let data = data(result);
            let actual = summary(action, &data);
            assert!(
                actual
                    .as_deref()
                    .is_some_and(|text| text.contains(expected)),
                "{action}: {actual:?}"
            );
            assert_eq!(summary("unsupported", &data), None);
        }
    }

    #[test]
    fn stale_explain_never_uses_fresh_buildinfo_as_historical_evidence() {
        let mut snapshot = data(explanation());
        snapshot["sources"] = json!([
            source("scheduler_decision", "stale"),
            source("current_buildinfo", "fresh"),
        ]);
        snapshot["partial"] = true.into();
        assert_eq!(
            summary("scheduler_explain", &snapshot).as_deref(),
            Some(
                "[北京时间 2027-01-01 00:31:42] 修订 4 的调度结果无法判断；部分数据（partial）；scheduler_decision：陈旧"
            )
        );

        snapshot["sources"][0]["state"] = "fresh".into();
        snapshot["sources"][1]["state"] = "unavailable".into();
        let actual = summary("scheduler_explain", &snapshot);
        assert_eq!(
            actual.as_deref(),
            Some(
                "[北京时间 2027-01-01 00:31:42] 修订 4 的调度证据：2 条原因；部分数据（partial）；current_buildinfo：不可用"
            )
        );
    }

    #[test]
    fn missing_provider_accepts_bounded_evidence_without_summarizing_it() {
        let mut snapshot = data(explanation());
        snapshot["sources"] = json!([source("scheduler_decision", "fresh")]);
        for (capability, constraint) in [
            ("raw-capability".to_owned(), json!(">= 2")),
            ("/usr/bin/perl".to_owned(), Value::Null),
            (
                "(perl(Foo::Bar) or libfoo.so.1()(64bit))".to_owned(),
                json!(":any >= 1"),
            ),
            (
                format!("capability-{}", "A".repeat(43)),
                json!(format!("constraint-{}", "A".repeat(43))),
            ),
            ("a".repeat(200), json!("1".repeat(128))),
        ] {
            let reason = &mut snapshot["result"]["reasons"][1];
            reason["capability"] = capability.into();
            reason["constraint"] = constraint;
            assert_eq!(
                summary("scheduler_explain", &snapshot).as_deref(),
                Some("[北京时间 2027-01-01 00:31:42] 修订 4 的调度证据：2 条原因")
            );
        }
    }

    #[test]
    fn missing_provider_rejects_unprojected_or_incomplete_evidence() {
        let mut snapshot = data(explanation());
        let reason = &mut snapshot["result"]["reasons"][1];
        let original = reason.clone();
        for (field, max) in [("capability", 200), ("constraint", 128)] {
            for invalid in [
                json!(""),
                json!("https://x?sig=1"),
                json!("a//b"),
                json!("a\nb"),
                json!("a@b"),
                json!("café"),
                json!("a".repeat(max + 1)),
                json!([]),
            ] {
                snapshot["result"]["reasons"][1][field] = invalid;
                assert_eq!(summary("scheduler_explain", &snapshot), None, "{field}");
            }
            snapshot["result"]["reasons"][1] = original.clone();
            snapshot["result"]["reasons"][1]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert_eq!(
                summary("scheduler_explain", &snapshot),
                None,
                "missing {field}"
            );
            snapshot["result"]["reasons"][1] = original.clone();
        }
        snapshot["result"]["reasons"][1]["capability"] = Value::Null;
        assert_eq!(summary("scheduler_explain", &snapshot), None);
    }

    #[test]
    fn rejects_drift_at_any_object_depth_and_requires_explicit_null() {
        let mut snapshot = data(explanation());
        snapshot["sources"] = json!([source("scheduler_decision", "fresh")]);
        let mut invalid = snapshot.clone();
        invalid["raw"] = "sensitive".into();
        assert_eq!(summary("scheduler_explain", &invalid), None);
        invalid = snapshot.clone();
        invalid["sources"][0]["url"] = "sensitive".into();
        assert_eq!(summary("scheduler_explain", &invalid), None);
        invalid = snapshot.clone();
        invalid["result"]["reasons"][0]["raw"] = "sensitive".into();
        assert_eq!(summary("scheduler_explain", &invalid), None);
        invalid = snapshot.clone();
        invalid["result"]["job"] = json!([39, 0]);
        assert_eq!(summary("scheduler_explain", &invalid), None);
        invalid["result"] = json!([4, null, null, null, [], false, null, null]);
        assert_eq!(summary("scheduler_explain", &invalid), None);
        assert_eq!(
            summary("scheduler_queues", &json!([AS_OF, [], false, null])),
            None
        );
        assert!(summary("scheduler_queues", &data(Value::Null)).is_some());
        assert_eq!(
            summary(
                "scheduler_queues",
                &json!({"as_of": AS_OF, "sources": [], "partial": false})
            ),
            None
        );
        let mut queue = scheduler_queue();
        if let Value::Object(ref mut members) = queue {
            members.remove("oldest_wait_seconds");
        }
        assert_eq!(summary("scheduler_queues", &data(queue)), None);
    }

    #[test]
    fn rejects_excess_lengths_including_nested_lists_and_text() {
        assert_eq!(summary("workers", &data(json!(vec![worker(); 101]))), None);
        let mut snapshot = data(json!([worker()]));
        snapshot["result"][0]["build_arches"] = json!(vec!["x86_64"; 257]);
        assert_eq!(summary("workers", &snapshot), None);
        snapshot["result"][0]["build_arches"] = json!(["x".repeat(201)]);
        assert_eq!(summary("workers", &snapshot), None);
        snapshot["result"][0]["build_arches"] = json!(["x86_64"]);
        snapshot["result"][0]["worker_id"] = "worker.example.test".into();
        assert_eq!(summary("workers", &snapshot), None);
    }

    #[test]
    fn timestamps_are_validated_even_when_not_rendered() {
        let mut snapshot = data(json!([worker()]));
        for invalid in [
            json!([2026, 365, 16, 31, 42, 0, 0, 0, 0]),
            json!("2026-02-29T16:31:42Z"),
            json!("2026-12-31T16:31:42+08:00"),
        ] {
            snapshot["result"][0]["last_seen_at"] = invalid;
            assert_eq!(summary("workers", &snapshot), None);
        }
        snapshot["result"][0]["last_seen_at"] = AS_OF.into();
        snapshot["sources"] = json!([{
            "name": "worker_heartbeats", "observed_at": "2026-12-31T16:31:42", "state": "stale",
        }]);
        assert_eq!(summary("workers", &snapshot), None);
        snapshot["sources"][0]["observed_at"] = AS_OF.into();
        snapshot["as_of"] = "2026-12-31T16:31:42+08:00".into();
        assert_eq!(summary("workers", &snapshot), None);
    }
}
