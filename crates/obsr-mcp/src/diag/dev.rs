use super::{List, Object, SourceState, UtcTimestamp, append_partial, summary_prefix};
use serde::{Deserialize, Deserializer, de};
use serde_json::Value;
use std::fmt::Write as _;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

use crate::catalog::{kube_name, kube_uid};

const PAGE: usize = 100;
const LOG_LINES: usize = 200;
const LOG_LINE_BYTES: usize = 1024;
const LOG_BYTES: usize = 64 * 1024;
const LOG_SECONDS: u16 = 600;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Source {
    KubernetesDev,
    PostgresqlDev,
}

impl Source {
    pub(crate) fn for_action(action: &str) -> Option<Self> {
        match action {
            "pods" | "events" | "container_log" => Some(Self::KubernetesDev),
            "pg_activity" | "pg_backlog" | "pg_locks" => Some(Self::PostgresqlDev),
            _ => None,
        }
    }

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::KubernetesDev => "kubernetes_dev",
            Self::PostgresqlDev => "postgresql_dev",
        }
    }
}

pub(crate) struct Summary {
    pub(crate) text: String,
    pub(crate) entries: usize,
    pub(crate) omitted_lines: Option<usize>,
}

pub(crate) fn summary(action: &str, data: &Value, truncated: bool) -> Option<Summary> {
    let source = Source::for_action(action)?;
    match action {
        "pods" => page::<Pod>(data, source, "Kubernetes Pod 本页"),
        "events" => page::<Event>(data, source, "Kubernetes 事件本页"),
        "pg_activity" => page::<Activity>(data, source, "PostgreSQL 活动分组"),
        "pg_locks" => page::<Lock>(data, source, "PostgreSQL 锁分组"),
        "pg_backlog" => render(data, source, |out, Object(backlog): Object<Backlog>| {
            let jobs = backlog.jobs.0.len();
            let events = backlog.events.0.len();
            let entries = jobs + events;
            if entries > PAGE {
                return None;
            }
            write!(
                out,
                "PostgreSQL 积压：{jobs} 个任务分组、{events} 个事件分组"
            )
            .ok()?;
            Some((entries, None))
        }),
        "container_log" => render(data, source, |out, Object(log): Object<Log<'_>>| {
            if log.window_seconds != LOG_SECONDS || log.truncated != truncated {
                return None;
            }
            let mut bytes = 0;
            for line in &log.lines.0 {
                if line.len() > LOG_LINE_BYTES || line.chars().any(char::is_control) {
                    return None;
                }
                bytes += line.len();
            }
            let lines = log.lines.0.len();
            if bytes + lines.saturating_sub(1) > LOG_BYTES {
                return None;
            }
            write!(
                out,
                "容器日志（最近 {LOG_SECONDS} 秒）：{lines} 行、省略 {} 行{}{}",
                log.omitted_lines,
                if log.redacted { "（已脱敏）" } else { "" },
                if truncated { "（已截断）" } else { "" },
            )
            .ok()?;
            Some((lines, Some(log.omitted_lines)))
        }),
        _ => None,
    }
}

fn page<'a, T: Deserialize<'a>>(data: &'a Value, source: Source, label: &str) -> Option<Summary> {
    render(data, source, |out, Object(items): Object<Page<T>>| {
        let entries = items.items.0.len();
        write!(out, "{label}：{entries} 条").ok()?;
        Some((entries, None))
    })
}

fn render<'a, T: Deserialize<'a>>(
    data: &'a Value,
    expected_source: Source,
    detail: impl FnOnce(&mut String, T) -> Option<(usize, Option<usize>)>,
) -> Option<Summary> {
    let Object(snapshot) = Object::<Snapshot<T>>::deserialize(data).ok()?;
    let [Object(source)] = snapshot.sources.0.as_slice() else {
        return None;
    };
    if source.name != expected_source || source.state != SourceState::Fresh {
        return None;
    }
    let mut text = summary_prefix(snapshot.as_of)?;
    let (entries, omitted_lines) = detail(&mut text, snapshot.result)?;
    if snapshot.partial {
        append_partial(&mut text);
    }
    Some(Summary {
        text,
        entries,
        omitted_lines,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct Snapshot<T> {
    as_of: UtcTimestamp,
    sources: List<Object<Observation>, 1>,
    partial: bool,
    result: T,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    name: Source,
    state: SourceState,
    #[serde(rename = "observed_at")]
    _observed_at: UtcTimestamp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: Deserialize<'de>"))]
struct Page<T> {
    items: List<Object<T>, PAGE>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pod {
    #[serde(rename = "name")]
    _name: Name,
    #[serde(rename = "uid")]
    _uid: Uid,
    #[serde(rename = "workload")]
    _workload: Workload,
    #[serde(rename = "owner_job")]
    _owner_job: Object<OwnerJob>,
    #[serde(rename = "phase")]
    _phase: Phase,
    #[serde(rename = "created_at")]
    _created_at: Timestamp,
    #[serde(rename = "containers")]
    _containers: List<Object<Container>, 3>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Workload {
    Build,
    SourceService,
}

#[derive(Deserialize)]
enum Phase {
    Pending,
    Running,
    Succeeded,
    Failed,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerJob {
    #[serde(rename = "name")]
    _name: Name,
    #[serde(rename = "uid")]
    _uid: Uid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Container {
    #[serde(rename = "name")]
    _name: ContainerName,
    #[serde(rename = "ready")]
    _ready: bool,
    #[serde(rename = "restart_count")]
    _restart_count: u32,
    #[serde(rename = "state")]
    _state: ContainerState,
    #[serde(rename = "reason", deserialize_with = "Deserialize::deserialize")]
    _reason: Option<Reason>,
    #[serde(rename = "exit_code", deserialize_with = "Deserialize::deserialize")]
    _exit_code: Option<i32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ContainerName {
    Fetch,
    Build,
    Transfer,
    Receive,
    Service,
    Send,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ContainerState {
    Waiting,
    Running,
    Terminated,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    #[serde(rename = "type")]
    _kind: EventType,
    #[serde(rename = "reason")]
    _reason: Reason,
    #[serde(rename = "count")]
    _count: u32,
    #[serde(rename = "first_seen", deserialize_with = "Deserialize::deserialize")]
    _first_seen: Option<Timestamp>,
    #[serde(rename = "last_seen", deserialize_with = "Deserialize::deserialize")]
    _last_seen: Option<Timestamp>,
    #[serde(rename = "involved")]
    _involved: Object<Involved>,
}

#[derive(Deserialize)]
enum EventType {
    Normal,
    Warning,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Involved {
    #[serde(rename = "kind")]
    _kind: InvolvedKind,
    #[serde(rename = "name")]
    _name: Name,
    #[serde(rename = "uid")]
    _uid: Uid,
}

#[derive(Deserialize)]
enum InvolvedKind {
    Pod,
    Job,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Log<'a> {
    #[serde(borrow)]
    lines: List<&'a str, LOG_LINES>,
    omitted_lines: usize,
    redacted: bool,
    truncated: bool,
    window_seconds: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Activity {
    #[serde(rename = "state")]
    _state: ActivityState,
    #[serde(rename = "wait_type")]
    _wait_type: WaitType,
    #[serde(rename = "duration_bucket")]
    _duration_bucket: DurationBucket,
    #[serde(rename = "session_count")]
    _session_count: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum ActivityState {
    Active,
    Idle,
    #[serde(rename = "idle in transaction")]
    IdleInTransaction,
    #[serde(rename = "idle in transaction (aborted)")]
    IdleInTransactionAborted,
    #[serde(rename = "fastpath function call")]
    Fastpath,
    Disabled,
    Unknown,
}

#[derive(Deserialize)]
enum WaitType {
    Activity,
    BufferPin,
    Client,
    Extension,
    InjectionPoint,
    #[serde(rename = "IO")]
    Io,
    #[serde(rename = "IPC")]
    Ipc,
    Lock,
    #[serde(rename = "LWLock")]
    LwLock,
    Timeout,
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "none")]
    None,
    #[serde(rename = "other")]
    Other,
}

#[derive(Deserialize)]
enum DurationBucket {
    #[serde(rename = "<1s")]
    UnderSecond,
    #[serde(rename = "1-10s")]
    UnderTenSeconds,
    #[serde(rename = "10-60s")]
    UnderMinute,
    #[serde(rename = ">=60s")]
    AtLeastMinute,
    #[serde(rename = "unknown")]
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lock {
    #[serde(rename = "mode")]
    _mode: LockMode,
    #[serde(rename = "granted")]
    _granted: bool,
    #[serde(rename = "lock_count")]
    _lock_count: u64,
}

#[derive(Deserialize)]
enum LockMode {
    #[serde(rename = "AccessShareLock")]
    AccessShare,
    #[serde(rename = "RowShareLock")]
    RowShare,
    #[serde(rename = "RowExclusiveLock")]
    RowExclusive,
    #[serde(rename = "ShareUpdateExclusiveLock")]
    ShareUpdateExclusive,
    #[serde(rename = "ShareLock")]
    Share,
    #[serde(rename = "ShareRowExclusiveLock")]
    ShareRowExclusive,
    #[serde(rename = "ExclusiveLock")]
    Exclusive,
    #[serde(rename = "AccessExclusiveLock")]
    AccessExclusive,
    #[serde(rename = "SIReadLock")]
    SiRead,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Backlog {
    jobs: List<Object<JobBucket>, PAGE>,
    events: List<Object<EventBacklogBucket>, PAGE>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobBucket {
    #[serde(rename = "state")]
    _state: JobState,
    #[serde(rename = "job_count")]
    _job_count: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum JobState {
    Scheduled,
    Dispatched,
    Building,
    Signing,
    Finished,
    Done,
    Cancelled,
    Failed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventBacklogBucket {
    #[serde(rename = "pending_events")]
    _pending_events: u64,
    #[serde(rename = "consumer_count")]
    _consumer_count: u64,
}

struct Name;

impl<'de> Deserialize<'de> for Name {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !kube_name(<&str>::deserialize(deserializer)?) {
            return Err(de::Error::custom("invalid Kubernetes name"));
        }
        Ok(Self)
    }
}

struct Uid;

impl<'de> Deserialize<'de> for Uid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if !kube_uid(<&str>::deserialize(deserializer)?) {
            return Err(de::Error::custom("invalid Kubernetes UID"));
        }
        Ok(Self)
    }
}

struct Reason;

impl<'de> Deserialize<'de> for Reason {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <&str>::deserialize(deserializer)?;
        if text.is_empty()
            || text.len() > 64
            || !text.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(de::Error::custom("invalid Kubernetes reason"));
        }
        Ok(Self)
    }
}

struct Timestamp;

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <&str>::deserialize(deserializer)?;
        OffsetDateTime::parse(text, &Rfc3339).map_err(de::Error::custom)?;
        Ok(Self)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn snapshot(source: &str, result: Value) -> Value {
        json!({
            "as_of": "2026-12-26T00:00:00Z",
            "sources": [{
                "name": source, "state": "fresh", "observed_at": "2026-12-26T00:00:00Z"
            }],
            "partial": false,
            "result": result,
        })
    }

    #[test]
    fn event_projection_rejects_message_and_missing_nullable_fields() {
        let event = json!({
            "type": "Normal", "reason": "Started", "count": 1, "first_seen": null,
            "last_seen": "2026-12-26T00:00:00Z",
            "involved": {"kind": "Pod", "name": "build-1", "uid": "uid-1"},
        });
        let mut data = snapshot("kubernetes_dev", json!({"items": [event]}));
        assert_eq!(
            summary("events", &data, false)
                .expect("valid event")
                .entries,
            1
        );
        data["result"]["items"][0]["message"] = json!("private marker");
        assert!(summary("events", &data, false).is_none());
        let object = data["result"]["items"][0].as_object_mut().expect("event");
        object.remove("message");
        object.remove("first_seen");
        assert!(summary("events", &data, false).is_none());
    }

    #[test]
    fn log_projection_validates_window_bounds_and_truncation_without_echoing_lines() {
        let mut data = snapshot(
            "kubernetes_dev",
            json!({
                "lines": ["line marker"], "omitted_lines": 2, "redacted": true,
                "truncated": true, "window_seconds": 600,
            }),
        );
        let valid = summary("container_log", &data, true).expect("valid redacted projection");
        assert_eq!(valid.omitted_lines, Some(2));
        assert!(!valid.text.contains("line marker"));
        assert!(summary("container_log", &data, false).is_none());
        data["result"]["window_seconds"] = json!(601);
        assert!(summary("container_log", &data, true).is_none());
        data["result"]["window_seconds"] = json!(600);
        data["result"]["lines"] = json!(vec!["x".repeat(1024); 64]);
        assert!(summary("container_log", &data, true).is_none());
    }

    #[test]
    fn postgres_projection_rejects_sql_wrong_provenance_and_invalid_totals() {
        let mut data = snapshot(
            "postgresql_dev",
            json!({"items": [{
                "state": "active", "wait_type": "none", "duration_bucket": "<1s",
                "session_count": 2,
            }]}),
        );
        assert!(summary("pg_activity", &data, false).is_some());
        data["sources"][0]["name"] = json!("kubernetes_dev");
        assert!(summary("pg_activity", &data, false).is_none());
        data["sources"][0]["name"] = json!("postgresql_dev");
        data["result"]["items"][0]["query"] = json!("private marker");
        assert!(summary("pg_activity", &data, false).is_none());
        let data = snapshot(
            "postgresql_dev",
            json!({
                "jobs": vec![json!({"state":"building","job_count":3}); 51],
                "events": vec![json!({"pending_events":0,"consumer_count":1}); 50],
            }),
        );
        assert!(summary("pg_backlog", &data, false).is_none());
    }
}
