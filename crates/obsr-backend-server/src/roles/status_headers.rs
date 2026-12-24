//! Small optional observations accompanying the trusted management status response.

use std::sync::{Arc, OnceLock};
use std::time::{Instant, SystemTime};

use axum::Router;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::{self, Next};
use obsr_model::types::Arch;
use obsr_scheduler::status::SchedulerStatus;
use obsr_storage_client::ShardId;
use serde::Serialize;
use tokio::sync::watch;

const STATUS_PATH: &str = "/internal/status";
const STORAGE_VOLUME: &str = "obsr-storage-volume";
const SCHEDULER_QUEUE_AGE: &str = "obsr-scheduler-queue-age";

#[derive(Clone)]
pub(super) enum StatusHeaders {
    Storage(watch::Receiver<Option<VolumeReport>>),
    Scheduler {
        arch: Arch,
        status: Arc<OnceLock<watch::Receiver<SchedulerStatus>>>,
    },
}

#[derive(Debug, Clone, Copy, Serialize)]
pub(super) struct SpaceSample {
    pub(super) available_bytes: u64,
    observed_at_unix_seconds: u64,
}

impl SpaceSample {
    pub(super) fn observe(available_bytes: u64) -> Self {
        Self {
            available_bytes,
            observed_at_unix_seconds: unix_seconds(),
        }
    }
}

#[derive(Clone, Copy, Serialize)]
pub(super) struct VolumeReport {
    pub(super) shard_id: ShardId,
    pub(super) role: &'static str,
    pub(super) reserve_bytes: u64,
    #[serde(flatten)]
    pub(super) sample: SpaceSample,
}

#[derive(Serialize)]
struct QueueAgeReport<'a> {
    arch: &'a Arch,
    epoch: i64,
    observed_at_unix_seconds: u64,
    oldest_queued_age_seconds: Option<u64>,
}

impl StatusHeaders {
    pub(super) fn layer(self, router: Router) -> Router {
        router.layer(middleware::from_fn(move |request: Request, next: Next| {
            let evidence = (request.uri().path() == STATUS_PATH).then(|| self.clone());
            async move {
                let mut response = next.run(request).await;
                if let Some(evidence) = evidence
                    && response.status().is_success()
                {
                    evidence.attach(response.headers_mut());
                }
                response
            }
        }))
    }

    fn attach(&self, headers: &mut HeaderMap) {
        match self {
            Self::Storage(sample) => {
                let report = *sample.borrow();
                if let Some(report) = report {
                    attach(headers, STORAGE_VOLUME, &report);
                }
            }
            Self::Scheduler { arch, status } => {
                let Some(status) = status.get() else {
                    return;
                };
                let SchedulerStatus::Leader(leader) = *status.borrow() else {
                    return;
                };
                if !leader.booting {
                    let now = Instant::now();
                    let report = QueueAgeReport {
                        arch,
                        epoch: leader.epoch,
                        observed_at_unix_seconds: unix_seconds(),
                        oldest_queued_age_seconds: leader
                            .oldest_queued_at
                            .map(|queued| now.saturating_duration_since(queued).as_secs()),
                    };
                    attach(headers, SCHEDULER_QUEUE_AGE, &report);
                }
            }
        }
    }
}

fn attach(headers: &mut HeaderMap, name: &'static str, report: &impl Serialize) {
    if let Ok(json) = serde_json::to_vec(report)
        && let Ok(value) = HeaderValue::from_maybe_shared(Bytes::from(json))
    {
        headers.insert(name, value);
    }
}

fn unix_seconds() -> u64 {
    SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use axum::http::Request;
    use obsr_scheduler::status::LeaderStatus;
    use obsr_storage_client::ShardKind;
    use obsr_telemetry::Health;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::*;
    use crate::roles::Component;

    #[tokio::test]
    async fn volume_evidence_is_only_on_status_and_disappears_without_a_sample()
    -> anyhow::Result<()> {
        let component = Component::Storage(ShardKind::Source).status(Health::new());
        let (publish, receive) = watch::channel(Some(VolumeReport {
            shard_id: ShardId(17),
            role: "srcstore",
            reserve_bytes: 99,
            sample: SpaceSample {
                available_bytes: 0,
                observed_at_unix_seconds: 1234,
            },
        }));
        let router = StatusHeaders::Storage(receive).layer(component.admin_router(None));
        let status = router
            .clone()
            .oneshot(Request::get(STATUS_PATH).body(Body::empty())?)
            .await?;
        let report: Value = serde_json::from_slice(status.headers()[STORAGE_VOLUME].as_bytes())?;
        assert_eq!(
            report,
            json!({
                "shard_id": 17, "role": "srcstore", "reserve_bytes": 99, "available_bytes": 0,
                "observed_at_unix_seconds": 1234
            })
        );
        let readiness = router
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty())?)
            .await?;
        assert!(!readiness.headers().contains_key(STORAGE_VOLUME));

        publish.send_replace(None);
        let status = router
            .oneshot(Request::get(STATUS_PATH).body(Body::empty())?)
            .await?;
        assert!(!status.headers().contains_key(STORAGE_VOLUME));
        Ok(())
    }

    #[test]
    fn scheduler_only_publishes_age_for_an_initialized_leader() -> anyhow::Result<()> {
        let (publish, receive) = watch::channel(SchedulerStatus::Standby);
        let status = StatusHeaders::Scheduler {
            arch: "x86_64".parse()?,
            status: Arc::new(OnceLock::from(receive)),
        };
        let mut headers = HeaderMap::new();
        status.attach(&mut headers);
        assert!(!headers.contains_key(SCHEDULER_QUEUE_AGE));
        let mut leader = LeaderStatus {
            epoch: 17,
            booting: true,
            high: 0,
            med: 0,
            low: 0,
            next: 0,
            notready: 0,
            oldest_queued_at: None,
            buildavg: 0.0,
        };
        publish.send_replace(SchedulerStatus::Leader(leader));
        status.attach(&mut headers);
        assert!(!headers.contains_key(SCHEDULER_QUEUE_AGE));

        leader.booting = false;
        publish.send_replace(SchedulerStatus::Leader(leader));
        status.attach(&mut headers);
        let report: Value = serde_json::from_slice(headers[SCHEDULER_QUEUE_AGE].as_bytes())?;
        assert_eq!(report["arch"], "x86_64");
        assert_eq!(report["epoch"], 17);
        assert_eq!(report.get("oldest_queued_age_seconds"), Some(&Value::Null));
        Ok(())
    }
}
