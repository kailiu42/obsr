use std::future::pending;

use obsr_model::{
    service::ServiceRunId,
    types::{Attempt, JobId, Rev},
};
use serde_json::json;

use super::*;
use crate::source::services::ObservedOperation;

fn job(id: i64, attempt: u32) -> JobAttempt {
    JobAttempt {
        id: JobId::new(id),
        attempt: Attempt::new(attempt),
    }
}

fn chunk(job: JobAttempt, offset: u64, data: &[u8], end: u64) -> LiveChunk {
    LiveChunk {
        job,
        offset,
        data: data.to_vec(),
        end: Some(end),
    }
}

#[test]
fn log_restarts_without_returning_bytes_from_a_different_job_at_the_same_attempt() {
    let old = attempt_token(job(1, 1));
    let current = job(2, 1);
    let restart = log_page(Some(chunk(current, 100, b"tail", 104)), Some(&old), 100);
    assert!(restart.restarted);
    assert!(!restart.finished);
    assert_eq!(restart.next_offset, 0);
    assert!(restart.text.is_empty());

    let resumed = log_page(
        Some(chunk(current, 0, b"new job", 7)),
        restart.attempt.as_deref(),
        0,
    );
    assert!(!resumed.restarted);
    assert_eq!(resumed.text, "new job");
    assert_eq!(resumed.next_offset, 7);
}

#[test]
fn log_distinguishes_incomplete_utf8_live_tail_gap_and_eof() {
    let current = job(1, 2);
    let attempt = attempt_token(current);
    let live = log_page(Some(chunk(current, 10, b"x\xc3", 12)), Some(&attempt), 10);
    assert!(!live.finished);
    assert_eq!(live.text, "x");
    assert_eq!(live.next_offset, 11);

    let before_gap = log_page(Some(chunk(current, 11, b"\xc3", 23)), Some(&attempt), 11);
    assert_eq!(before_gap.text, "�");
    assert_eq!(before_gap.next_offset, 12);

    let after_gap = log_page(Some(chunk(current, 20, b"end", 23)), Some(&attempt), 12);
    assert_eq!(after_gap.offset, 20);
    assert_eq!(after_gap.next_offset, 23);
    let eof = log_page(None, after_gap.attempt.as_deref(), after_gap.next_offset);
    assert!(eof.finished);
    assert_eq!(eof.next_offset, 23);
    assert!(eof.text.is_empty());
}

#[tokio::test(start_paused = true)]
async fn poll_bounds_an_unresponsive_sample_without_turning_last_empty_page_into_eof() {
    let start = Instant::now();
    let value = poll(
        |previous| previous.is_some(),
        async |resampling| {
            if resampling {
                return pending().await;
            }
            Ok(4)
        },
        |_| false,
    )
    .await;
    assert_eq!(value, Ok(4));
    assert_eq!(Instant::now() - start, POLL_DEADLINE);
}

#[tokio::test(start_paused = true)]
async fn poll_does_not_return_a_cached_observation_after_access_is_revoked() {
    let value = poll(
        |previous| previous.is_some(),
        async |resampling| {
            if resampling {
                return Err(StatusCode::FORBIDDEN);
            }
            Ok(4)
        },
        |_| false,
    )
    .await;
    assert_eq!(value, Err(StatusCode::FORBIDDEN));
}

#[test]
fn service_etag_and_eof_change_with_terminal_state_or_package_incarnation() {
    let mut observation = ServiceObservation {
        package_id: 1,
        revision: Some(Rev::new(2)),
        operation: ObservedOperation::Service(ServiceRunId::new(3).expect("run")),
        state: Some(RunState::Running),
    };
    let start = service_result(&observation, None, true);
    assert_eq!(start.done, Some(false));
    assert!(!service_result(&observation, Some(&start.etag), true).changed);

    observation.state = Some(RunState::Failed);
    let failed = service_result(&observation, Some(&start.etag), true);
    assert!(failed.changed);
    assert!(failed.finished);
    assert_eq!(failed.state, "failed");

    observation.package_id = 2;
    assert!(service_result(&observation, Some(&failed.etag), false).changed);
}

#[test]
fn saved_buildinfo_projects_safe_recipe_fields_without_exposing_worker_xml() {
    let projection = BuildInputProjection::read(
        r#"<buildinfo arch="x86_64" srcserver="https://internal.example/private">
             <hostarch>aarch64</hostarch>
             <file>/private/build/secrets</file>
             <specfile>pkg.spec</specfile>
             <buildtime>1700000000</buildtime>
             <debuginfo>1</debuginfo>
             <error>worker-diagnostic-token</error>
             <path project="private:project"/>
             <bdep name="secret-package"/>
           </buildinfo>"#,
    )
    .expect("project stored worker document");
    assert_eq!(
        serde_json::to_value(projection).expect("encode projected values"),
        json!({
            "arch": "x86_64",
            "hostarch": "aarch64",
            "crossarch": null,
            "recipe": "pkg.spec",
            "buildtime": 1700000000,
            "debuginfo": true
        })
    );
}
