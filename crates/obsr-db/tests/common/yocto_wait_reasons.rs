use std::sync::mpsc;

use obsr_db::build::jobs::{CheckFormat, FrozenCheck, MatchCursor};
use obsr_db::build::scheduling::WaitDiagnostic;
use obsr_db::build::{BuildError, ReaperEpoch};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::testing::expire_build_job_lease;
use obsr_model::types::{Attempt, JobId, WaitReason};
use tokio::sync::oneshot;

use super::{ARCH, DEADLINE, Fixture, LEASE, OTHER_ARCH, caps, grant, selector};

#[tokio::test]
async fn yocto_badhost_diagnosis_ignores_old_generations_and_rounds_up() {
    let f = Fixture::new().await;
    let id = f.schedule(ARCH, 1, f.primary, 0, 0.0).await;
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                              host_labels, worker_version, protocol_revision, slots,
                              badhost_generation)
         VALUES ('cooling', 'worker', 'pool', $1, ARRAY[$1::text], 'kvm', '{}', 'test', 3, 1, 2),
                ('restarted', 'worker', 'pool', $1, ARRAY[$1::text], 'kvm', '{}', 'test', 3, 1, 4)",
    )
    .bind(ARCH)
    .execute(f.pool())
    .await
    .unwrap();
    sqlx::query(
        "UPDATE build_jobs SET badhosts = jsonb_build_object(
             'cooling', statement_timestamp() + interval '2 minutes',
             'restarted', statement_timestamp() + interval '2 minutes'
         ), badhost_generations = '{\"cooling\":2,\"restarted\":3}' WHERE id = $1",
    )
    .bind(id.get())
    .execute(f.pool())
    .await
    .unwrap();

    let (leader, fence) = elect_reaper(&f).await;
    f.queue
        .refresh_yocto_wait_reasons(&fence, None, 2, &caps(), |job| {
            assert_eq!(job.active_badhosts, [("cooling".into(), 2)].into());
            Some(WaitDiagnostic::Badhost(job.active_badhosts.clone()))
        })
        .await
        .unwrap();

    // Set and read the short interval against the same statement clock, without sleeping.
    let seconds: Option<i64> = sqlx::query_scalar(
        "UPDATE build_jobs SET badhosts =
             jsonb_build_object('cooling', statement_timestamp() + interval '1.001 seconds')
         WHERE id = $1
         RETURNING badhost_wait_seconds(
             badhosts, badhost_generations, badhost_wait_workers, badhost_wait_checked_at
         )",
    )
    .bind(id.get())
    .fetch_one(f.pool())
    .await
    .unwrap();
    assert_eq!(seconds, Some(2));
    drop(leader);
    f.db.close().await;
}

#[tokio::test]
async fn wait_reasons_follow_capacity_in_the_frozen_write_domain() {
    let f = Fixture::new().await;
    let primary_active = f.schedule(OTHER_ARCH, 1, f.primary, 0, 0.0).await;
    let fallback_active = f.schedule(ARCH, 1, f.fallback, 0, 0.0).await;
    for (arch, id) in [(OTHER_ARCH, primary_active), (ARCH, fallback_active)] {
        assert_eq!(f.first_claim(arch).await.unwrap().item.lease.job.id, id);
    }
    let primary_waiting = f.schedule(ARCH, 2, f.primary, 0, 0.0).await;
    let fallback_waiting = f.schedule(ARCH, 3, f.fallback, 0, 0.0).await;
    sqlx::query("UPDATE yocto_projects SET domain_id = $2 WHERE project_id = $1")
        .bind(f.project)
        .bind(f.fallback)
        .execute(f.pool())
        .await
        .expect("move the composition without changing the jobs' frozen domains");
    let (leader, fence) = elect_reaper(&f).await;
    let caps = caps();

    for fallback_full in [false, true] {
        if fallback_full {
            let second = f.schedule(OTHER_ARCH, 2, f.fallback, 0, 0.0).await;
            assert_eq!(
                f.first_claim(OTHER_ARCH).await.unwrap().item.lease.job.id,
                second
            );
        }
        let mut seen = Vec::new();
        let next = f
            .queue
            .refresh_yocto_wait_reasons(&fence, None, 3, &caps, |job| {
                seen.push(job.id);
                let domain = job.domain.as_ref().expect("a known frozen write domain");
                if job.id == primary_waiting {
                    assert_eq!((domain.id, domain.name.as_str()), (f.primary, "limited"));
                    assert!(job.domain_full, "one active job fills the named override");
                    Some(WaitReason::Capacity.into())
                } else {
                    assert_eq!(job.id, fallback_waiting);
                    assert_eq!((domain.id, domain.name.as_str()), (f.fallback, "fallback"));
                    assert_eq!(job.domain_full, fallback_full, "the default cap is two");
                    fallback_full.then_some(WaitReason::NoWorker.into())
                }
            })
            .await
            .expect("classify the waiting jobs");
        assert_eq!(next, None);
        assert_eq!(seen, [primary_waiting, fallback_waiting]);
        assert_eq!(
            job_reason(&f, primary_waiting).await.as_deref(),
            Some("capacity")
        );
        assert_eq!(
            job_reason(&f, fallback_waiting).await.as_deref(),
            fallback_full.then_some("no_worker"),
            "the classifier can report no worker even when the domain is full"
        );
    }

    assert!(
        expire_build_job_lease(f.pool(), primary_active)
            .await
            .unwrap()
    );
    assert_eq!(f.queue.requeue_expired(&fence, 1).await.unwrap(), 1);
    f.queue
        .refresh_yocto_wait_reasons(&fence, None, 4, &caps, |job| {
            job.domain_full.then_some(WaitReason::Capacity.into())
        })
        .await
        .expect("refresh after returning a slot to the primary domain");
    assert_eq!(job_reason(&f, primary_waiting).await, None);
    assert_eq!(
        job_reason(&f, fallback_waiting).await.as_deref(),
        Some("capacity")
    );
    drop(leader);
    f.db.close().await;
}

#[tokio::test]
async fn wait_reason_pages_keep_package_and_yocto_jobs_separate() {
    let f = Fixture::new().await;
    let first = f.schedule(ARCH, 1, f.primary, 0, -1.0).await;
    let package = f.package().await;
    let invalid_domain = f.schedule(ARCH, 2, f.primary, 0, 0.0).await;
    let legacy = f.schedule(OTHER_ARCH, 1, f.primary, 0, 0.0).await;
    let explicit = f.schedule(ARCH, 3, f.primary, 0, 0.0).await;
    let last = f.schedule(ARCH, 4, f.fallback, 0, 10.0).await;
    sqlx::query(
        "UPDATE build_jobs SET task_spec = jsonb_set(task_spec, '{execution,domain_chain,0}', $2)
         WHERE id = $1",
    )
    .bind(invalid_domain.get())
    .bind(serde_json::json!("not a domain ID"))
    .execute(f.pool())
    .await
    .expect("persist a malformed frozen write domain");
    sqlx::query("UPDATE build_jobs SET task_spec = task_spec - 'execution' WHERE id = $1")
        .bind(legacy.get())
        .execute(f.pool())
        .await
        .expect("simulate a legacy Yocto job with no frozen write domain");
    sqlx::query(
        "UPDATE build_jobs SET task_spec = jsonb_set(task_spec, '{check_disabled_units}', $2)
         WHERE id = $1",
    )
    .bind(explicit.get())
    .bind(serde_json::json!([]))
    .execute(f.pool())
    .await
    .expect("store explicitly enabled checks");
    sqlx::query(
        "UPDATE build_jobs SET task_spec = jsonb_set(task_spec, '{check_disabled_units}', $2)
         WHERE id = $1",
    )
    .bind(last.get())
    .bind(serde_json::json!(["dep"]))
    .execute(f.pool())
    .await
    .expect("store a frozen check exclusion");
    let (leader, fence) = elect_reaper(&f).await;
    f.queue
        .refresh_wait_reasons(&fence, None, 10, |job| {
            assert_eq!(job.id, package);
            Some(WaitReason::Isolation.into())
        })
        .await
        .expect("seed the ordinary package wait reason");

    let mut seen = Vec::new();
    let cursor = f
        .queue
        .refresh_yocto_wait_reasons(&fence, None, 3, &caps(), |job| {
            seen.push(job.id);
            assert_eq!(job.repository_id, f.repository);
            assert!(!job.domain_full);
            if job.id == legacy {
                assert_eq!(job.arch.as_str(), OTHER_ARCH);
                assert!(job.domain.is_none());
                Some(WaitReason::NoWorker.into())
            } else if job.id == invalid_domain {
                assert_eq!(job.check, FrozenCheck::Invalid);
                assert!(job.domain.is_none());
                Some(WaitReason::Isolation.into())
            } else {
                assert_eq!(job.id, first);
                assert_eq!(job.check, FrozenCheck::Enabled);
                Some(WaitReason::Capacity.into())
            }
        })
        .await
        .expect("classify the first page");
    assert_eq!(seen, [first, invalid_domain, legacy]);
    assert_eq!(cursor, Some(legacy));
    assert_eq!(job_reason(&f, last).await, None);
    seen.clear();
    let cursor = f
        .queue
        .refresh_yocto_wait_reasons(&fence, cursor, 3, &caps(), |job| {
            seen.push(job.id);
            if job.id == explicit {
                assert_eq!(job.check, FrozenCheck::Enabled);
                assert_eq!(job.domain.as_ref().map(|domain| domain.id), Some(f.primary));
            } else {
                assert_eq!(job.id, last);
                assert_eq!(job.check, FrozenCheck::Disabled(CheckFormat::Yocto));
                assert_eq!(
                    job.domain.as_ref().map(|domain| domain.id),
                    Some(f.fallback)
                );
            }
            Some(WaitReason::Capabilities.into())
        })
        .await
        .expect("classify the last page");
    assert_eq!(seen, [explicit, last]);
    assert_eq!(cursor, None);
    assert_eq!(job_reason(&f, package).await.as_deref(), Some("isolation"));

    f.queue
        .refresh_wait_reasons(&fence, None, 10, |job| {
            assert_eq!(job.id, package);
            Some(WaitReason::WorkerPool.into())
        })
        .await
        .expect("reclassify only the ordinary package");
    for (id, reason) in [
        (first, "capacity"),
        (invalid_domain, "isolation"),
        (legacy, "no_worker"),
        (explicit, "capabilities"),
        (last, "capabilities"),
        (package, "worker_pool"),
    ] {
        assert_eq!(job_reason(&f, id).await.as_deref(), Some(reason));
    }
    drop(leader);
    f.db.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wait_reason_refresh_does_not_stamp_a_concurrently_claimed_and_requeued_attempt() {
    let f = Fixture::new().await;
    let id = f.schedule(ARCH, 1, f.primary, 0, 0.0).await;
    let (leader, fence) = elect_reaper(&f).await;
    f.queue
        .refresh_yocto_wait_reasons(&fence, None, 2, &caps(), |_| {
            Some(WaitReason::NoWorker.into())
        })
        .await
        .expect("seed a reason that the claim should clear");
    assert_eq!(job_reason(&f, id).await.as_deref(), Some("no_worker"));

    let (classifying, start_claim) = oneshot::channel();
    let (requeued, committed) = mpsc::channel();
    let queue = f.queue.clone();
    let pool = f.pool().clone();
    let racer = tokio::spawn(async move {
        start_claim
            .await
            .expect("wait for the scheduled attempt to be read");
        let claim = queue
            .claim_yocto_priced(
                &selector(ARCH),
                LEASE,
                "racing-worker",
                &mut MatchCursor::default(),
                &caps(),
                |page| Some((page[0].candidate.id, grant())),
            )
            .await
            .expect("claim while the classifier is running")
            .expect("the job must not be locked by classification");
        assert_eq!(claim.item.lease.job.id, id);
        assert_eq!(claim.item.lease.job.attempt, Attempt::new(1));
        assert!(expire_build_job_lease(&pool, id).await.unwrap());
        assert_eq!(queue.requeue_expired(&fence, 1).await.unwrap(), 1);
        requeued.send(()).expect("notify the waiting classifier");
    });
    let mut classifying = Some(classifying);
    f.queue
        .refresh_yocto_wait_reasons(&fence, None, 2, &caps(), move |job| {
            assert_eq!(job.id, id);
            classifying
                .take()
                .expect("classify the old attempt once")
                .send(())
                .expect("wake the racing claimer");
            committed
                .recv_timeout(DEADLINE)
                .expect("the claim and requeue must commit before the classifier returns");
            Some(WaitReason::Combined.into())
        })
        .await
        .expect("finish the refresh of the old attempt");
    racer.await.expect("join the racing claimer");

    // State alone cannot protect the new attempt: it is scheduled again.
    let (attempt, state, reason): (i32, String, Option<String>) =
        sqlx::query_as("SELECT attempt, state, wait_reason FROM build_jobs WHERE id = $1")
            .bind(id.get())
            .fetch_one(f.pool())
            .await
            .expect("read the requeued attempt");
    assert_eq!((attempt, state.as_str(), reason), (1, "scheduled", None));
    drop(leader);
    f.db.close().await;
}

#[tokio::test]
async fn wait_reason_refresh_rejects_zero_limit_and_stale_fence_before_classifying() {
    let f = Fixture::new().await;
    let id = f.schedule(ARCH, 1, f.primary, 0, 0.0).await;
    let (leader, fence) = elect_reaper(&f).await;
    let result = f
        .queue
        .refresh_yocto_wait_reasons(&fence, None, 0, &caps(), |_| {
            panic!("a zero-limit refresh must not classify a job")
        })
        .await;
    assert!(
        matches!(result, Err(BuildError::InvalidInput)),
        "{result:?}"
    );

    sqlx::query("UPDATE leader_epochs SET epoch = epoch + 1 WHERE name = $1")
        .bind(ReaperEpoch::ELECTION_NAME)
        .execute(f.pool())
        .await
        .expect("supersede the old reaper epoch");
    let result = f
        .queue
        .refresh_yocto_wait_reasons(&fence, None, 1, &caps(), |_| {
            panic!("a fenced reaper must not classify a job")
        })
        .await;
    assert!(matches!(result, Err(BuildError::Fenced)), "{result:?}");
    assert_eq!(job_reason(&f, id).await, None);
    drop(leader);
    f.db.close().await;
}

async fn elect_reaper(f: &Fixture) -> (Leadership, ReaperEpoch) {
    let leader = LeaderElector::new(f.db.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "yocto-wait-reasons-test")
        .await
        .expect("elect reaper")
        .expect("become reaper");
    let fence = ReaperEpoch {
        epoch: leader.epoch(),
    };
    (leader, fence)
}

async fn job_reason(f: &Fixture, id: JobId) -> Option<String> {
    sqlx::query_scalar("SELECT wait_reason FROM build_jobs WHERE id = $1")
        .bind(id.get())
        .fetch_one(f.pool())
        .await
        .expect("read persisted wait reason")
}
