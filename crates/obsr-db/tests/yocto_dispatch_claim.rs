#![cfg(feature = "testing")]

#[path = "common/yocto_wait_reasons.rs"]
mod yocto_wait_reasons;

use std::num::NonZeroU32;
use std::time::Duration;

use obsr_db::advisory;
use obsr_db::build::jobs::{
    BuildJobRepository, BuildJobSelector, BuildJobState, CancelMode, CancelOutcome, CheckFormat,
    FrozenCheck, JobAttempt, MatchCursor, NewYoctoBuildJob, PgBuildJobQueue, PgBuildJobs,
    YoctoClaim, YoctoCommit, YoctoDomainCaps, kill_building_job, yocto_control_jobs,
};
use obsr_db::build::reservations::{self, ReservationRequest};
use obsr_db::build::workers::PgWorkers;
use obsr_db::build::{BuildError, ReaperEpoch, SchedulerEpoch, Target};
use obsr_db::dispatch::DispatchQueue;
use obsr_db::leader::{LeaderElector, Leadership};
use obsr_db::lease::Claim;
use obsr_db::testing::{TestDb, expire_build_job_lease, yocto_execution};
use obsr_db::yocto::results::{YoctoWaveJob, enqueue_precise_wave};
use obsr_model::types::{
    Attempt, BuildOutcome, ExecutionClass, GrantRecord, IsolationPolicy, JobId, MultibuildName,
    ProjectName, ResourceGrant, ResourceVector, SizingMode,
};
use obsr_model::yocto::{
    YoctoInputKind, YoctoInputRef, YoctoJobMode, YoctoJobSpec, YoctoLayerRef, YoctoSchemaVersion,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::types::Json;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use tokio::time::timeout;

const ARCH: &str = "x86_64";
const OTHER_ARCH: &str = "aarch64";
const WORKER: &str = "worker";
const LEASE: Duration = Duration::from_secs(60);
const DEADLINE: Duration = Duration::from_secs(5);
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GRANT: ResourceVector = ResourceVector {
    cpu_millis: 2000,
    memory_bytes: 1 << 30,
    disk_bytes: 2 << 30,
};

#[tokio::test]
async fn late_yocto_badhost_uses_the_generation_at_claim() {
    let f = Fixture::new().await;
    let id = f.schedule(ARCH, 1, f.primary, 0, 1.0).await;
    sqlx::query(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                              host_labels, worker_version, protocol_revision, slots, badhost_generation)
         VALUES ($1, $1, 'pool', $2, ARRAY[$2::text], 'kvm', '{}', 'test', 2, 1, 7)",
    )
    .bind(WORKER)
    .bind(ARCH)
    .execute(f.pool())
    .await
    .expect("register the Yocto worker");
    let lease = f.first_claim(ARCH).await.expect("first claim").item.lease;
    let mut tx = f.pool().begin().await.expect("begin worker clear");
    PgWorkers
        .clear_badhost(&mut tx, WORKER)
        .await
        .expect("clear badhost");
    tx.commit()
        .await
        .expect("commit clear before accepting the old result");
    let mut tx = f.pool().begin().await.expect("begin Yocto settlement");
    PgBuildJobs
        .commit_yocto_result(
            &mut tx,
            f.shard,
            lease,
            YoctoCommit {
                outcome: &BuildOutcome::BadHost,
                manifest: &[],
                output: None,
                telemetry: None,
                resolution: None,
            },
        )
        .await
        .expect("clear did not fence the active lease");
    tx.commit().await.expect("settle the lease");
    let penalized_generation: Option<i64> = sqlx::query_scalar(
        "SELECT (badhost_generations ->> $2::text)::bigint FROM build_jobs WHERE id = $1",
    )
    .bind(id.get())
    .bind(WORKER)
    .fetch_one(f.pool())
    .await
    .expect("read the generation penalized by the late result");
    assert_eq!(penalized_generation, Some(7));
    let claim = f
        .first_claim(ARCH)
        .await
        .expect("the late result does not penalize the current generation");
    assert_eq!(claim.item.lease.job.id, id);
    assert_eq!(
        claim.item.lease.job.attempt.get(),
        lease.job.attempt.get() + 1,
    );
    f.db.close().await;
}

#[tokio::test]
async fn queues_reservations_resume_and_retry_use_the_correct_kind_and_scope() {
    let f = Fixture::new().await;
    let yocto = f.schedule(ARCH, 1, f.primary, 0, 0.0).await;
    let package = f.package().await;
    sqlx::query(
        "WITH pkg AS (
             INSERT INTO packages (project_id, name) VALUES ($1, '_yocto_build') RETURNING id
         ), editor AS (
             INSERT INTO users (login) VALUES ('editor') RETURNING id
         )
         INSERT INTO resource_policies (project_id, package_id, isolation_policy,
                                        worker_pool, updated_by)
         SELECT $1, NULL, 'vm', 'composition-pool', id FROM editor
         UNION ALL SELECT $1, pkg.id, 'kvm', 'package-pool', editor.id FROM pkg, editor",
    )
    .bind(f.project)
    .execute(f.pool())
    .await
    .expect("override policy at the composition and a colliding package");
    sqlx::query(
        "UPDATE build_jobs SET badhosts = jsonb_build_object($2::text, clock_timestamp() + interval '24 hours')
         WHERE id = $1",
    )
    .bind(yocto.get())
    .bind(WORKER)
    .execute(f.pool())
    .await
    .expect("exclude the worker from the Yocto job");

    let selector = selector(ARCH);
    assert!(
        f.queue.has_claimable_yocto(&selector.arch).await.unwrap(),
        "wakeup hints are not worker-specific"
    );
    assert!(
        f.queue
            .claim_yocto_priced(
                &selector,
                LEASE,
                WORKER,
                &mut MatchCursor::default(),
                &caps(),
                |_| panic!("the package and the penalized Yocto job are not candidates"),
            )
            .await
            .unwrap()
            .is_none()
    );

    let mut tx = f.pool().begin().await.unwrap();
    let now: OffsetDateTime = sqlx::query_scalar(
        "INSERT INTO workers (worker_id, auth_subject, pool, host_arch, build_arches, sandbox,
                              host_labels, worker_version, protocol_revision, slots)
         VALUES ($1, $1, 'pool', $2, ARRAY[$2::text], 'kvm', '{}', 'test', 2, 1)
         RETURNING clock_timestamp()",
    )
    .bind(WORKER)
    .bind(ARCH)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let request = ReservationRequest {
        worker_id: WORKER,
        worker_incarnation: None,
        job_id: yocto,
        reserved: GRANT,
        starts_at: now,
        expires_at: now + time::Duration::minutes(1),
    };
    // Use an unpenalized Yocto row to isolate the kind filter.
    let other = f.schedule(ARCH, 2, f.primary, 0, -1.0).await;
    assert!(
        reservations::reserve(
            &mut tx,
            &ReservationRequest {
                job_id: other,
                ..request
            }
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        reservations::reserve(
            &mut tx,
            &ReservationRequest {
                job_id: package,
                ..request
            }
        )
        .await
        .unwrap()
        .is_some()
    );
    tx.commit().await.unwrap();

    sqlx::query(
        "INSERT INTO package_resource_profiles
             (repository_id, arch, package_name, model_version, samples)
         VALUES ($1, 'x86_64', '_yocto_build:1', 2, '[]'),
                ($1, 'aarch64', '_yocto_build:2', 3, '[]')",
    )
    .bind(f.repository)
    .execute(f.pool())
    .await
    .expect("seed exact and sibling profiles keyed by the persisted synthetic names");
    let mut claimed = f.queue.claim(&selector, 2, LEASE, WORKER).await.unwrap();
    assert_eq!(claimed.len(), 1);
    let package_claim = claimed.pop().unwrap();
    assert_eq!(package_claim.item.lease.job.id, package);
    assert_eq!(package_claim.item.buildinfo, "<buildinfo/>");
    let lease = f
        .queue
        .claim_yocto_priced(
            &selector,
            LEASE,
            "another-worker",
            &mut MatchCursor::default(),
            &caps(),
            |page| {
                let first = &page[0];
                assert_eq!(first.candidate.id, yocto);
                assert_eq!(first.candidate.package_name, "_yocto_build:1");
                assert_eq!(first.candidate.profile.as_ref().unwrap().model_version, 2);
                let sibling = &page[1].candidate;
                assert_eq!(sibling.id, other);
                assert!(sibling.profile.is_none());
                assert_eq!(sibling.sibling_profile.as_ref().unwrap().model_version, 3);
                assert_eq!(first.candidate.policy.isolation_policy, IsolationPolicy::Vm);
                assert_eq!(
                    first.candidate.policy.worker_pool.as_deref(),
                    Some("composition-pool"),
                );
                let domain = first.domain.as_ref().unwrap();
                assert_eq!((domain.id, domain.name.as_str()), (f.primary, "limited"));
                Some((first.candidate.id, grant()))
            },
        )
        .await
        .unwrap()
        .unwrap()
        .item
        .lease;
    let mut conn = f.pool().acquire().await.unwrap();
    assert_eq!(
        PgBuildJobs
            .active_leases_for_worker(&mut conn, "another-worker")
            .await
            .unwrap(),
        vec![lease],
    );
    let retry = PgBuildJobs
        .retry_context(&mut conn, lease.job)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retry.grant.attempt, 1);
    assert_eq!(retry.worker_id, "another-worker");
    assert!(retry.badhosts.contains(WORKER));
    assert_eq!(retry.policy.isolation_policy, IsolationPolicy::Vm);
    assert_eq!(
        retry.policy.worker_pool.as_deref(),
        Some("composition-pool")
    );
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn racing_claims_recheck_the_frozen_domain_limit_and_retry_the_page() {
    let f = Fixture::new().await;
    let primary = f.schedule(ARCH, 1, f.primary, 0, 10.0).await;
    let fallback = f.schedule(ARCH, 2, f.fallback, 0, 0.0).await;
    let other_primary = f.schedule(OTHER_ARCH, 1, f.primary, 0, 10.0).await;
    let other_fallback = f.schedule(OTHER_ARCH, 2, f.fallback, 0, 0.0).await;
    let mut lock = f.pool().begin().await.unwrap();
    advisory::xact_lock(&mut lock, "yocto-domain-dispatch", &f.primary.to_string())
        .await
        .unwrap();
    let (ready, mut selections) = mpsc::unbounded_channel();
    let claim = |arch, expected| {
        let ready = &ready;
        let f = &f;
        async move {
            let mut first = true;
            f.queue
                .claim_yocto_priced(
                    &selector(arch),
                    LEASE,
                    arch,
                    &mut MatchCursor::default(),
                    &caps(),
                    |page| {
                        let id = page[0].candidate.id;
                        if first {
                            // Both statements have prefiltered their pages before either
                            // is allowed to acquire the write-domain lock.
                            assert_eq!(id, expected);
                            ready.send(()).unwrap();
                            first = false;
                        }
                        Some((id, grant()))
                    },
                )
                .await
                .unwrap()
                .map(|claim| claim.item.lease.job.id)
        }
    };
    let release = async {
        // Do not allow either assignment until both selected the capped domain.
        for _ in 0..2 {
            selections.recv().await.unwrap();
        }
        lock.commit().await.unwrap();
    };
    let (a, b, ()) = timeout(DEADLINE, async {
        tokio::join!(
            claim(ARCH, primary),
            claim(OTHER_ARCH, other_primary),
            release
        )
    })
    .await
    .expect("both claims finish after contending for the domain lock");
    let remaining = match (a.unwrap(), b.unwrap()) {
        (a, b) if a == primary && b == other_fallback => (ARCH, fallback),
        (a, b) if a == fallback && b == other_primary => (OTHER_ARCH, other_fallback),
        claims => panic!("one claim must have changed domain, got {claims:?}"),
    };

    sqlx::query("UPDATE yocto_projects SET domain_id = $2 WHERE project_id = $1")
        .bind(f.project)
        .bind(f.fallback)
        .execute(f.pool())
        .await
        .unwrap();
    let claim = f.first_claim(remaining.0).await.unwrap();
    // The current project domain no longer matches the frozen write domain.
    // Its active primary job still consumes the named override, and the
    // fallback's default cap of two still admits this second job there.
    assert_eq!(claim.item.lease.job.id, remaining.1);
    assert!(f.first_claim(ARCH).await.is_none());
    assert!(f.first_claim(OTHER_ARCH).await.is_none());
    f.db.close().await;
}

#[tokio::test]
async fn precise_wave_preserves_each_jobs_frozen_payload_through_claim() {
    let f = Fixture::new().await;
    let target = f.target(ARCH);
    let epoch = f.epoch(ARCH);
    let plan_id = f.plan(&["recipe:variant", "other"]).await;
    let mut tx = f.pool().begin().await.unwrap();
    let context: String = sqlx::query_scalar(
        "UPDATE yocto_targets t SET current_plan_id = p.id, requested_generation = p.generation
         FROM yocto_plans p JOIN yocto_contexts c ON c.id = p.context_id
         WHERE p.id = $1 AND t.repository_id = p.repository_id AND t.arch = p.arch
         RETURNING c.digest",
    )
    .bind(plan_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let mut execution = yocto_execution();
    execution.context_digest = context.parse().unwrap();
    execution.domain_chain = vec![f.fallback];
    execution.targets = vec!["recipe-variant:do_populate_sysroot".into()];
    let first = YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id,
        mode: YoctoJobMode::Precise,
        mode_reason: None,
        execution: Some(execution),
        inputs: vec![YoctoInputRef {
            domain: f.fallback,
            kind: YoctoInputKind::Sstate,
            path: "ab/sstate-object".into(),
            sha256: DIGEST.parse().unwrap(),
        }],
        ignore_sstate: vec!["recipe-variant".into()],
        check_disabled_units: vec![],
    };
    let mut second = first.clone();
    second.execution.as_mut().unwrap().targets = vec!["other:do_package".into()];
    second.inputs[0].path = "cd/other-sstate-object".into();
    second.ignore_sstate = vec!["other".into()];
    let specs = [first, second];
    let units: [MultibuildName; 2] = ["recipe:variant", "other"].map(|name| name.parse().unwrap());
    let wave: [_; 2] = std::array::from_fn(|index| {
        (
            YoctoWaveJob {
                job_name: ["first", "second"][index],
                units: std::slice::from_ref(&units[index]),
                dispatch_score: 0.0,
            },
            &specs[index],
        )
    });
    let ids = enqueue_precise_wave(&mut tx, &epoch, &target, &wave)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(ids.len(), 2);
    let mut conn = f.pool().acquire().await.unwrap();
    for ((id, spec), unit) in ids.into_iter().zip(specs).zip(units) {
        let saved: Json<YoctoJobSpec> =
            sqlx::query_scalar("SELECT task_spec FROM build_jobs WHERE id = $1")
                .bind(id.get())
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        assert_eq!(saved.0, spec);
        let claim = f
            .queue
            .claim_yocto_priced(
                &selector(ARCH),
                LEASE,
                WORKER,
                &mut MatchCursor::default(),
                &caps(),
                |page| {
                    page.iter()
                        .find(|entry| entry.candidate.id == id)
                        .map(|_| (id, grant()))
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claim.item.lease.job.id, id);
        let assignment = PgBuildJobs
            .yocto_assignment(&mut conn, claim.item.lease)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(assignment.task_spec, spec);
        assert_eq!(assignment.units, [(unit, "fixture-recipe".to_owned())]);
    }
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn frozen_check_projection_preserves_legacy_empty_and_disabled_payloads_on_retry() {
    let f = Fixture::new().await;
    let (leader, fence) = f.reaper().await;
    let selector = selector(ARCH);
    let cases = [
        (f.primary, None, FrozenCheck::Enabled),
        (f.fallback, Some(json!([])), FrozenCheck::Enabled),
        (
            f.fallback,
            Some(json!(["alpha:variant", "beta"])),
            FrozenCheck::Disabled(CheckFormat::Yocto),
        ),
    ];

    for (slot, (domain, units, expected)) in (1..).zip(cases) {
        let id = f.schedule(ARCH, slot, domain, 0, 0.0).await;
        f.set_task_field(id, &["check_disabled_units"], units).await;
        let frozen: Json<Value> =
            sqlx::query_scalar("SELECT task_spec FROM build_jobs WHERE id = $1")
                .bind(id.get())
                .fetch_one(f.pool())
                .await
                .unwrap();

        let mut waiting = None;
        f.queue
            .refresh_yocto_wait_reasons(&fence, None, 10, &caps(), |job| {
                assert_eq!(job.domain.as_ref().map(|domain| domain.id), Some(domain));
                waiting = Some((job.id, job.check));
                None
            })
            .await
            .unwrap();
        assert_eq!(waiting, Some((id, expected)));

        for attempt in 1..=2 {
            let lease = f
                .queue
                .claim_yocto_priced(
                    &selector,
                    LEASE,
                    WORKER,
                    &mut MatchCursor::default(),
                    &caps(),
                    |page| {
                        let entry = &page[0];
                        assert_eq!(entry.candidate.id, id);
                        assert_eq!(entry.candidate.check, expected);
                        assert_eq!(entry.domain.as_ref().map(|domain| domain.id), Some(domain));
                        Some((id, grant()))
                    },
                )
                .await
                .unwrap()
                .expect("lease a valid frozen task spec")
                .item
                .lease;
            assert_eq!(lease.job.attempt, Attempt::new(attempt));
            if attempt == 1 {
                assert!(expire_build_job_lease(f.pool(), id).await.unwrap());
                assert_eq!(f.queue.requeue_expired(&fence, 1).await.unwrap(), 1);
            }
            let unchanged: bool =
                sqlx::query_scalar("SELECT task_spec = $2 FROM build_jobs WHERE id = $1")
                    .bind(id.get())
                    .bind(&frozen)
                    .fetch_one(f.pool())
                    .await
                    .unwrap();
            assert!(unchanged, "attempt {attempt} rewrote the frozen task spec");
        }
    }
    drop(leader);
    f.db.close().await;
}

#[tokio::test]
async fn invalid_frozen_checks_are_diagnosable_but_never_priced() {
    let f = Fixture::new().await;
    let malformed = [
        (&["check_disabled_units"][..], Some(json!("alpha"))),
        (&["check_disabled_units"], Some(json!(null))),
        (&["check_disabled_units"], Some(json!([3]))),
        (&["check_disabled_units"], Some(json!(["bad/unit"]))),
        (&["check_disabled_units"], Some(json!(["alpha", "alpha"]))),
        (&["check_disabled_units"], Some(json!(["beta", "alpha"]))),
        (&["execution", "domain_chain"], Some(json!([]))),
        (&["execution", "domain_chain"], Some(json!([0]))),
        (&["execution", "domain_chain"], Some(json!(["not an ID"]))),
        (&["execution"], None),
        (&["version"], None),
        (&["version"], Some(json!(2))),
    ];
    let mut expected = Vec::new();
    for (slot, (path, value)) in (1..).zip(malformed) {
        let id = f.schedule(ARCH, slot, f.primary, 0, 10.0).await;
        f.set_task_field(id, path, value).await;
        expected.push((id, FrozenCheck::Invalid));
    }
    let removed = f.schedule(ARCH, 100, f.fallback, 0, 0.0).await;
    sqlx::query("DELETE FROM yocto_domains WHERE id = $1")
        .bind(f.fallback)
        .execute(f.pool())
        .await
        .expect("remove an unreferenced domain after freezing its ID");
    expected.push((removed, FrozenCheck::Enabled));

    let (leader, fence) = f.reaper().await;
    let mut waiting = Vec::new();
    f.queue
        .refresh_yocto_wait_reasons(&fence, None, 32, &caps(), |job| {
            waiting.push((job.id, job.check));
            if job.id == removed {
                assert!(job.domain.is_none());
                assert!(!job.domain_full);
            }
            None
        })
        .await
        .expect("diagnose corrupt persisted jobs without aborting the page");
    assert_eq!(waiting, expected);

    let mut priced = Vec::new();
    let claim = f
        .queue
        .claim_yocto_priced(
            &selector(ARCH),
            LEASE,
            WORKER,
            &mut MatchCursor::default(),
            &caps(),
            |page| {
                for entry in page {
                    priced.push((entry.candidate.id, entry.candidate.check));
                    assert!(entry.domain.is_none());
                }
                Some((removed, grant()))
            },
        )
        .await
        .expect("reject the attempt to select the removed domain");
    assert_eq!(priced, [(removed, FrozenCheck::Enabled)]);
    assert!(claim.is_none());
    drop(leader);
    f.db.close().await;
}

#[tokio::test]
async fn rejected_high_score_yocto_rows_do_not_charge_or_block_later_pages() {
    let f = Fixture::new().await;
    let invalid = f.schedule(ARCH, 1, f.primary, 0, 10.0).await;
    f.set_task_field(invalid, &["check_disabled_units"], Some(json!([false])))
        .await;
    // Fill a raw scan budget (4096), plus another whole rejected page (64).
    sqlx::query(
        "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
                                 srcmd5, versrel, bcnt, epoch, kind, task_spec, dispatch_score)
         SELECT repository_id, arch, '_yocto_build:rejected-' || n, repo_shard_id, job_name,
                srcmd5, versrel, bcnt, epoch, kind, task_spec, dispatch_score
         FROM build_jobs CROSS JOIN generate_series(1, 4159) AS rejected(n)
         WHERE id = $1",
    )
    .bind(invalid.get())
    .execute(f.pool())
    .await
    .expect("seed higher-scored jobs with corrupt task specs");
    let eligible = f.schedule(ARCH, 2, f.primary, 0, 0.0).await;
    let selector = selector(ARCH);
    let mut cursor = MatchCursor::default();
    assert!(
        f.queue
            .claim_yocto_priced(&selector, LEASE, WORKER, &mut cursor, &caps(), |_| {
                panic!("a raw scan full of invalid rows must not ask for a grant")
            })
            .await
            .unwrap()
            .is_none()
    );
    let claim = f
        .queue
        .claim_yocto_priced(&selector, LEASE, WORKER, &mut cursor, &caps(), |page| {
            let [entry] = page else {
                panic!("only the lower-scored valid job may be priced");
            };
            assert_eq!(entry.candidate.id, eligible);
            Some((eligible, grant()))
        })
        .await
        .unwrap()
        .expect("resume past the scan budget and skip another rejected page");
    assert_eq!(claim.item.lease.job.id, eligible);
    let charged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM build_jobs
         WHERE dispatch_score > 0
           AND (state <> 'scheduled' OR attempt <> 0 OR lease_id IS NOT NULL
                OR resource_grant IS NOT NULL)",
    )
    .fetch_one(f.pool())
    .await
    .unwrap();
    assert_eq!(
        charged, 0,
        "rejected jobs must remain unleased and uncharged"
    );
    f.db.close().await;
}

#[tokio::test]
async fn assignment_checks_routes_membership_and_the_exact_live_lease() {
    let f = Fixture::new().await;
    let first = f.schedule(ARCH, 1, f.primary, 0, -1.0).await;
    let units = ["recipe:variant"];
    let plan = f.plan(&units).await;
    let id = f.schedule(ARCH, 2, f.primary, plan, 0.0).await;
    f.pin_units(id, plan, &units).await;

    let target = f.target(ARCH);
    let name = "recipe:variant".parse().unwrap();
    let mut conn = f.pool().acquire().await.unwrap();
    let rows = yocto_control_jobs(&mut conn, &target, Some(&name), 1)
        .await
        .unwrap();
    assert_eq!(
        rows[0].job.id, id,
        "filter by unit before applying the limit"
    );
    assert_eq!(rows[0].package_name, "_yocto_build:2");
    let unfiltered = yocto_control_jobs(&mut conn, &target, None, 1)
        .await
        .unwrap();
    assert_eq!(unfiltered[0].job.id, first);
    let preflight = PgBuildJobs
        .yocto_assignment_preflight(&mut conn, rows[0].job)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(preflight.units, vec![(name, "fixture-recipe".to_owned())]);
    assert_eq!(preflight.storage_urls.len(), 2);
    assert_eq!(
        preflight.storage_urls[&"obsr:bitbake".parse::<ProjectName>().unwrap()],
        "https://bitbake.example",
    );
    assert_eq!(
        preflight.storage_urls[&"obsr:layer".parse::<ProjectName>().unwrap()],
        "https://layer.example",
    );
    assert!(!format!("{preflight:?}").contains(".example"));

    let lease = f.first_claim(ARCH).await.unwrap().item.lease;
    assert_eq!(
        PgBuildJobs
            .yocto_assignment(&mut conn, lease)
            .await
            .unwrap(),
        Some(preflight),
    );
    assert!(
        PgBuildJobs
            .yocto_assignment_preflight(&mut conn, lease.job)
            .await
            .unwrap()
            .is_none()
    );
    let mut tx = f.pool().begin().await.unwrap();
    assert!(matches!(
        PgBuildJobs
            .fail_unassignable(&mut tx, &f.epoch(ARCH), lease.job, "active")
            .await,
        Err(BuildError::Fenced),
    ));
    tx.rollback().await.unwrap();
    assert!(expire_build_job_lease(f.pool(), id).await.unwrap());
    assert!(
        PgBuildJobs
            .yocto_assignment(&mut conn, lease)
            .await
            .unwrap()
            .is_none()
    );
    drop(conn);
    f.db.close().await;
}

#[tokio::test]
async fn kill_requires_the_building_attempt_and_its_only_pinned_unit() {
    let f = Fixture::new().await;
    let units = ["recipe:variant"];
    let plan = f.plan(&units).await;
    let id = f.schedule(ARCH, 0, f.primary, plan, 0.0).await;
    f.pin_units(id, plan, &units).await;
    let target = f.target(ARCH);
    let epoch = f.epoch(ARCH);
    let unit = units[0].parse().unwrap();
    let scheduled = JobAttempt {
        id,
        attempt: Attempt::new(0),
    };

    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        kill_building_job(&mut tx, &epoch, &target, &unit, scheduled)
            .await
            .unwrap(),
        None,
        "a scheduled job must not be cancelled"
    );
    tx.commit().await.unwrap();

    let lease = f.first_claim(ARCH).await.unwrap().item.lease;
    assert_eq!(lease.job.id, id);
    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        kill_building_job(&mut tx, &epoch, &target, &unit, lease.job)
            .await
            .unwrap(),
        None,
        "a dispatched job must not be cancelled"
    );
    tx.commit().await.unwrap();

    let wrong_unit = "recipe:other".parse().unwrap();
    let mut tx = f.pool().begin().await.unwrap();
    PgBuildJobs.mark_started(&mut tx, lease).await.unwrap();
    for (unit, job) in [(&wrong_unit, lease.job), (&unit, scheduled)] {
        assert_eq!(
            kill_building_job(&mut tx, &epoch, &target, unit, job)
                .await
                .unwrap(),
            None
        );
    }
    tx.commit().await.unwrap();

    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        PgBuildJobs
            .renew(&mut tx, lease, LEASE)
            .await
            .unwrap()
            .cancel,
        None
    );
    tx.commit().await.unwrap();

    for changed in [true, false] {
        let mut tx = f.pool().begin().await.unwrap();
        assert_eq!(
            kill_building_job(&mut tx, &epoch, &target, &unit, lease.job)
                .await
                .unwrap(),
            Some(CancelOutcome::Requested {
                mode: CancelMode::Kill,
                changed,
            })
        );
        tx.commit().await.unwrap();
    }
    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        PgBuildJobs
            .renew(&mut tx, lease, LEASE)
            .await
            .unwrap()
            .cancel,
        Some(CancelMode::Kill)
    );
    tx.commit().await.unwrap();
    f.db.close().await;
}

#[tokio::test]
async fn kill_cannot_cancel_a_batch_shared_by_multiple_yocto_units() {
    let f = Fixture::new().await;
    let units = ["recipe:variant", "another-recipe"];
    let plan = f.plan(&units).await;
    let id = f.schedule(ARCH, 0, f.primary, plan, 0.0).await;
    f.pin_units(id, plan, &units).await;
    let target = f.target(ARCH);
    let epoch = f.epoch(ARCH);
    let lease = f.first_claim(ARCH).await.unwrap().item.lease;
    assert_eq!(lease.job.id, id);

    let mut tx = f.pool().begin().await.unwrap();
    PgBuildJobs.mark_started(&mut tx, lease).await.unwrap();
    for unit in units {
        let unit = unit.parse().unwrap();
        assert_eq!(
            kill_building_job(&mut tx, &epoch, &target, &unit, lease.job)
                .await
                .unwrap(),
            None
        );
    }
    tx.commit().await.unwrap();

    let mut tx = f.pool().begin().await.unwrap();
    assert_eq!(
        PgBuildJobs
            .renew(&mut tx, lease, LEASE)
            .await
            .unwrap()
            .cancel,
        None
    );
    tx.commit().await.unwrap();
    f.db.close().await;
}

#[tokio::test]
async fn legacy_rows_never_get_leases_and_unassignable_failure_is_fenced() {
    let f = Fixture::new().await;
    let legacy = f.schedule(ARCH, 1, f.primary, 0, 0.0).await;
    sqlx::query("UPDATE build_jobs SET task_spec = task_spec - 'execution' WHERE id = $1")
        .bind(legacy.get())
        .execute(f.pool())
        .await
        .expect("simulate a queued job from an earlier schema");
    let job = JobAttempt {
        id: legacy,
        attempt: Attempt::new(0),
    };
    let mut tx = f.pool().begin().await.unwrap();
    assert!(matches!(
        PgBuildJobs.yocto_assignment_preflight(&mut tx, job).await,
        Err(BuildError::InvalidInput),
    ));
    assert!(
        f.queue
            .claim_yocto_priced(
                &selector(ARCH),
                LEASE,
                WORKER,
                &mut MatchCursor::default(),
                &caps(),
                |_| panic!("a job without execution context must not be priced"),
            )
            .await
            .unwrap()
            .is_none()
    );
    let epoch = f.epoch(ARCH);
    let wrong = JobAttempt {
        attempt: Attempt::new(1),
        ..job
    };
    assert!(matches!(
        PgBuildJobs
            .fail_unassignable(&mut tx, &epoch, wrong, "legacy")
            .await,
        Err(BuildError::Fenced),
    ));
    for invalid in [String::new(), "x".repeat(1025)] {
        assert!(matches!(
            PgBuildJobs
                .fail_unassignable(&mut tx, &epoch, job, &invalid)
                .await,
            Err(BuildError::InvalidInput),
        ));
    }
    PgBuildJobs
        .fail_unassignable(&mut tx, &epoch, job, "missing execution context")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let mut tx = f.pool().begin().await.unwrap();
    assert!(matches!(
        PgBuildJobs
            .fail_unassignable(&mut tx, &epoch, job, "legacy")
            .await,
        Err(BuildError::Fenced),
    ));
    let failed = PgBuildJobs
        .yocto_job(&mut tx, legacy)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.state, BuildJobState::Failed);
    assert_eq!(failed.job, job);
    let (reason, finished): (String, bool) = sqlx::query_as(
        "SELECT failure_reason, finished_at IS NOT NULL FROM build_jobs WHERE id = $1",
    )
    .bind(legacy.get())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(reason, "missing execution context");
    assert!(finished);
    tx.commit().await.unwrap();
    assert!(!f.queue.has_claimable_yocto(&epoch.arch).await.unwrap());

    let unrouted = f.schedule(ARCH, 2, f.primary, 0, 0.0).await;
    sqlx::query("UPDATE projects SET deleted_at = now() WHERE name = 'obsr:layer'")
        .execute(f.pool())
        .await
        .unwrap();
    let mut conn = f.pool().acquire().await.unwrap();
    assert!(matches!(
        PgBuildJobs
            .yocto_assignment_preflight(
                &mut conn,
                JobAttempt {
                    id: unrouted,
                    attempt: Attempt::new(0)
                }
            )
            .await,
        Err(BuildError::InvalidInput),
    ));
    drop(conn);
    f.db.close().await;
}

struct Fixture {
    db: TestDb,
    queue: PgBuildJobQueue,
    repository: i64,
    project: i64,
    shard: i64,
    primary: i64,
    fallback: i64,
}

impl Fixture {
    async fn new() -> Self {
        let db = TestDb::start().await;
        let (repository, project, shard, primary, fallback) = sqlx::query_as(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'bitbake', 'https://src.internal', 'https://bitbake.example'),
                        ('src', 'layer', 'https://layer.internal', 'https://layer.example'),
                        ('repo', 'repo', 'https://repo.internal', 'https://repo.example')
                 RETURNING id, name
             ), projects AS (
                 INSERT INTO projects (name, src_shard_id, repo_shard_id)
                 SELECT p.name, src.id, repo.id
                 FROM (VALUES ('Composition', 'bitbake'), ('obsr:bitbake', 'bitbake'),
                              ('obsr:layer', 'layer')) AS p(name, shard)
                 JOIN shards src ON src.name = p.shard CROSS JOIN shards repo
                 WHERE repo.name = 'repo' RETURNING id, name, repo_shard_id
             ), domains AS (
                 INSERT INTO yocto_domains (name) VALUES ('limited'), ('fallback') RETURNING id, name
             ), composition AS (
                 INSERT INTO yocto_projects (project_id, role, domain_id)
                 SELECT p.id, 'composition', d.id FROM projects p CROSS JOIN domains d
                 WHERE p.name = 'Composition' AND d.name = 'limited'
             ), repo AS (
                 INSERT INTO repositories (project_id, name)
                 SELECT id, 'standard' FROM projects WHERE name = 'Composition' RETURNING id, project_id
             ), arches AS (
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT repo.id, a.name, a.position FROM repo
                 CROSS JOIN (VALUES ('x86_64', 0), ('aarch64', 1)) AS a(name, position)
             ), targets AS (
                 INSERT INTO yocto_targets (repository_id, arch) SELECT id, 'x86_64' FROM repo
             ), epochs AS (
                 INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
                 VALUES ('scheduler:x86_64', 1, 'scheduler', clock_timestamp()),
                        ('scheduler:aarch64', 1, 'scheduler', clock_timestamp())
             )
             SELECT repo.id, p.id, p.repo_shard_id, primary_domain.id, fallback_domain.id
             FROM repo JOIN projects p ON p.id = repo.project_id
             CROSS JOIN domains primary_domain CROSS JOIN domains fallback_domain
             WHERE primary_domain.name = 'limited' AND fallback_domain.name = 'fallback'",
        )
        .fetch_one(db.db().pool())
        .await
        .expect("seed composition, source projects, and two write domains");
        let queue = PgBuildJobQueue::new(db.db());
        Self {
            db,
            queue,
            repository,
            project,
            shard,
            primary,
            fallback,
        }
    }

    fn pool(&self) -> &PgPool {
        self.db.db().pool()
    }

    async fn reaper(&self) -> (Leadership, ReaperEpoch) {
        let leader = LeaderElector::new(self.db.db())
            .acquire(ReaperEpoch::ELECTION_NAME, "yocto-frozen-check-test")
            .await
            .expect("elect reaper")
            .expect("become reaper");
        let fence = ReaperEpoch {
            epoch: leader.epoch(),
        };
        (leader, fence)
    }

    async fn set_task_field(&self, id: JobId, path: &[&str], value: Option<Value>) {
        sqlx::query(
            "UPDATE build_jobs SET task_spec = CASE WHEN $3::jsonb IS NULL
                 THEN task_spec #- $2::text[] ELSE jsonb_set(task_spec, $2, $3) END
             WHERE id = $1",
        )
        .bind(id.get())
        .bind(path)
        .bind(value.map(Json))
        .execute(self.pool())
        .await
        .expect("simulate a task spec persisted by an older or faulty scheduler");
    }

    fn target(&self, arch: &str) -> Target {
        Target {
            repository_id: self.repository,
            arch: arch.parse().expect("valid fixture target architecture"),
        }
    }

    fn epoch(&self, arch: &str) -> SchedulerEpoch {
        SchedulerEpoch {
            arch: self.target(arch).arch,
            epoch: 1,
        }
    }

    async fn schedule(&self, arch: &str, slot: u32, domain: i64, plan: i64, score: f64) -> JobId {
        let mut execution = yocto_execution();
        execution.domain_chain = vec![domain];
        execution.layers = vec![YoctoLayerRef {
            project: "obsr:layer".parse().expect("valid fixture layer project"),
            snapshot_id: 2,
            commit: execution.bitbake.commit.clone(),
            subdir: None,
            mount: "meta".into(),
        }];
        let spec = YoctoJobSpec {
            version: YoctoSchemaVersion::V1,
            plan_id: plan.max(1),
            mode: if slot == 0 {
                YoctoJobMode::Batch
            } else {
                YoctoJobMode::Precise
            },
            mode_reason: None,
            execution: Some(execution),
            inputs: vec![],
            ignore_sstate: vec![],
            check_disabled_units: vec![],
        };
        let mut tx = self.pool().begin().await.expect("begin Yocto job creation");
        let id = PgBuildJobs
            .create_yocto(
                &mut tx,
                &self.epoch(arch),
                NewYoctoBuildJob {
                    target: &self.target(arch),
                    slot,
                    job_name: "yocto-build",
                    plan_digest: &DIGEST.parse().expect("valid fixture plan digest"),
                    task_spec: &spec,
                    dispatch_score: score,
                },
            )
            .await
            .expect("schedule Yocto fixture job");
        tx.commit().await.expect("publish Yocto fixture job");
        id
    }

    async fn first_claim(&self, arch: &str) -> Option<Claim<YoctoClaim>> {
        self.queue
            .claim_yocto_priced(
                &selector(arch),
                LEASE,
                WORKER,
                &mut MatchCursor::default(),
                &caps(),
                |page| Some((page[0].candidate.id, grant())),
            )
            .await
            .expect("claim first eligible Yocto job")
    }

    async fn package(&self) -> JobId {
        let id = sqlx::query_scalar(
            "INSERT INTO build_jobs (repository_id, arch, package_name, repo_shard_id, job_name,
                                     srcmd5, versrel, bcnt, buildinfo, epoch)
             VALUES ($1, $2, 'pkg', $3, 'package-job', $4, '1-1', 1, '<buildinfo/>', 1)
             RETURNING id",
        )
        .bind(self.repository)
        .bind(ARCH)
        .bind(self.shard)
        .bind("0123456789abcdef0123456789abcdef")
        .fetch_one(self.pool())
        .await
        .expect("insert ordinary package job");
        JobId::new(id)
    }

    async fn plan(&self, units: &[&str]) -> i64 {
        sqlx::query_scalar(
            "WITH context AS (
                 INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
                 VALUES ($1, $2, $3, '{}') RETURNING id
             ), task AS (
                 INSERT INTO yocto_tasks (kind, context_id, repository_id, arch, state,
                                          max_attempts, attempt, generation, settled_at, output)
                 SELECT 'plan', id, $1, $2, 'succeeded', 2, 1, 1, 0, '{}' FROM context
                 RETURNING id, context_id
             ), plan AS (
                 INSERT INTO yocto_plans (context_id, repository_id, arch, epoch, generation,
                                          settled_at, task_id, blob_sha256)
                 SELECT context_id, $1, $2, 1, 1, 0, id, $3 FROM task RETURNING id
             ), plan_units AS (
                 INSERT INTO yocto_plan_units (plan_id, unit, pn, layer, recipe_path, appends, signature)
                 SELECT id, unit, 'fixture-recipe', 'layer', 'recipe.bb', '[]', $3
                 FROM plan CROSS JOIN unnest($4::text[]) AS units(unit)
             )
             SELECT id FROM plan",
        )
        .bind(self.repository)
        .bind(ARCH)
        .bind(DIGEST)
        .bind(units)
        .fetch_one(self.pool())
        .await
        .expect("insert installed plan and unit membership")
    }

    async fn pin_units(&self, id: JobId, plan: i64, units: &[&str]) {
        sqlx::query(
            "INSERT INTO yocto_job_units (job_id, plan_id, unit, expected_signature)
             SELECT $1, $2, unit, $3 FROM unnest($4::text[]) AS units(unit)",
        )
        .bind(id.get())
        .bind(plan)
        .bind(DIGEST)
        .bind(units)
        .execute(self.pool())
        .await
        .expect("pin plan units to the Yocto job");
    }
}

fn selector(arch: &str) -> BuildJobSelector {
    BuildJobSelector {
        worker_incarnation: None,
        arch: arch.parse().expect("valid fixture target architecture"),
        host_arch: arch.parse().expect("valid fixture host architecture"),
        session_id: format!("session-{arch}"),
    }
}

fn caps() -> YoctoDomainCaps {
    YoctoDomainCaps {
        default: NonZeroU32::new(2).expect("nonzero fallback capacity"),
        overrides: [("limited".into(), NonZeroU32::MIN)].into(),
    }
}

fn grant() -> GrantRecord {
    GrantRecord {
        attempt: -1,
        pool: "pool".into(),
        mode: SizingMode::Enforce,
        actual: ResourceGrant {
            charged: GRANT,
            jobs: 1,
            cpu_limit_millis: 2000,
        },
        shadow: None,
        decision: None,
        recipe_type: "bitbake".into(),
        execution_class: ExecutionClass::Kvm,
    }
}
