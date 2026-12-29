#[path = "support/source.rs"]
pub mod support;
#[path = "support/ui_builds.rs"]
pub mod ui_builds;
pub use support::ui_session;

use std::{num::NonZeroU16, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_api::SseOptions;
use obsr_backend::Backend;
use obsr_db::{
    build::{
        SchedulerEpoch, Target,
        jobs::{JobLease, PgBuildJobs, YoctoCommit},
    },
    redis::Redis,
    testing::{TestRedis, yocto_execution},
    yocto::{
        domains,
        plans::{self, PlanIndex},
        projects,
        results::{self, YoctoWaveJob},
        tasks::{self, Completion, TaskKind},
    },
};
use obsr_model::{
    types::{BuildOutcome, JobId},
    yocto::{
        YoctoBuildOutput, YoctoJobMode, YoctoJobSpec, YoctoPackageKind, YoctoPlanUnit,
        YoctoSchemaVersion, YoctoUnitResult, YoctoUnitStatus,
    },
};
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use support::{ADMIN, BOB, SourceApi};
use time::OffsetDateTime;
use ui_builds::Events;

const BUILD: &str = "/ui-api/v1/projects/Assembly/yocto/builds/standard/x86_64";
const EVENTS: &str = "/ui-api/v1/projects/Assembly/yocto/builds/standard/x86_64/events";
const RECIPE: &str = "linux:native";
const OTHER: &str = "image";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

async fn meta(api: &SourceApi, name: &str, inner: &str) {
    api.call(
        Method::PUT,
        &format!("/source/{name}/_meta"),
        Some(ADMIN),
        format!("<project>{inner}</project>"),
    )
    .await
    .assert_ok();
}

async fn role(api: &SourceApi, name: &str, role: &str) {
    api.call(
        Method::POST,
        &format!("/source/{name}/_yocto?cmd=setrole&role={role}"),
        Some(ADMIN),
        "",
    )
    .await
    .assert_ok();
}

async fn seed(api: &SourceApi) -> Result<(Target, i64, i64)> {
    for (project, kind) in [("Tool", "bitbake"), ("Base", "layer")] {
        meta(api, project, "").await;
        role(api, project, kind).await;
    }
    meta(
        api,
        "Assembly",
        r#"<repository name="standard"><arch>x86_64</arch></repository>"#,
    )
    .await;
    role(api, "Assembly", "composition").await;
    let mut tx = api.db().pool().begin().await?;
    let (project, repository_id) = sqlx::query_as(
        "SELECT p.id, r.id FROM projects p JOIN repositories r ON r.project_id = p.id
         WHERE p.name = 'Assembly' AND r.name = 'standard'",
    )
    .fetch_one(&mut *tx)
    .await?;
    let arch = "x86_64".parse()?;
    let target = Target {
        repository_id,
        arch,
    };
    let domain = domains::create_domain(&mut tx, "progress-fixture", None).await?;
    projects::set_domain(&mut tx, project, Some(domain.id)).await?;
    let mut context_source = Vec::new();
    for name in ["Tool", "Base"] {
        let snapshot: i64 = sqlx::query_scalar(
            "INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
             SELECT id, $2, '', repeat('a', 64) FROM projects WHERE name = $1 RETURNING id",
        )
        .bind(name)
        .bind(COMMIT)
        .fetch_one(&mut *tx)
        .await?;
        context_source.push(json!({"project": name, "snapshot_id": snapshot, "commit": COMMIT}));
    }
    let inputs = json!({
        "schema_version": 1,
        "domain_id": domain.id,
        "release": "kirkstone",
        "executor_image": format!("sha256:{}", "a".repeat(64)),
        "bitbake": &context_source[0],
        "core_project": "Base",
        "core_snapshot": &context_source[1],
        "layers": [],
        "machine": "qemux86",
        "distro": "poky",
        "targets": ["image"],
        "config_rev": 1,
        "local_conf": "",
        "revisions": {}
    });
    let context = tasks::store_context(&mut tx, &target, &"b".repeat(64).parse()?, &inputs).await?;
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at)
         VALUES ($1, 1, 'progress-test', clock_timestamp())",
    )
    .bind(SchedulerEpoch::election_name(&target.arch))
    .execute(&mut *tx)
    .await?;
    let plan = install(&mut tx, &target, context).await?;
    tx.commit().await?;
    Ok((target, plan, context))
}

async fn install(tx: &mut PgTransaction<'_>, target: &Target, context: i64) -> Result<i64> {
    let generation = plans::request(tx, target).await?;
    let epoch = epoch(target);
    let task = plans::start_plan(tx, &epoch, target, generation, context, NonZeroU16::MIN)
        .await?
        .context("start requested plan")?;
    let lease = tasks::claim(tx, TaskKind::Plan, 1, Duration::from_secs(60))
        .await?
        .pop()
        .context("claim plan")?
        .lease;
    let artifact = "c".repeat(64).parse()?;
    tasks::complete(
        tx,
        lease,
        Completion::Planned {
            blob_sha256: &artifact,
            stats: &json!({}),
        },
    )
    .await?;
    let units = [
        plan_unit(RECIPE, "linux", "recipes/linux.bb")?,
        plan_unit(OTHER, "image", "recipes/image.bb")?,
    ];
    let plan = plans::ingest(
        tx,
        &epoch,
        target,
        task,
        Some(PlanIndex {
            blob_sha256: &artifact,
            units: &units,
        }),
    )
    .await?;
    Ok(plan)
}

fn plan_unit(name: &str, pn: &str, path: &str) -> Result<YoctoPlanUnit> {
    Ok(YoctoPlanUnit {
        unit: name.parse()?,
        pn: pn.into(),
        kind: YoctoPackageKind::Recipe,
        layer: "Base".parse()?,
        recipe_path: path.parse()?,
        appends: Vec::new(),
        signature: "e".repeat(64).parse()?,
        dependencies: Vec::new(),
        missing_sstate: Vec::new(),
        downloads: Vec::new(),
        skip_reason: None,
        reason: None,
    })
}

fn epoch(target: &Target) -> SchedulerEpoch {
    SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    }
}

async fn enqueue(pool: &PgPool, target: &Target, plan_id: i64) -> Result<Vec<JobId>> {
    let mut execution = yocto_execution();
    execution.context_digest = "b".repeat(64).parse()?;
    execution.targets = vec!["linux-native".into()];
    let spec = YoctoJobSpec {
        version: YoctoSchemaVersion::V1,
        plan_id,
        mode: YoctoJobMode::Precise,
        mode_reason: None,
        execution: Some(execution.clone()),
        inputs: Vec::new(),
        ignore_sstate: Vec::new(),
        check_disabled_units: Vec::new(),
    };
    execution.targets = vec!["image".into()];
    let image_spec = YoctoJobSpec {
        execution: Some(execution),
        ..spec.clone()
    };
    let mut tx = pool.begin().await?;
    let jobs = results::enqueue_precise_wave(
        &mut tx,
        &epoch(target),
        target,
        &[
            (
                YoctoWaveJob {
                    job_name: "progress-linux",
                    units: &[RECIPE.parse()?],
                    dispatch_score: 0.0,
                },
                &spec,
            ),
            (
                YoctoWaveJob {
                    job_name: "progress-image",
                    units: &[OTHER.parse()?],
                    dispatch_score: 0.0,
                },
                &image_spec,
            ),
        ],
    )
    .await?;
    tx.commit().await?;
    Ok(jobs)
}

async fn dispatch(pool: &PgPool, job: JobId) -> Result<JobLease> {
    let (attempt, lease): (i32, i64) = sqlx::query_as(
        "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
             lease_id = nextval('build_job_lease_seq'), session_id = 'private-session',
             lease_expires_at = clock_timestamp() + interval '1 hour',
             worker_id = 'private-worker', host_arch = arch
         WHERE id = $1 AND state = 'scheduled' RETURNING attempt, lease_id",
    )
    .bind(job.get())
    .fetch_one(pool)
    .await?;
    Ok(JobLease::from_wire(
        job.get().try_into()?,
        attempt.try_into()?,
        lease.try_into()?,
    )?)
}

async fn put(
    redis: &Redis,
    lease: JobLease,
    unit: &str,
    sequence: u64,
    hits: u64,
    queries: u64,
) -> Result<()> {
    let now: i64 = OffsetDateTime::now_utc()
        .unix_timestamp_nanos()
        .div_euclid(1_000_000)
        .try_into()?;
    let sample = serde_json::to_vec(&json!({
        "unit": unit,
        "sequence": sequence,
        "completed": sequence,
        "total": 100,
        "sampled_at_ms": now,
        "expires_at_ms": now + 30_000,
        "sstate": { "hits": hits, "queries": queries }
    }))?;
    let key = format!(
        "{}:{}:{}",
        lease.job.id,
        lease.job.attempt.get(),
        lease.lease_id.get()
    );
    redis
        .put_cache("yocto-progress", 1, &key, &sample, Duration::from_secs(30))
        .await?;
    Ok(())
}

fn get(path: &str, cookie: &str) -> Request<Body> {
    Request::get(path)
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .expect("GET request")
}

async fn snapshot(api: &SourceApi, cookie: &str) -> Result<Value> {
    let response = api.send(get(BUILD, cookie)).await;
    response.assert_status(StatusCode::OK);
    assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
    Ok(serde_json::from_slice(&response.body)?)
}

async fn event(feed: &mut Events) -> Value {
    let event = feed.next("snapshot").await;
    assert!(event.id.is_empty(), "progress is not replayable");
    event.data
}

#[tokio::test]
async fn progress_is_lossy_and_fenced_by_the_current_pg_attempt() -> Result<()> {
    let cache = TestRedis::start().await;
    let redis = cache.redis();
    let api = SourceApi::configured(Some("http://repo.example.test"), |api, db| {
        let backend = Backend::connect(db.clone(), "unused")
            .expect("connect build backend")
            .with_redis(redis.clone());
        api.with_worker_components(Arc::new(backend))
            .with_sse_options(SseOptions {
                poll_interval: Duration::from_millis(30),
                ..SseOptions::default()
            })
    })
    .await;
    let cookie = api.session(BOB).await;
    let (target, plan, context) = seed(&api).await?;
    let pool = api.db().pool();
    let idle = snapshot(&api, &cookie).await?;
    assert_eq!(
        idle,
        json!({
            "plan_id": plan, "generation": 1, "dispatched": false, "jobs": [], "cache": null
        })
    );
    let jobs = enqueue(pool, &target, plan).await?;
    let linux = dispatch(pool, jobs[0]).await?;
    let image = dispatch(pool, jobs[1]).await?;
    let cold = snapshot(&api, &cookie).await?;
    assert_eq!(cold["jobs"][0]["state"], "dispatched");
    assert!(cold["jobs"][0]["progress"].is_null());
    assert!(cold["cache"].is_null());

    // An exact lease alone does not authorize a different unit. Zero
    // denominators are not reported as 0% cache effectiveness.
    put(redis, linux, RECIPE, 1, 0, 0).await?;
    put(redis, image, RECIPE, 1, 4, 4).await?;
    let zero = snapshot(&api, &cookie).await?;
    assert_eq!(zero["jobs"][0]["progress"]["unit"], RECIPE);
    assert!(zero["jobs"][1]["progress"].is_null());
    assert!(zero["cache"].is_null());

    put(redis, linux, RECIPE, 5, 1, 2).await?;
    put(redis, image, OTHER, 2, 1, 8).await?;
    let mut feed = Events::new(api.send_raw(get(EVENTS, &cookie)).await);
    let warm = event(&mut feed).await;
    assert_eq!(
        warm["cache"],
        json!({"hits": 2, "queries": 10, "ratio": 0.2})
    );
    assert_eq!(
        warm["jobs"][0],
        json!({
            "job_id": jobs[0].get(), "attempt": 1, "state": "dispatched", "cancel_requested": false,
            "progress": {"unit": RECIPE, "sequence": 5, "completed": 5, "total": 100}
        })
    );

    // The newer update in the other job forces a frame without needing a
    // timing assertion about the absence of an out-of-order frame.
    put(redis, linux, RECIPE, 4, 2, 2).await?;
    put(redis, image, OTHER, 3, 2, 8).await?;
    let ordered = event(&mut feed).await;
    assert_eq!(ordered["jobs"][0]["progress"]["sequence"], 5);
    assert_eq!(
        ordered["cache"],
        json!({"hits": 3, "queries": 10, "ratio": 0.3})
    );
    drop(feed);

    put(redis, linux, RECIPE, 6, 2, 2).await?;
    put(redis, linux, RECIPE, 7, 2, 2).await?;
    let mut feed = Events::new(api.send_raw(get(EVENTS, &cookie)).await);
    assert_eq!(event(&mut feed).await["jobs"][0]["progress"]["sequence"], 7);

    // A retry with no Redis entry must not inherit counters or sequence.
    sqlx::query(
        "UPDATE build_jobs SET state = 'scheduled', lease_id = NULL, session_id = NULL,
             lease_expires_at = NULL, worker_id = NULL, host_arch = NULL WHERE id = $1",
    )
    .bind(jobs[0].get())
    .execute(pool)
    .await?;
    let retry = dispatch(pool, jobs[0]).await?;
    let retried = event(&mut feed).await;
    assert_eq!(retried["jobs"][0]["attempt"], 2);
    assert!(retried["jobs"][0]["progress"].is_null());
    assert_eq!(
        retried["cache"],
        json!({"hits": 2, "queries": 8, "ratio": 0.25})
    );
    put(redis, retry, RECIPE, 1, 0, 1).await?;
    assert_eq!(event(&mut feed).await["jobs"][0]["progress"]["sequence"], 1);

    sqlx::query(
        "UPDATE build_jobs SET cancel_mode = 'kill', cancel_requested_at = clock_timestamp()
         WHERE id = $1",
    )
    .bind(jobs[1].get())
    .execute(pool)
    .await?;
    let cancelling = event(&mut feed).await;
    assert_eq!(cancelling["jobs"][1]["cancel_requested"], true);
    assert!(cancelling["jobs"][1]["progress"].is_null());
    assert_eq!(
        cancelling["cache"],
        json!({"hits": 0, "queries": 1, "ratio": 0.0})
    );

    let mut tx = pool.begin().await?;
    let shard = sqlx::query_scalar("SELECT repo_shard_id FROM build_jobs WHERE id = $1")
        .bind(jobs[0].get())
        .fetch_one(&mut *tx)
        .await?;
    let report = YoctoBuildOutput {
        schema_version: YoctoSchemaVersion::V1,
        units: vec![YoctoUnitResult {
            unit: RECIPE.parse()?,
            status: YoctoUnitStatus::Succeeded {
                actual_signature: "e".repeat(64).parse()?,
            },
        }],
        artifacts: Vec::new(),
    };
    PgBuildJobs
        .commit_yocto_result(
            &mut tx,
            shard,
            retry,
            YoctoCommit {
                outcome: &BuildOutcome::Succeeded,
                manifest: &[],
                output: Some(&report),
                telemetry: None,
                resolution: None,
            },
        )
        .await?;
    sqlx::query("UPDATE build_jobs SET state = 'done' WHERE id = $1")
        .bind(jobs[0].get())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let finished = event(&mut feed).await;
    assert_eq!(finished["jobs"][0]["state"], "done");
    assert!(finished["jobs"][0]["progress"].is_null());
    assert!(finished["jobs"][1]["progress"].is_null());
    assert!(
        finished["cache"].is_null(),
        "Redis still holds both discarded samples"
    );

    let mut tx = pool.begin().await?;
    let next_plan = install(&mut tx, &target, context).await?;
    tx.commit().await?;
    let switched = event(&mut feed).await;
    assert_eq!(switched["plan_id"], next_plan);
    assert_eq!(switched["jobs"], json!([]));
    assert!(switched["cache"].is_null());
    let historical = api
        .send(get(&format!("{BUILD}?plan={plan}"), &cookie))
        .await;
    historical.assert_status(StatusCode::OK);
    assert_eq!(serde_json::from_slice::<Value>(&historical.body)?, finished);
    drop(feed);
    api.close().await;
    Ok(())
}

#[tokio::test]
async fn an_idle_stream_closes_when_its_frozen_source_becomes_protected() -> Result<()> {
    let api = SourceApi::configured(Some("http://repo.example.test"), |api, _| {
        api.with_sse_options(SseOptions {
            poll_interval: Duration::from_millis(30),
            ..SseOptions::default()
        })
    })
    .await;
    let cookie = api.session(BOB).await;
    let (target, plan, _) = seed(&api).await?;
    let jobs = enqueue(api.db().pool(), &target, plan).await?;
    dispatch(api.db().pool(), jobs[0]).await?;
    let mut feed = Events::new(api.send_raw(get(EVENTS, &cookie)).await);
    let no_cache = event(&mut feed).await;
    assert_eq!(no_cache["plan_id"], plan);
    assert_eq!(no_cache["jobs"][0]["state"], "dispatched");
    assert!(no_cache["jobs"][0]["progress"].is_null());
    assert!(no_cache["cache"].is_null());

    meta(
        &api,
        "Base",
        r#"<sourceaccess><disable/></sourceaccess><repository name="layer"/>"#,
    )
    .await;
    feed.closed().await;
    for path in [BUILD, EVENTS] {
        api.send(get(path, &cookie))
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    api.close().await;
    Ok(())
}
