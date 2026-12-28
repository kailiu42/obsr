use std::time::Duration;

use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use obsr_db::{
    build::{
        SchedulerEpoch,
        jobs::{
            BuildJobRepository, BuildJobSelector, BuildJobState, JobLease, JobLocation,
            MatchCursor, NewBuildJob, PgBuildJobQueue, PgBuildJobs,
        },
        meta::meta_md5,
        resolve_target,
    },
    leader::LeaderElector,
    source::projects::{PgProjects, ProjectRepository},
    storage::{NewStorageShard, PgStorageShards, ShardDefault, StorageShardRepository},
    testing::TestRedis,
};
use obsr_model::{
    events::{AbortMode, EventPayload, RepoAbortV2, RepoAbortV4, RepoWipeV1},
    types::{JobId, Prpa},
};
use serde_json::{Value, json};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path},
};

use super::{
    Build, SourceApi, real_builds, request_with_body,
    support::{ADMIN, ui_session},
};

#[tokio::test]
async fn browser_abort_binds_only_running_jobs_and_leaves_queued_jobs_alone() -> Result<()> {
    let mut build = Build::start().await?;
    let updates = add_updates(&build).await?;
    let leader = LeaderElector::new(build.db.db())
        .acquire(
            &SchedulerEpoch::election_name(build.prpa.arch()),
            "ui-build-control",
        )
        .await?
        .context("acquire scheduler leadership")?;
    let epoch = SchedulerEpoch {
        arch: build.prpa.arch().clone(),
        epoch: leader.epoch(),
    };
    let queued = enqueue(&build, &epoch, &updates).await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let browser = Browser::login(&router, &build).await?;
    let first = build.lease;
    let mut tx = build.db.db().pool().begin().await?;
    PgBuildJobs.release(&mut tx, first).await?;
    tx.commit().await?;
    build.lease = start_job(&build, first.job.id).await?;
    let old = build.lease.job;
    assert_ne!(old.attempt, first.job.attempt);
    let running = locate(&build, old.id).await?;
    let pending = locate(&build, queued).await?;
    assert_eq!(pending.state, BuildJobState::Scheduled);

    browser.post(&router, "abortbuild", &json!({})).await?;
    let accepted = RepoAbortV4::new(
        build.prpa.clone(),
        running.target.repository_id,
        build.package.clone(),
        old.id,
        old.attempt,
    );
    assert_eq!(
        events::<RepoAbortV4>(&build).await?.as_slice(),
        std::slice::from_ref(&accepted)
    );
    assert_eq!(locate(&build, old.id).await?, running);
    assert_eq!(locate(&build, queued).await?, pending);

    // Only updates is queued now. A second POST must not leave a request that
    // could cancel either that queued job or a later standard replacement.
    build.archive(b"original attempt finished\n").await?;
    browser.post(&router, "abortbuild", &json!({})).await?;
    assert_eq!(
        events::<RepoAbortV4>(&build).await?.as_slice(),
        std::slice::from_ref(&accepted)
    );
    assert_eq!(locate(&build, queued).await?, pending);

    // No scheduler is running in this API harness. Establish a replacement
    // using the real queue and check that only a new POST selects its identity.
    let replacement_id = enqueue(&build, &epoch, &build.prpa).await?;
    let replacement = start_job(&build, replacement_id).await?.job;
    assert_ne!(replacement.id, old.id);
    assert_eq!(
        events::<RepoAbortV4>(&build).await?.as_slice(),
        std::slice::from_ref(&accepted)
    );
    browser.post(&router, "abortbuild", &json!({})).await?;
    assert_eq!(
        events::<RepoAbortV4>(&build).await?,
        [
            accepted,
            RepoAbortV4::new(
                build.prpa.clone(),
                running.target.repository_id,
                build.package.clone(),
                replacement.id,
                replacement.attempt,
            ),
        ]
    );
    assert_eq!(locate(&build, queued).await?, pending);
    drop(leader);
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn browser_restart_defers_job_creation_to_the_scheduler() -> Result<()> {
    let build = Build::start().await?;
    let (_idp, config) = SourceApi::identity().await;
    let router = build.replica(&config, None)?;
    let browser = Browser::login(&router, &build).await?;
    let id = build.lease.job.id;
    let running = locate(&build, id).await?;

    let mut expected = RepoAbortV2::new(build.prpa.project().clone(), AbortMode::Restart);
    expected.package = Some(build.package.clone());
    expected.repository = Some(build.prpa.repository().clone());
    expected.arch = Some(build.prpa.arch().clone());
    let scope = json!({ "repository": "standard", "arch": "x86_64" });
    // Repeated requests can enqueue repeated restart events, but must not
    // bypass worker cancellation by creating a second job at the HTTP layer.
    for _ in 0..2 {
        browser.post(&router, "restartbuild", &scope).await?;
        assert_eq!(locate(&build, id).await?, running);
        assert_only_job(&build, id).await?;
    }
    assert_eq!(
        events::<RepoAbortV2>(&build).await?,
        [expected.clone(), expected.clone()]
    );

    build
        .archive(b"settled before the next restart request\n")
        .await?;
    let inactive = locate(&build, id).await?;
    assert_eq!(inactive.state, BuildJobState::Done);
    browser.post(&router, "restartbuild", &scope).await?;
    assert_eq!(locate(&build, id).await?, inactive);
    assert_only_job(&build, id).await?;
    assert_eq!(
        events::<RepoAbortV2>(&build).await?,
        [expected.clone(), expected.clone(), expected]
    );
    build.close().await;
    Ok(())
}

#[tokio::test]
async fn browser_wipe_targets_one_package_without_interrupting_its_live_log() -> Result<()> {
    let (build, valkey) = tokio::join!(Build::start(), TestRedis::start());
    let build = build?;
    add_updates(&build).await?;
    let shard = MockServer::start().await;
    // The loopback read fixture has no wipe endpoint. Verify the real
    // backend's shard request here; repostore tests exercise artifact removal.
    let endpoint = shard.uri();
    let mut tx = build.db.db().pool().begin().await?;
    let repo_shard = PgStorageShards
        .list(&mut tx)
        .await?
        .into_iter()
        .find(|shard| shard.id == build.repo.shard_id())
        .context("fixture repository shard")?;
    PgStorageShards
        .register_shard(
            &mut tx,
            NewStorageShard {
                kind: repo_shard.kind,
                name: &repo_shard.name,
                internal_url: &endpoint,
                external_url: &repo_shard.external_url,
                default: ShardDefault::Keep,
            },
        )
        .await?;
    tx.commit().await?;
    Mock::given(method("POST"))
        .and(path("/v1/repo/Factory/standard/x86_64/_wipe"))
        .and(body_json(json!({ "packages": ["hello"] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "generation": 13 })))
        .expect(1)
        .mount(&shard)
        .await;

    let (_idp, config) = SourceApi::identity().await;
    let redis = valkey.redis();
    let router = build.replica(&config, Some(redis))?;
    let browser = Browser::login(&router, &build).await?;
    let job = build.lease.job;
    let running = locate(&build, job.id).await?;
    let id = job.id.to_string();
    let attempt = job.attempt.get();
    let end = redis.append_log(&id, attempt, 0, b"starting\n").await?;
    let log = real_builds::json(&router, &format!("{}?offset=0", real_builds::LOG)).await?;
    assert_eq!(log["text"], "starting\n");

    browser
        .post(
            &router,
            "wipebinaries",
            &json!({ "repository": "standard", "arch": "x86_64" }),
        )
        .await?;
    shard.verify().await;
    let mut expected = RepoWipeV1::new(build.prpa.project().clone());
    expected.package = Some(build.package.clone());
    expected.repository = Some(build.prpa.repository().clone());
    expected.arch = Some(build.prpa.arch().clone());
    assert_eq!(events::<RepoWipeV1>(&build).await?, [expected]);
    assert!(events::<RepoAbortV4>(&build).await?.is_empty());
    assert_eq!(locate(&build, job.id).await?, running);

    redis
        .append_log(&id, attempt, end, b"still building\n")
        .await?;
    let log = real_builds::json(&router, &format!("{}?offset=0", real_builds::LOG)).await?;
    assert_eq!(log["state"], "live");
    assert_eq!(log["attempt"], attempt);
    assert_eq!(log["text"], "starting\nstill building\n");
    valkey.close().await;
    build.close().await;
    Ok(())
}

struct Browser {
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(router: &Router, build: &Build) -> Result<Self> {
        SourceApi::call_on(router, Method::GET, "/source", Some(ADMIN), "")
            .await
            .assert_status(StatusCode::OK);
        let cookie = ui_session::cookie(build.db.db().pool(), "admin").await;
        let (_, body) = request_with_body(
            router,
            Request::get("/ui-api/v1/session").header(header::COOKIE, &cookie),
            Body::empty(),
            StatusCode::OK,
        )
        .await?;
        let session: Value = serde_json::from_slice(&body)?;
        let csrf = session["csrf_token"]
            .as_str()
            .context("fixture CSRF token")?;
        Ok(Self {
            cookie,
            csrf: csrf.to_owned(),
        })
    }

    async fn post(&self, router: &Router, action: &str, scope: &Value) -> Result<()> {
        let (_, body) = request_with_body(
            router,
            Request::post(format!(
                "/ui-api/v1/projects/Factory/packages/hello/{action}"
            ))
            .header(header::COOKIE, &self.cookie)
            .header("x-csrf-token", &self.csrf)
            .header(header::CONTENT_TYPE, "application/json"),
            Body::from(serde_json::to_vec(scope)?),
            StatusCode::ACCEPTED,
        )
        .await?;
        assert!(body.is_empty());
        Ok(())
    }
}

async fn events<E: EventPayload>(build: &Build) -> Result<Vec<E>> {
    let rows: Vec<(i16, Value)> =
        sqlx::query_as("SELECT version, payload FROM events WHERE kind = $1 ORDER BY id")
            .bind(E::TYPE)
            .fetch_all(build.db.db().pool())
            .await?;
    rows.into_iter()
        .map(|(version, payload)| {
            assert_eq!(u16::try_from(version)?, E::VERSION, "{}", E::TYPE);
            Ok(serde_json::from_value(payload)?)
        })
        .collect()
}

async fn locate(build: &Build, id: JobId) -> Result<JobLocation> {
    PgBuildJobs
        .locate(&mut *build.db.db().pool().acquire().await?, id)
        .await?
        .context("fixture job")
}

async fn assert_only_job(build: &Build, id: JobId) -> Result<()> {
    let jobs: Vec<i64> = sqlx::query_scalar("SELECT id FROM build_jobs ORDER BY id")
        .fetch_all(build.db.db().pool())
        .await?;
    assert_eq!(jobs, [id.get()]);
    Ok(())
}

async fn add_updates(build: &Build) -> Result<Prpa> {
    let updates: Prpa = "Factory/updates/x86_64".parse()?;
    let mut tx = build.db.db().pool().begin().await?;
    let project = PgProjects
        .get_by_name(&mut tx, build.prpa.project())
        .await?
        .context("fixture project")?;
    let mut meta = PgProjects.load_meta(&mut tx, project.id).await?;
    let mut repository = meta.children.repositories[0].clone();
    repository.name = updates.repository().clone();
    meta.children.repositories.push(repository);
    PgProjects.replace_meta(&mut tx, project.id, &meta).await?;
    tx.commit().await?;
    Ok(updates)
}

async fn enqueue(build: &Build, epoch: &SchedulerEpoch, prpa: &Prpa) -> Result<JobId> {
    let mut tx = build.db.db().pool().begin().await?;
    let target = resolve_target(&mut tx, prpa)
        .await?
        .context("build target")?;
    let id = PgBuildJobs
        .create(
            &mut tx,
            epoch,
            NewBuildJob {
                recipe_type: None,
                recipe_max_jobs: None,
                target: &target,
                package_name: &build.package,
                job_name: build.package.as_str(),
                srcmd5: &"0123456789abcdef0123456789abcdef".parse()?,
                meta: "",
                meta_md5: &meta_md5(""),
                verifymd5: None,
                rev: None,
                versrel: "1-1",
                bcnt: 1,
                reason: None,
                buildinfo: "<buildinfo/>",
                sign: false,
                dispatch_score: 0.0,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(id)
}

async fn start_job(build: &Build, id: JobId) -> Result<JobLease> {
    let db = build.db.db();
    let lease = PgBuildJobQueue::new(db)
        .claim_matching(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: build.prpa.arch().clone(),
                host_arch: build.prpa.arch().clone(),
                session_id: "replacement-session".into(),
            },
            1,
            Duration::from_secs(60),
            "replacement-worker",
            &mut MatchCursor::default(),
            |candidate| candidate.id == id,
        )
        .await?
        .pop()
        .context("claim fixture job")?
        .item
        .lease;
    let mut tx = db.pool().begin().await?;
    PgBuildJobs.mark_started(&mut tx, lease).await?;
    tx.commit().await?;
    Ok(lease)
}
