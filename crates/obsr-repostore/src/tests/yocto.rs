mod downloads;

use std::collections::BTreeMap;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use obsr_db::build::jobs::{JobAttempt, PgBuildJobQueue, PgBuildJobs};
use obsr_db::build::{ReaperEpoch, Target};
use obsr_db::yocto::plans::{self, PlanIndex};
use obsr_db::yocto::results::{
    YoctoImportPlan, YoctoResultState, YoctoStoredUnit, YoctoWaveJob, enqueue_wave, unit_results,
};
use obsr_db::yocto::tasks::{self, Completion, TaskKind};
use obsr_filestore::VolumePath;
use obsr_model::types::{Attempt, JobId, LeaseId, MultibuildName, ResourceTelemetry};
use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoJobMode, YoctoJobSpec, YoctoPackageKind,
    YoctoPlanOutput, YoctoPlanUnit, YoctoSchemaVersion, YoctoUnitResult, YoctoUnitStatus,
};
use obsr_storage_client::{ServiceToken, v1::MAX_UPLOAD_CHUNK_BYTES, worker::CacheClient};
use obsr_yocto::plan::{PlanGraph, PlanLimits, parse_installed_graph};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use crate::importer::yocto::PlanError;
use crate::importer::{Progress, Queue};
use crate::state::RepostoreState;
use crate::{IMPORT_CONCURRENCY, PlanCache, drain_imports};

use super::{
    BuildJobState, BuildOutcome, CommitRequest, CommitResponse, Fixture, JobLease, LeaderElector,
    Method, RepoLayout, Response, SERVICE, SchedulerEpoch, Sha256, StatusCode, bytes,
    expire_build_job_lease, file, importer, send, settlement,
};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
const ARTIFACT: &str = "deploy/foo.bin";
const FOO_META: &[u8] = br#"{"version":1,"logs":[{"unit":"foo","offset":0,"size":3}]}"#;

struct Composition {
    repo: Fixture,
    context: i64,
    epoch: SchedulerEpoch,
    graphs: BTreeMap<i64, Vec<u8>>,
}

impl Composition {
    async fn start() -> anyhow::Result<Self> {
        Self::configure(Fixture::start().await?, Some(fixture_cache()?)).await
    }

    async fn configure(mut repo: Fixture, plan_cache: Option<PlanCache>) -> anyhow::Result<Self> {
        if plan_cache.is_some() {
            // The router shares the state; configure it before rebuilding the router.
            repo.app = axum::Router::new();
            Arc::get_mut(&mut repo.store.state.0)
                .expect("fixture owns repository state")
                .plan_cache = plan_cache;
            repo.app = repo.store.router();
        }
        let leadership = LeaderElector::new(repo.db())
            .acquire(
                &SchedulerEpoch::election_name(&repo.target.arch),
                "yocto-test",
            )
            .await?
            .expect("own scheduler leadership");
        let epoch = SchedulerEpoch {
            arch: repo.target.arch.clone(),
            epoch: leadership.epoch(),
        };
        let context = Self::context_for(&repo).await?;
        Ok(Self {
            repo,
            context,
            epoch,
            graphs: BTreeMap::new(),
        })
    }

    async fn context_for(repo: &Fixture) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar(
            "WITH composition AS (
                 INSERT INTO yocto_projects (project_id, role)
                 SELECT project_id, 'composition' FROM repositories WHERE id = $1
             ), target AS (
                 INSERT INTO yocto_targets (repository_id, arch) VALUES ($1, $2)
                 RETURNING repository_id, arch
             ) INSERT INTO yocto_contexts (repository_id, arch, digest, inputs)
               SELECT repository_id, arch, $3, '{}' FROM target RETURNING id",
        )
        .bind(repo.target.repository_id)
        .bind(repo.target.arch.as_str())
        .bind(A)
        .fetch_one(repo.db().pool())
        .await?)
    }

    async fn install(&mut self, units: Vec<YoctoPlanUnit>) -> anyhow::Result<i64> {
        use sha2::Digest as _;

        let output = YoctoPlanOutput {
            schema_version: YoctoSchemaVersion::V1,
            units,
            skipped_targets: BTreeMap::new(),
        };
        let bytes = serde_json::to_vec(&output)?;
        let digest = hex::encode(Sha256::digest(&bytes)).parse()?;
        let target = &self.repo.target;
        let mut tx = self.repo.db().pool().begin().await?;
        let generation = plans::request(&mut tx, target).await?;
        tx.commit().await?;

        let mut tx = self.repo.db().pool().begin().await?;
        let task_id = plans::start_plan(
            &mut tx,
            &self.epoch,
            target,
            generation,
            self.context,
            NonZeroU16::MIN,
        )
        .await?
        .expect("queue fixture plan");
        let claims = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(60)).await?;
        let [claim] = claims.as_slice() else {
            anyhow::bail!("expected one planning task");
        };
        tasks::complete(
            &mut tx,
            claim.lease,
            Completion::Planned {
                blob_sha256: &digest,
                stats: &json!({}),
            },
        )
        .await?;
        let plan_id = plans::ingest(
            &mut tx,
            &self.epoch,
            target,
            task_id,
            Some(PlanIndex {
                blob_sha256: &digest,
                units: &output.units,
            }),
        )
        .await?;
        tx.commit().await?;
        self.graphs.insert(plan_id, bytes);
        Ok(plan_id)
    }

    async fn schedule(&self, plan_id: i64, units: &[MultibuildName]) -> anyhow::Result<JobLease> {
        let mut tx = self.repo.db().pool().begin().await?;
        let ids = enqueue_wave(
            &mut tx,
            &self.epoch,
            &self.repo.target,
            &YoctoJobSpec {
                version: YoctoSchemaVersion::V1,
                plan_id,
                mode: YoctoJobMode::Batch,
                mode_reason: None,
                execution: Some(obsr_db::testing::yocto_execution()),
                inputs: Vec::new(),
                ignore_sstate: Vec::new(),
                check_disabled_units: Vec::new(),
            },
            &[YoctoWaveJob {
                job_name: "yocto-fixture",
                units,
                dispatch_score: 0.0,
            }],
        )
        .await?;
        tx.commit().await?;
        let [id] = ids.as_slice() else {
            anyhow::bail!("expected one scheduled Yocto job");
        };
        self.dispatch(*id).await
    }

    async fn dispatch(&self, id: JobId) -> anyhow::Result<JobLease> {
        // The ordinary dispatcher cannot claim a typed Yocto job.
        let (attempt, lease): (i32, i64) = sqlx::query_as(
            "UPDATE build_jobs SET state = 'dispatched', attempt = attempt + 1,
                 lease_id = nextval('build_job_lease_seq'),
                 lease_expires_at = clock_timestamp() + interval '5 minutes',
                 session_id = 'session', worker_id = 'worker', host_arch = arch,
                 dispatched_at = clock_timestamp(), started_at = NULL, finished_at = NULL,
                 manifest = NULL, manifest_digest = NULL, committed_lease_id = NULL,
                 committed_at = NULL
             WHERE id = $1 AND kind = 'yocto_build' AND state = 'scheduled'
                 AND attempt < max_attempts RETURNING attempt, lease_id",
        )
        .bind(id.get())
        .fetch_one(self.repo.db().pool())
        .await?;
        Ok(JobLease {
            job: JobAttempt {
                id,
                attempt: Attempt::new(attempt.try_into()?),
            },
            lease_id: LeaseId::new(lease.try_into()?),
        })
    }

    async fn stage(
        &self,
        lease: JobLease,
        outcome: BuildOutcome,
        units: Vec<YoctoUnitResult>,
        artifacts: &[(&str, &str)],
        uploaded: &[(&str, &[u8])],
    ) -> CommitRequest {
        let token = super::capability(lease, 0, 0);
        let mut files = Vec::with_capacity(uploaded.len());
        for &(name, body) in uploaded {
            let path = super::upload_path(lease, name);
            for (index, chunk) in body.chunks(MAX_UPLOAD_CHUNK_BYTES).enumerate() {
                let offset = index * MAX_UPLOAD_CHUNK_BYTES;
                let response = super::patch(
                    &self.repo.app,
                    &path,
                    token.as_str(),
                    &offset.to_string(),
                    axum::body::Bytes::copy_from_slice(chunk),
                )
                .await;
                assert_eq!(
                    response.status(),
                    StatusCode::NO_CONTENT,
                    "staging {name} at {offset}",
                );
            }
            files.push(file(name, body));
        }
        let artifacts = artifacts
            .iter()
            .map(|&(owner, path)| {
                let file = files
                    .iter()
                    .find(|file| file.name == path)
                    .expect("artifact listed in the staging manifest");
                YoctoBuildArtifact {
                    unit: owner.parse().expect("unit name"),
                    path: path.parse().expect("result path"),
                    sha256: file.sha256.clone(),
                    size: file.size,
                }
            })
            .collect();
        CommitRequest {
            lease_id: lease.lease_id,
            outcome,
            files,
            telemetry: None,
            resolution: None,
            yocto_output: Some(YoctoBuildOutput {
                schema_version: YoctoSchemaVersion::V1,
                units,
                artifacts,
            }),
        }
    }

    async fn commit(&self, lease: JobLease, request: &CommitRequest) -> Response {
        send(
            &self.repo.app,
            Method::POST,
            &format!("/v1/jobs/{}/{}/commit", lease.job.id, lease.job.attempt),
            SERVICE,
            &[("content-type", "application/json")],
            serde_json::to_vec(request).expect("encode Yocto commit"),
        )
        .await
    }

    async fn import(&self) -> anyhow::Result<bool> {
        let progress =
            importer::import_one(&self.repo.store.state, Queue::Yocto, &async |_, _, plan| {
                self.graph(plan)
            })
            .await?;
        assert!(progress != Progress::Unavailable, "configured fixture");
        Ok(progress == Progress::Imported)
    }

    fn graph(&self, plan: &YoctoImportPlan) -> anyhow::Result<PlanGraph> {
        let bytes = self.graphs.get(&plan.id).ok_or(PlanError::Missing)?;
        Ok(parse_installed_graph(bytes, &PlanLimits::default())?)
    }

    async fn finish_foo(&mut self) -> anyhow::Result<JobLease> {
        let plan = self.install(vec![planned("foo", A, &[])]).await?;
        let lease = self.schedule(plan, &["foo".parse()?]).await?;
        let request = self
            .stage(
                lease,
                BuildOutcome::Succeeded,
                vec![success("foo", A)],
                &[("foo", ARTIFACT)],
                &[
                    (ARTIFACT, b"foo build"),
                    ("logfile", b"ok!"),
                    ("meta", FOO_META),
                ],
            )
            .await;
        assert_eq!(
            settlement(self.commit(lease, &request).await).await,
            CommitResponse::Accepted,
        );
        Ok(lease)
    }

    async fn results(&self) -> anyhow::Result<Vec<YoctoStoredUnit>> {
        let mut conn = self.repo.db().pool().acquire().await?;
        Ok(unit_results(&mut conn, &self.repo.target).await?)
    }

    async fn job_state(&self, lease: JobLease) -> anyhow::Result<BuildJobState> {
        let mut conn = self.repo.db().pool().acquire().await?;
        let job = PgBuildJobs
            .yocto_job(&mut conn, lease.job.id)
            .await?
            .expect("fixture Yocto job");
        assert_eq!(job.job, lease.job);
        Ok(job.state)
    }

    // Histories, artifact receipts, events, and the commit marker must be atomic.
    async fn counts(&self) -> anyhow::Result<(i64, i64, i64, i64)> {
        Ok(sqlx::query_as(
            "SELECT (SELECT count(*) FROM yocto_unit_history),
                    (SELECT count(*) FROM yocto_import_artifacts),
                    (SELECT count(*) FROM events WHERE kind = 'yocto.unit_settled'),
                    (SELECT count(*) FROM yocto_import_commits)",
        )
        .fetch_one(self.repo.db().pool())
        .await?)
    }

    fn package(&self, name: &str) -> anyhow::Result<PathBuf> {
        let target = &self.repo.target;
        let path = RepoLayout::package(target.repository_id, &target.arch, &name.parse()?)?;
        Ok(self.repo.dir.path().join(path.as_str()))
    }

    fn seal(&self, lease: JobLease) -> anyhow::Result<PathBuf> {
        let path = RepoLayout::job_attempt(lease.job.id, lease.job.attempt)?;
        Ok(self.repo.dir.path().join(path.as_str()))
    }

    fn journal(&self, lease: JobLease) -> anyhow::Result<PathBuf> {
        let target = &self.repo.target;
        let tmp = RepoLayout::tmp(target.repository_id, &target.arch)?;
        let journal = tmp.join(&format!(
            "yocto-{}.{}.{}",
            lease.job.id, lease.job.attempt, lease.lease_id,
        ))?;
        Ok(self.repo.dir.path().join(journal.as_str()))
    }

    async fn assert_rejected(&self, lease: JobLease, reason: &str) -> anyhow::Result<()> {
        assert_eq!(self.job_state(lease).await?, BuildJobState::Failed);
        let actual: Option<String> =
            sqlx::query_scalar("SELECT failure_reason FROM build_jobs WHERE id = $1")
                .bind(lease.job.id.get())
                .fetch_one(self.repo.db().pool())
                .await?;
        assert_eq!(actual.as_deref(), Some(reason));
        assert!(!self.seal(lease)?.try_exists()?);
        assert!(!self.journal(lease)?.try_exists()?);
        assert_eq!(self.counts().await?, (0, 0, 0, 0));
        Ok(())
    }

    async fn start_with_retained_foo() -> anyhow::Result<(Self, JobLease)> {
        let mut fixture = Self::start().await?;
        fixture.publish_foo(A, A, b"confirmed", b"old").await?;
        let retained = fixture.publish_foo(A, B, b"unconfirmed", b"new").await?;
        Ok((fixture, retained))
    }

    async fn install_foo(&mut self, signature: &str) -> anyhow::Result<i64> {
        self.install(vec![planned("foo", signature, &[])]).await
    }

    async fn publish_foo(
        &mut self,
        expected: &str,
        actual: &str,
        artifact: &[u8],
        log: &[u8; 3],
    ) -> anyhow::Result<JobLease> {
        let plan = self.install_foo(expected).await?;
        let lease = self.schedule(plan, &["foo".parse()?]).await?;
        let request = self
            .stage(
                lease,
                BuildOutcome::Succeeded,
                vec![success("foo", actual)],
                &[("foo", ARTIFACT)],
                &[(ARTIFACT, artifact), ("logfile", log), ("meta", FOO_META)],
            )
            .await;
        self.commit_and_import(lease, &request).await?;
        Ok(lease)
    }

    async fn fail_foo(&mut self, signature: &str) -> anyhow::Result<JobLease> {
        let plan = self.install_foo(signature).await?;
        let lease = self.schedule(plan, &["foo".parse()?]).await?;
        let request = self
            .stage(
                lease,
                BuildOutcome::Failed,
                vec![YoctoUnitResult {
                    unit: "foo".parse()?,
                    status: YoctoUnitStatus::Failed {
                        actual_signature: Some(signature.parse()?),
                        details: None,
                    },
                }],
                &[],
                &[("logfile", b"bad"), ("meta", FOO_META)],
            )
            .await;
        self.commit_and_import(lease, &request).await?;
        Ok(lease)
    }

    async fn commit_and_import(
        &self,
        lease: JobLease,
        request: &CommitRequest,
    ) -> anyhow::Result<()> {
        assert_eq!(
            settlement(self.commit(lease, request).await).await,
            CommitResponse::Accepted,
        );
        assert!(self.import().await?);
        Ok(())
    }

    async fn foo_result(&self) -> anyhow::Result<YoctoStoredUnit> {
        let [unit]: [_; 1] = self.results().await?.try_into().expect("one result");
        assert_eq!(unit.result.unit.as_str(), "foo");
        Ok(unit)
    }

    fn retained_foo(&self, lease: JobLease) -> anyhow::Result<PathBuf> {
        let path = self.retained_foo_volume_path(lease)?;
        Ok(self.repo.dir.path().join(path.as_str()))
    }

    fn retained_foo_volume_path(&self, lease: JobLease) -> anyhow::Result<VolumePath> {
        let target = &self.repo.target;
        Ok(RepoLayout::yocto_retained_unit(
            target.repository_id,
            &target.arch,
            lease.job.id,
            lease.job.attempt,
            &"foo".parse()?,
        )?)
    }

    fn foo_archived_logs(&self) -> anyhow::Result<[PathBuf; 2]> {
        let target = &self.repo.target;
        let unit = "foo".parse()?;
        let success = RepoLayout::success_log(target.repository_id, &target.arch, &unit)?;
        let failure = RepoLayout::failure_log(target.repository_id, &target.arch, &unit)?;
        let root = self.repo.dir.path();
        Ok([root.join(success.as_str()), root.join(failure.as_str())])
    }

    fn assert_foo_unretained(&self, lease: JobLease) -> anyhow::Result<()> {
        let retained = self.retained_foo(lease)?;
        assert!(!retained.parent().expect("attempt directory").try_exists()?);
        Ok(())
    }

    fn assert_foo_promoted(&self, lease: JobLease) -> anyhow::Result<()> {
        let package = self.package("foo")?;
        let [success_log, failure_log] = self.foo_archived_logs()?;
        assert_eq!(std::fs::read(package.join(ARTIFACT))?, b"unconfirmed");
        assert_eq!(std::fs::read(package.join("logfile"))?, b"new");
        assert_eq!(std::fs::read(success_log)?, b"new");
        assert!(!failure_log.try_exists()?);
        self.assert_foo_unretained(lease)
    }
}

fn fixture_cache() -> anyhow::Result<PlanCache> {
    // Injected graph loaders never contact this endpoint.
    let client = CacheClient::builder("https://cache.test")?.build()?;
    Ok(PlanCache::new(client, ServiceToken::default()))
}

async fn mixed_queue(
    plan_cache: Option<PlanCache>,
) -> anyhow::Result<(Composition, Vec<JobLease>)> {
    let repo = Fixture::start().await?;
    // Keep both queues on this fixture's shard and target. A finished package
    // job no longer blocks scheduling the next build of the same package.
    let count = 2 * IMPORT_CONCURRENCY + 1;
    let mut ordinary = Vec::with_capacity(count);
    for _ in 0..count {
        ordinary.push(repo.commit_rpm(super::RPM_1, super::FIRST_LOG).await?);
    }
    Ok((Composition::configure(repo, plan_cache).await?, ordinary))
}

async fn assert_ordinary_done(repo: &Fixture, ordinary: &[JobLease]) -> anyhow::Result<()> {
    for &lease in ordinary {
        assert_eq!(repo.state(lease).await?, BuildJobState::Done, "{lease:?}");
    }
    Ok(())
}

fn planned(name: &str, signature: &str, dependencies: &[&str]) -> YoctoPlanUnit {
    YoctoPlanUnit {
        unit: name.parse().expect("unit name"),
        pn: name.to_owned(),
        kind: YoctoPackageKind::Recipe,
        layer: "Layer".parse().expect("layer project"),
        recipe_path: "recipes/core.bb".parse().expect("recipe path"),
        appends: vec![],
        signature: signature.parse().expect("expected unihash"),
        dependencies: dependencies
            .iter()
            .map(|name| name.parse().expect("dependency name"))
            .collect(),
        missing_sstate: vec![],
        downloads: vec![],
        skip_reason: None,
        reason: None,
    }
}

fn success(name: &str, signature: &str) -> YoctoUnitResult {
    YoctoUnitResult {
        unit: name.parse().expect("unit name"),
        status: YoctoUnitStatus::Succeeded {
            actual_signature: signature.parse().expect("actual unihash"),
        },
    }
}

async fn ordinary_view(repo: &Fixture) -> anyhow::Result<Value> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_array(
             (SELECT jsonb_agg(to_jsonb(s) ORDER BY repository_id, arch) FROM prpa_full_state s),
             (SELECT jsonb_agg(to_jsonb(f) ORDER BY repository_id, arch, name) FROM binary_full_entries f),
             (SELECT jsonb_agg(to_jsonb(b) ORDER BY id) FROM binaries b))",
    )
    .fetch_one(repo.db().pool())
    .await?)
}

#[tokio::test]
async fn mixed_batch_publishes_only_confirmed_artifacts_without_touching_full() -> anyhow::Result<()>
{
    let repo = Fixture::start().await?;
    repo.commit_rpm(super::RPM_1, super::FIRST_LOG).await?;
    assert!(importer::import_package(&repo.store.state).await?);
    let ordinary = ordinary_view(&repo).await?;
    let mut fixture = Composition::configure(repo, Some(fixture_cache()?)).await?;
    let plan = fixture
        .install(vec![
            planned("blocked", A, &["failed"]),
            planned("failed", A, &[]),
            planned("foo", A, &[]),
        ])
        .await?;
    let lease = fixture
        .schedule(
            plan,
            &["blocked".parse()?, "failed".parse()?, "foo".parse()?],
        )
        .await?;
    let meta = br#"{"version":1,"logs":[{"unit":"blocked","offset":6,"size":3},
        {"unit":"foo","offset":0,"size":3},{"unit":"failed","offset":3,"size":3}]}"#;
    let mut image = vec![0x9a; MAX_UPLOAD_CHUNK_BYTES + 1024 * 1024];
    image[MAX_UPLOAD_CHUNK_BYTES..].fill(0x6c);
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Failed,
            vec![
                YoctoUnitResult {
                    unit: "blocked".parse()?,
                    status: YoctoUnitStatus::Blocked {
                        dependency: "failed".parse()?,
                    },
                },
                success("foo", A),
                YoctoUnitResult {
                    unit: "failed".parse()?,
                    status: YoctoUnitStatus::Failed {
                        actual_signature: Some(A.parse()?),
                        details: Some("recipe failed".into()),
                    },
                },
            ],
            &[("foo", ARTIFACT)],
            &[
                (ARTIFACT, &image),
                ("logfile", b"ok!badwai"),
                ("meta", meta),
            ],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(lease, &request).await).await,
        CommitResponse::Accepted,
    );
    assert!(fixture.import().await?);
    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Done);
    let results = fixture.results().await?;
    assert_eq!(
        results
            .iter()
            .map(|unit| (unit.result.unit.as_str(), unit.result.state))
            .collect::<Vec<_>>(),
        [
            ("blocked", YoctoResultState::Blocked),
            ("failed", YoctoResultState::Failed),
            ("foo", YoctoResultState::Succeeded),
        ],
    );
    assert_eq!(results[1].result.details.as_deref(), Some("recipe failed"));
    assert_eq!(
        results[2].last_success_signature.as_ref().unwrap().as_str(),
        A
    );
    for (unit, log) in [("foo", b"ok!"), ("failed", b"bad"), ("blocked", b"wai")] {
        assert_eq!(std::fs::read(fixture.package(unit)?.join("logfile"))?, log);
    }
    let published = std::fs::read(fixture.package("foo")?.join(ARTIFACT))?;
    assert!(
        published == image,
        "published artifact differs from the upload"
    );
    assert_eq!(fixture.counts().await?, (3, 1, 3, 1));
    assert_eq!(ordinary_view(&fixture.repo).await?, ordinary);

    // Canonical replay may reorder results and files; changing a report is not a replay.
    let mut replay = request;
    replay.files.reverse();
    replay.yocto_output.as_mut().unwrap().units.reverse();
    assert_eq!(
        settlement(fixture.commit(lease, &replay).await).await,
        CommitResponse::AlreadyCommitted,
    );
    replay.yocto_output.as_mut().unwrap().units[1] = success("foo", B);
    assert_eq!(
        fixture.commit(lease, &replay).await.status(),
        StatusCode::CONFLICT
    );
    assert!(!fixture.import().await?);
    assert!(!fixture.seal(lease)?.try_exists()?);
    assert_eq!(fixture.results().await?, results);
    assert_eq!(fixture.counts().await?, (3, 1, 3, 1));
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn typed_commit_without_runner_output_handles_badhost_and_terminal_failure()
-> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let plan = fixture.install(vec![planned("foo", A, &[])]).await?;
    let first = fixture.schedule(plan, &["foo".parse()?]).await?;
    let mut request = fixture
        .stage(
            first,
            BuildOutcome::BadHost,
            Vec::new(),
            &[],
            &[("logfile", b"host failed")],
        )
        .await;
    request.yocto_output = None;
    assert_eq!(
        settlement(fixture.commit(first, &request).await).await,
        CommitResponse::Accepted,
    );
    assert_eq!(fixture.job_state(first).await?, BuildJobState::Scheduled);
    assert!(!fixture.import().await?);
    assert!(!fixture.seal(first)?.try_exists()?);

    let next = fixture.dispatch(first.job.id).await?;
    assert_eq!(
        fixture.commit(first, &request).await.status(),
        StatusCode::CONFLICT
    );
    let mut request = fixture
        .stage(
            next,
            BuildOutcome::Succeeded,
            Vec::new(),
            &[],
            &[("logfile", b"executor failed")],
        )
        .await;
    request.yocto_output = None;
    assert_eq!(
        fixture.commit(next, &request).await.status(),
        StatusCode::BAD_REQUEST,
    );
    request.outcome = BuildOutcome::Failed;
    request.files.push(file(ARTIFACT, b"unproven artifact"));
    assert_eq!(
        fixture.commit(next, &request).await.status(),
        StatusCode::BAD_REQUEST,
    );
    request.files.retain(|file| file.name == "logfile");
    request.telemetry = Some(ResourceTelemetry {
        main_wall_ms: Some(75),
        ..ResourceTelemetry::default()
    });
    assert_eq!(
        settlement(fixture.commit(next, &request).await).await,
        CommitResponse::Accepted,
    );
    assert_eq!(fixture.job_state(next).await?, BuildJobState::Failed);
    assert!(!fixture.import().await?);
    assert_eq!(
        std::fs::read(fixture.seal(next)?.join("files/logfile"))?,
        b"executor failed",
    );
    let observation: Option<i64> = sqlx::query_scalar(
        "SELECT main_wall_ms FROM build_resource_telemetry WHERE job_id = $1 AND attempt = $2",
    )
    .bind(next.job.id.get())
    .bind(i32::try_from(next.job.attempt.get())?)
    .fetch_one(fixture.repo.db().pool())
    .await?;
    assert_eq!(observation, Some(75));
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn stale_attempt_and_old_plan_cannot_publish_outdated_artifacts() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let pinned = fixture
        .install(vec![planned("foo", A, &[]), planned("keep", A, &[])])
        .await?;
    let stale = fixture
        .schedule(pinned, &["foo".parse()?, "keep".parse()?])
        .await?;
    let reports = vec![success("foo", A), success("keep", A)];
    let request = fixture
        .stage(
            stale,
            BuildOutcome::Succeeded,
            reports.clone(),
            &[("foo", ARTIFACT)],
            &[(ARTIFACT, b"stale attempt"), ("logfile", b"stale")],
        )
        .await;
    assert!(expire_build_job_lease(fixture.repo.db().pool(), stale.job.id).await?);
    let reaper = LeaderElector::new(fixture.repo.db())
        .acquire(ReaperEpoch::ELECTION_NAME, "yocto-test")
        .await?
        .expect("own reaper leadership");
    let recovered = PgBuildJobQueue::new(fixture.repo.db())
        .reap(
            &ReaperEpoch {
                epoch: reaper.epoch(),
            },
            &[stale],
        )
        .await?;
    assert_eq!(recovered.len(), 1);
    let live = fixture.dispatch(stale.job.id).await?;
    assert_eq!(live.job.id, stale.job.id);
    assert!(live.job.attempt.get() > stale.job.attempt.get());
    let denied = fixture.commit(stale, &request).await;
    assert_eq!(denied.status(), StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes(denied).await)?["error"],
        "fenced"
    );
    assert!(!fixture.import().await?);
    assert!(fixture.results().await?.is_empty());

    let keep = "deploy/keep.bin";
    let request = fixture
        .stage(
            live,
            BuildOutcome::Succeeded,
            reports,
            &[("foo", ARTIFACT), ("keep", keep)],
            &[
                (ARTIFACT, b"outdated plan"),
                (keep, b"compatible"),
                ("logfile", b"retry"),
            ],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(live, &request).await).await,
        CommitResponse::Accepted,
    );

    fixture
        .install(vec![planned("foo", B, &[]), planned("keep", A, &[])])
        .await?;
    assert!(fixture.import().await?);
    let results = fixture.results().await?;
    let [unit] = results.as_slice() else {
        panic!("only the unit with an unchanged signature may be adopted");
    };
    assert_eq!(unit.result.unit.as_str(), "keep");
    assert_eq!(unit.job, live.job);
    assert_eq!(unit.result.state, YoctoResultState::Succeeded);
    assert!(!fixture.package("foo")?.join(ARTIFACT).try_exists()?);
    assert_eq!(
        std::fs::read(fixture.package("keep")?.join(keep))?,
        b"compatible"
    );
    assert_eq!(fixture.counts().await?, (1, 1, 1, 1));
    drop(reaper);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn missing_plan_rejects_yocto_and_drains_all_ordinary_jobs() -> anyhow::Result<()> {
    let (mut fixture, ordinary) = mixed_queue(Some(fixture_cache()?)).await?;
    let lease = fixture.finish_foo().await?;
    fixture.graphs.clear();
    // Model partial staging left by an interrupted import.
    std::fs::create_dir_all(fixture.journal(lease)?.join("views/foo"))?;

    drain_imports(
        &fixture.repo.store.state,
        &CancellationToken::new(),
        async |_, _, plan| fixture.graph(plan),
    )
    .await;

    fixture
        .assert_rejected(lease, "installed Yocto plan graph is missing")
        .await?;
    assert_ordinary_done(&fixture.repo, &ordinary).await?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn transient_plan_error_backs_off_without_stalling_ordinary_imports() -> anyhow::Result<()> {
    let (mut fixture, ordinary) = mixed_queue(Some(fixture_cache()?)).await?;
    let lease = fixture.finish_foo().await?;
    let state = &fixture.repo.store.state;
    let shutdown = CancellationToken::new();
    let calls = AtomicUsize::new(0);
    let transient = async |_: &RepostoreState, _: &Target, _: &YoctoImportPlan| {
        calls.fetch_add(1, Ordering::Relaxed);
        Err(PlanError::Transient(anyhow::anyhow!("cache temporarily unreachable")).into())
    };

    drain_imports(state, &shutdown, &transient).await;
    let first_count = calls.load(Ordering::Relaxed);
    drain_imports(state, &shutdown, &transient).await;

    assert_eq!(first_count, 1);
    assert_eq!(calls.load(Ordering::Relaxed), first_count);
    assert_ordinary_done(&fixture.repo, &ordinary).await?;
    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Finished);
    assert!(fixture.seal(lease)?.try_exists()?);

    state.yocto_backoff.lock().expect("Yocto backoff").clear();
    drain_imports(state, &shutdown, async |_, _, plan| fixture.graph(plan)).await;

    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Done);
    assert_eq!(
        std::fs::read(fixture.package("foo")?.join(ARTIFACT))?,
        b"foo build",
    );
    assert!(!fixture.seal(lease)?.try_exists()?);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn sealed_manifest_for_another_lease_is_rejected() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let lease = fixture.finish_foo().await?;
    let manifest = fixture.seal(lease)?.join("manifest.json");
    let mut request: CommitRequest = serde_json::from_slice(&std::fs::read(&manifest)?)?;
    request.lease_id = LeaseId::new(lease.lease_id.get() + 1);
    std::fs::write(manifest, serde_json::to_vec(&request)?)?;

    assert!(fixture.import().await?);
    fixture
        .assert_rejected(lease, "sealed Yocto manifest belongs to another lease")
        .await?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn unconfigured_plan_cache_leaves_yocto_sealed_and_drains_ordinary_jobs() -> anyhow::Result<()>
{
    let (mut fixture, ordinary) = mixed_queue(None).await?;
    let lease = fixture.finish_foo().await?;
    let manifest = fixture.seal(lease)?.join("manifest.json");
    let sealed = std::fs::read(&manifest)?;

    drain_imports(
        &fixture.repo.store.state,
        &CancellationToken::new(),
        importer::yocto::installed_plan,
    )
    .await;

    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Finished);
    assert_eq!(std::fs::read(manifest)?, sealed);
    assert!(!fixture.journal(lease)?.try_exists()?);
    assert_ordinary_done(&fixture.repo, &ordinary).await?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn compressed_wic_is_published_but_raw_wic_cannot_replace_it() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let compressed = "deploy/image.wic.zst";
    let bmap = "deploy/image.wic.bmap";
    let plan = fixture.install(vec![planned("foo", A, &[])]).await?;
    let lease = fixture.schedule(plan, &["foo".parse()?]).await?;
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Succeeded,
            vec![success("foo", A)],
            &[("foo", compressed), ("foo", bmap)],
            &[
                (compressed, b"compressed disk image"),
                (bmap, b"block map"),
                ("logfile", b"ok!"),
            ],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(lease, &request).await).await,
        CommitResponse::Accepted,
    );
    assert!(fixture.import().await?);
    let results = fixture.results().await?;

    let raw = "deploy/image.wic";
    let plan = fixture.install(vec![planned("foo", B, &[])]).await?;
    let lease = fixture.schedule(plan, &["foo".parse()?]).await?;
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Succeeded,
            vec![success("foo", B)],
            &[("foo", raw)],
            &[(raw, b"raw disk image"), ("logfile", b"ok!")],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(lease, &request).await).await,
        CommitResponse::Accepted,
    );
    assert!(fixture.import().await?);
    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Failed);
    assert_eq!(fixture.results().await?, results);
    assert_eq!(fixture.counts().await?, (1, 2, 1, 1));
    let package = fixture.package("foo")?;
    assert_eq!(
        std::fs::read(package.join(compressed))?,
        b"compressed disk image"
    );
    assert_eq!(std::fs::read(package.join(bmap))?, b"block map");
    assert!(!package.join(raw).try_exists()?);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn missing_artifact_in_a_seal_rejects_the_whole_batch() -> anyhow::Result<()> {
    bad_seal(false).await
}

#[tokio::test]
async fn stray_artifact_in_a_seal_rejects_the_whole_batch() -> anyhow::Result<()> {
    bad_seal(true).await
}

async fn bad_seal(stray: bool) -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let plan = fixture
        .install(vec![planned("first", A, &[]), planned("foo", A, &[])])
        .await?;
    let lease = fixture
        .schedule(plan, &["first".parse()?, "foo".parse()?])
        .await?;
    let first = "deploy/first.bin";
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Succeeded,
            vec![success("first", A), success("foo", A)],
            &[("first", first), ("foo", ARTIFACT)],
            &[
                (first, b"good"),
                (ARTIFACT, b"missing"),
                ("logfile", b"ok!"),
            ],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(lease, &request).await).await,
        CommitResponse::Accepted,
    );
    let seal = fixture.seal(lease)?;
    if stray {
        std::fs::write(seal.join("files/deploy/stray.bin"), b"unclaimed")?;
    } else {
        std::fs::remove_file(seal.join("files").join(ARTIFACT))?;
    }
    assert!(fixture.import().await?);
    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Failed);
    assert!(fixture.results().await?.is_empty());
    assert_eq!(fixture.counts().await?, (0, 0, 0, 0));
    assert!(!fixture.package("first")?.join(first).try_exists()?);
    assert!(!fixture.package("foo")?.join(ARTIFACT).try_exists()?);
    assert!(!seal.try_exists()?);
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn changed_unihash_retains_verified_output_without_replacing_last_success()
-> anyhow::Result<()> {
    let (fixture, lease) = Composition::start_with_retained_foo().await?;
    let unit = fixture.foo_result().await?;
    assert_eq!(unit.job, lease.job);
    assert_eq!(unit.result.state, YoctoResultState::Finished);
    assert_eq!(unit.result.actual_signature.as_ref().unwrap().as_str(), B);
    assert_eq!(unit.last_success_signature.as_ref().unwrap().as_str(), A);
    let package = fixture.package("foo")?;
    assert_eq!(std::fs::read(package.join(ARTIFACT))?, b"confirmed");
    assert_eq!(std::fs::read(package.join("logfile"))?, b"new");
    let retained = fixture.retained_foo(lease)?;
    assert_eq!(std::fs::read(retained.join(ARTIFACT))?, b"unconfirmed");
    assert_eq!(fixture.counts().await?, (2, 2, 2, 2));
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn confirmed_retained_output_is_promoted_to_success_view() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    fixture.publish_foo(A, A, b"confirmed", b"old").await?;
    fixture.fail_foo(A).await?;
    let lease = fixture.publish_foo(A, B, b"unconfirmed", b"new").await?;
    let [success_log, failure_log] = fixture.foo_archived_logs()?;
    assert_eq!(std::fs::read(success_log)?, b"old");
    assert_eq!(std::fs::read(failure_log)?, b"bad");

    fixture.install_foo(B).await?;
    let unit = fixture.foo_result().await?;
    assert_eq!(unit.job, lease.job);
    assert_eq!(unit.result.state, YoctoResultState::Succeeded);
    assert_eq!(unit.last_success_signature.as_ref().unwrap().as_str(), B);
    importer::gc(&fixture.repo.store.state).await?;
    fixture.assert_foo_promoted(lease)?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn successful_import_removes_superseded_unconfirmed_output() -> anyhow::Result<()> {
    let (mut fixture, retained) = Composition::start_with_retained_foo().await?;
    let newer = fixture.publish_foo(C, C, b"replacement", b"ok!").await?;
    let unit = fixture.foo_result().await?;
    assert_eq!(unit.job, newer.job);
    assert_eq!(unit.result.state, YoctoResultState::Succeeded);
    assert_eq!(
        std::fs::read(fixture.package("foo")?.join(ARTIFACT))?,
        b"replacement",
    );
    let [success_log, failure_log] = fixture.foo_archived_logs()?;
    assert_eq!(std::fs::read(success_log)?, b"ok!");
    assert!(!failure_log.try_exists()?);
    fixture.assert_foo_unretained(retained)?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn failed_import_removes_superseded_unconfirmed_output() -> anyhow::Result<()> {
    let (fixture, retained) = Composition::start_with_retained_foo().await?;
    assert_failed_import_preserves_last_success(fixture, retained, A, b"confirmed", b"old").await
}

#[tokio::test]
async fn failed_import_preserves_confirmed_retained_output_without_gc() -> anyhow::Result<()> {
    let (mut fixture, retained) = Composition::start_with_retained_foo().await?;
    fixture.install_foo(B).await?;
    assert_eq!(
        fixture.foo_result().await?.result.state,
        YoctoResultState::Succeeded,
    );
    assert_eq!(
        std::fs::read(fixture.package("foo")?.join(ARTIFACT))?,
        b"confirmed",
    );
    assert_failed_import_preserves_last_success(fixture, retained, B, b"unconfirmed", b"new").await
}

async fn assert_failed_import_preserves_last_success(
    mut fixture: Composition,
    retained: JobLease,
    signature: &str,
    artifact: &[u8],
    success: &[u8],
) -> anyhow::Result<()> {
    let failure = fixture.fail_foo(C).await?;
    let unit = fixture.foo_result().await?;
    assert_eq!(unit.job, failure.job);
    assert_eq!(unit.result.state, YoctoResultState::Failed);
    assert_eq!(
        unit.last_success_signature.as_ref().unwrap().as_str(),
        signature,
    );
    let package = fixture.package("foo")?;
    let [success_log, failure_log] = fixture.foo_archived_logs()?;
    assert_eq!(std::fs::read(package.join(ARTIFACT))?, artifact);
    assert_eq!(std::fs::read(package.join("logfile"))?, b"bad");
    assert_eq!(std::fs::read(success_log)?, success);
    assert_eq!(std::fs::read(failure_log)?, b"bad");
    fixture.assert_foo_unretained(retained)?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn unconfirmed_retained_output_survives_gc_and_a_plan_signature_change() -> anyhow::Result<()>
{
    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    let retained = fixture.retained_foo(lease)?;
    let package = fixture.package("foo")?;
    let [success_log, _] = fixture.foo_archived_logs()?;
    let pending = fixture.foo_result().await?;
    assert_eq!(pending.result.state, YoctoResultState::Finished);
    importer::gc(&fixture.repo.store.state).await?;
    assert_eq!(std::fs::read(retained.join(ARTIFACT))?, b"unconfirmed");
    fixture.install_foo(C).await?;
    for _ in 0..2 {
        importer::gc(&fixture.repo.store.state).await?;
        assert_eq!(fixture.foo_result().await?, pending);
        assert_eq!(std::fs::read(retained.join(ARTIFACT))?, b"unconfirmed");
        assert_eq!(std::fs::read(package.join(ARTIFACT))?, b"confirmed");
        assert_eq!(std::fs::read(&success_log)?, b"old");
    }
    fixture.install_foo(B).await?;
    importer::gc(&fixture.repo.store.state).await?;
    fixture.assert_foo_promoted(lease)?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn pending_reconciliation_recovers_startup_hints_and_skips_busy_imports() -> anyhow::Result<()>
{
    use importer::yocto::retained::reconcile_pending;

    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    let target = &fixture.repo.target;
    let state = &fixture.repo.store.state;
    // Recover from the durable view with no pending-target hints, as at startup.
    state.clear_retained(target);
    importer::recover(state).await?;
    fixture.install_foo(B).await?;

    let state = &fixture.repo.store.state;
    let guard = state.import_lock(&fixture.repo.target).lock_owned().await;
    tokio::time::timeout(Duration::from_secs(1), reconcile_pending(state)).await?;
    assert_eq!(
        std::fs::read(fixture.package("foo")?.join(ARTIFACT))?,
        b"confirmed",
    );
    drop(guard);
    reconcile_pending(state).await;
    fixture.assert_foo_promoted(lease)?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn malformed_retained_marker_without_a_matching_published_view_is_preserved()
-> anyhow::Result<()> {
    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    fixture.install_foo(B).await?;
    let retained = fixture.retained_foo(lease)?;
    std::fs::write(retained.join(".job"), b"malformed")?;

    importer::recover(&fixture.repo.store.state).await?;
    assert_eq!(std::fs::read(retained.join(".job"))?, b"malformed");
    assert_eq!(std::fs::read(retained.join(ARTIFACT))?, b"unconfirmed");
    assert_eq!(
        std::fs::read(fixture.package("foo")?.join(ARTIFACT))?,
        b"confirmed",
    );
    let [success_log, _] = fixture.foo_archived_logs()?;
    assert_eq!(std::fs::read(success_log)?, b"old");
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn promotion_interrupted_before_swap_is_idempotent() -> anyhow::Result<()> {
    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    fixture.install_foo(B).await?;
    stage_promoted_log(&fixture, lease)?;
    assert_eq!(
        std::fs::read(fixture.package("foo")?.join(ARTIFACT))?,
        b"confirmed",
    );
    recover_foo_twice(fixture, lease).await
}

#[tokio::test]
async fn promotion_interrupted_after_swap_is_idempotent() -> anyhow::Result<()> {
    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    fixture.install_foo(B).await?;
    stage_promoted_log(&fixture, lease)?;
    swap_retained_foo(&fixture, lease).await?;
    assert_eq!(
        std::fs::read(fixture.retained_foo(lease)?.join(ARTIFACT))?,
        b"confirmed",
    );
    recover_foo_twice(fixture, lease).await
}

#[tokio::test]
async fn promotion_interrupted_after_swapping_first_log_only_view_is_idempotent()
-> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let lease = fixture.publish_foo(A, B, b"unconfirmed", b"new").await?;
    fixture.install_foo(B).await?;
    stage_promoted_log(&fixture, lease)?;
    swap_retained_foo(&fixture, lease).await?;
    let exchanged = fixture.retained_foo(lease)?;
    assert_eq!(std::fs::read(exchanged.join("logfile"))?, b"new");
    assert!(!exchanged.join(".job").try_exists()?);
    recover_foo_twice(fixture, lease).await
}

#[tokio::test]
async fn recovery_removes_partially_deleted_detached_view_without_a_marker() -> anyhow::Result<()> {
    let (mut fixture, lease) = Composition::start_with_retained_foo().await?;
    fixture.install_foo(B).await?;
    stage_promoted_log(&fixture, lease)?;
    swap_retained_foo(&fixture, lease).await?;
    let retained = fixture.retained_foo(lease)?;
    let target = &fixture.repo.target;
    let root = RepoLayout::yocto_retained(target.repository_id, &target.arch)?;
    let discard = fixture.repo.dir.path().join(root.as_str()).join(":discard");
    std::fs::rename(retained, &discard)?;
    std::fs::remove_file(discard.join(".job"))?;
    assert_eq!(std::fs::read(discard.join(ARTIFACT))?, b"confirmed");

    for _ in 0..2 {
        importer::recover(&fixture.repo.store.state).await?;
        fixture.assert_foo_promoted(lease)?;
        assert!(!discard.try_exists()?);
    }
    fixture.repo.close().await;
    Ok(())
}

fn stage_promoted_log(fixture: &Composition, lease: JobLease) -> anyhow::Result<()> {
    let retained = fixture.retained_foo(lease)?;
    let logfile = retained.join("logfile");
    // Promotion prepares the proofs in the retained tree before exchanging it
    // with the live view; an interruption after the exchange preserves them.
    for slot in [":yocto-log=last", ":yocto-log=succeeded"] {
        let directory = retained.join(slot);
        std::fs::create_dir_all(&directory)?;
        std::fs::hard_link(
            &logfile,
            directory.join(format!("{}.{}", lease.job.id, lease.job.attempt)),
        )?;
    }
    std::fs::hard_link(retained.join(".job"), retained.join(":yocto=promoted"))?;
    let [success_log, _] = fixture.foo_archived_logs()?;
    if success_log.try_exists()? {
        std::fs::remove_file(&success_log)?;
    }
    std::fs::create_dir_all(success_log.parent().expect("archive directory"))?;
    std::fs::hard_link(logfile, success_log)?;
    Ok(())
}

async fn swap_retained_foo(fixture: &Composition, lease: JobLease) -> anyhow::Result<()> {
    let target = &fixture.repo.target;
    let retained = fixture.retained_foo_volume_path(lease)?;
    let package = RepoLayout::package(target.repository_id, &target.arch, &"foo".parse()?)?;
    fixture
        .repo
        .store
        .state
        .volume
        .replace_tree(&retained, &package)
        .await?;
    Ok(())
}

async fn recover_foo_twice(fixture: Composition, lease: JobLease) -> anyhow::Result<()> {
    for _ in 0..2 {
        importer::recover(&fixture.repo.store.state).await?;
        fixture.assert_foo_promoted(lease)?;
    }
    downloads::assert_foo_downloads(&fixture, lease, b"unconfirmed", b"new").await?;
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn committed_batch_is_recovered_after_interrupted_publication() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let plan = fixture
        .install(vec![planned("first", A, &[]), planned("foo", A, &[])])
        .await?;
    let lease = fixture
        .schedule(plan, &["first".parse()?, "foo".parse()?])
        .await?;
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Succeeded,
            vec![success("first", A), success("foo", A)],
            &[("first", "deploy/first.bin"), ("foo", ARTIFACT)],
            &[
                ("deploy/first.bin", b"first"),
                (ARTIFACT, b"second"),
                ("logfile", b"ok!"),
                ("meta", FOO_META),
            ],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(lease, &request).await).await,
        CommitResponse::Accepted,
    );

    let package = fixture.package("foo")?;
    std::fs::create_dir_all(package.parent().expect("architecture directory"))?;
    std::fs::write(&package, b"obstruct atomic publication")?;
    assert!(fixture.import().await?);
    assert_eq!(fixture.job_state(lease).await?, BuildJobState::Done);
    let results = fixture.results().await?;
    assert_eq!(results.len(), 2);
    assert_eq!(fixture.counts().await?, (2, 2, 2, 1));
    assert!(fixture.seal(lease)?.try_exists()?);

    std::fs::remove_file(&package)?;
    // Startup recovery must use the durable journal, not this process's unsettled hint.
    let state = &fixture.repo.store.state;
    state.mark_settled(&fixture.repo.target);
    importer::recover(state).await?;
    importer::recover(state).await?;
    assert!(!fixture.import().await?);
    assert_eq!(std::fs::read(package.join(ARTIFACT))?, b"second");
    assert_eq!(std::fs::read(package.join("logfile"))?, b"ok!");
    downloads::assert_foo_downloads(&fixture, lease, b"second", b"ok!").await?;
    assert_eq!(
        std::fs::read(fixture.package("first")?.join("deploy/first.bin"))?,
        b"first",
    );
    assert_eq!(fixture.results().await?, results);
    assert_eq!(fixture.counts().await?, (2, 2, 2, 1));
    assert!(!fixture.seal(lease)?.try_exists()?);
    let target = &fixture.repo.target;
    let solv = RepoLayout::full_solv(target.repository_id, &target.arch)?;
    assert!(!fixture.repo.dir.path().join(solv.as_str()).try_exists()?);
    assert_eq!(
        ordinary_view(&fixture.repo).await?,
        json!([null, null, null])
    );
    fixture.repo.close().await;
    Ok(())
}

#[tokio::test]
async fn a_single_batch_imports_five_hundred_distinct_packages() -> anyhow::Result<()> {
    let mut fixture = Composition::start().await?;
    let names: Vec<_> = (0..500).map(|n| format!("unit-{n:03}")).collect();
    let plan = fixture
        .install(names.iter().map(|name| planned(name, A, &[])).collect())
        .await?;
    let members = names
        .iter()
        .map(|name| name.parse())
        .collect::<Result<Vec<_>, _>>()?;
    let lease = fixture.schedule(plan, &members).await?;
    let packed = names.concat();
    let logs: Vec<_> = names
        .iter()
        .scan(0, |offset, name| {
            let entry = json!({"unit":name,"offset":*offset,"size":name.len()});
            *offset += name.len();
            Some(entry)
        })
        .collect();
    let meta = serde_json::to_vec(&json!({"version":1,"logs":logs}))?;
    let request = fixture
        .stage(
            lease,
            BuildOutcome::Succeeded,
            names.iter().map(|name| success(name, A)).collect(),
            &[],
            &[("logfile", packed.as_bytes()), ("meta", &meta)],
        )
        .await;
    assert_eq!(
        settlement(fixture.commit(lease, &request).await).await,
        CommitResponse::Accepted,
    );
    assert!(fixture.import().await?);
    let results = fixture.results().await?;
    assert_eq!(results.len(), names.len());
    for (unit, name) in results.iter().zip(&names) {
        assert_eq!(unit.result.unit.as_str(), name);
        assert_eq!(unit.job, lease.job);
        assert_eq!(unit.result.state, YoctoResultState::Succeeded);
        assert_eq!(
            std::fs::read(fixture.package(name)?.join("logfile"))?,
            name.as_bytes(),
        );
    }
    assert_eq!(fixture.counts().await?, (500, 0, 500, 1));
    assert_eq!(fixture.repo.generation().await?, 0);
    fixture.repo.close().await;
    Ok(())
}
