//! Seeds adopted Yocto results and shard responses for the real API router,
//! without running the import worker.

use std::{io::Write as _, num::NonZeroU16, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::http::Method;
use obsr_backend::Backend;
use obsr_db::{
    build::{
        SchedulerEpoch, Target,
        prpa_state::{
            PackStatusSnapshot, PackageStatus, PgPrpaState, PrpaStateRepository, PrpaStateUpdate,
        },
    },
    yocto::{
        domains,
        plans::{self, PlanIndex},
        projects,
        tasks::{self, Completion, TaskKind},
    },
};
use obsr_model::{
    types::{PackageCode, RepoStateCode, Sha256},
    yocto::{YoctoPackageKind, YoctoPlanUnit},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::PgTransaction;
use tempfile::NamedTempFile;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header, method, path, query_param},
};

use crate::source::{ADMIN, SourceApi};

pub const PROJECT: &str = "OscImages";
pub const REPOSITORY: &str = "standard";
pub const ARCH: &str = "x86_64";
pub const UNIT: &str = "image:qemux86";
pub const ARTIFACT_BYTES: &[u8] = b"fixture disk bytes\n";
pub const LOG: &[u8] = b"[0s] archived build output\n";
const ARTIFACT_PATH: &str = "images/qemux86/disk.wic.zst";
const SERVICE_TOKEN: &str = "yocto-test-repostore";
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";
const JOB: i64 = 4101;
const ATTEMPT: i32 = 2;

pub struct YoctoApi {
    pub api: SourceApi,
    pub repository_id: i64,
    _repo: MockServer,
    _token: NamedTempFile,
}

impl YoctoApi {
    pub async fn start() -> Result<Self> {
        let mut token = NamedTempFile::new()?;
        writeln!(token, "{SERVICE_TOKEN}")?;
        let digest = format!(
            "{:x}",
            axum::body::Bytes::copy_from_slice(&Hasher::digest(ARTIFACT_BYTES))
        );
        let repo = seed_repo(&digest).await;
        let api = SourceApi::configured(Some(&repo.uri()), |api, db| {
            let backend =
                Arc::new(Backend::connect(db.clone(), token.path()).expect("build backend"));
            api.with_build_reads(backend.clone())
                .with_build_control(backend.clone())
                .with_worker_components(backend)
        })
        .await;
        let target = seed(&api, &digest).await?;
        Ok(Self {
            api,
            repository_id: target.repository_id,
            _repo: repo,
            _token: token,
        })
    }

    pub async fn close(self) {
        self.api.close().await;
    }
}

async fn seed(api: &SourceApi, artifact_digest: &str) -> Result<Target> {
    let composition =
        format!(r#"<repository name="{REPOSITORY}"><arch>{ARCH}</arch></repository>"#);
    for (project, role, meta) in [
        ("OscTool", "bitbake", ""),
        ("OscCore", "layer", ""),
        (PROJECT, "composition", composition.as_str()),
    ] {
        api.call(
            Method::PUT,
            &format!("/source/{project}/_meta"),
            Some(ADMIN),
            format!("<project>{meta}</project>"),
        )
        .await
        .assert_ok();
        api.call(
            Method::POST,
            &format!("/source/{project}/_yocto?cmd=setrole&role={role}"),
            Some(ADMIN),
            "",
        )
        .await
        .assert_ok();
    }

    let mut tx = api.db().pool().begin().await?;
    let (project_id, repository_id): (i64, i64) = sqlx::query_as(
        "SELECT p.id, r.id FROM projects p JOIN repositories r ON r.project_id = p.id
         WHERE p.name = $1 AND r.name = $2",
    )
    .bind(PROJECT)
    .bind(REPOSITORY)
    .fetch_one(&mut *tx)
    .await?;
    let target = Target {
        repository_id,
        arch: ARCH.parse()?,
    };
    let epoch = SchedulerEpoch {
        arch: target.arch.clone(),
        epoch: 1,
    };
    sqlx::query(
        "INSERT INTO leader_epochs (name, epoch, holder, acquired_at) VALUES ($1, 1, 'osc-smoke', now())",
    )
    .bind(SchedulerEpoch::election_name(&epoch.arch))
    .execute(&mut *tx)
    .await?;
    let domain = domains::create_domain(&mut tx, "osc-smoke", None).await?;
    projects::set_domain(&mut tx, project_id, Some(domain.id)).await?;

    let digest = "a".repeat(64).parse::<Sha256>()?;
    let tool = snapshot(&mut tx, "OscTool", &digest).await?;
    let core = snapshot(&mut tx, "OscCore", &digest).await?;
    let context_source = |source: &Value| {
        json!({
            "project": source["project"],
            "snapshot_id": source["snapshot_id"],
            "commit": source["commit"],
        })
    };
    let inputs = json!({
        "schema_version": 1, "domain_id": domain.id, "release": "kirkstone",
        "executor_image": format!("sha256:{digest}"),
        "bitbake": context_source(&tool), "core_project": "OscCore", "core_snapshot": context_source(&core),
        "layers": [], "machine": "qemux86", "distro": "poky", "targets": ["image"],
        "config_rev": 1, "local_conf": "", "revisions": {}
    });
    let context = tasks::store_context(&mut tx, &target, &digest, &inputs).await?;
    let generation = plans::request(&mut tx, &target).await?;
    let task = plans::start_plan(
        &mut tx,
        &epoch,
        &target,
        generation,
        context,
        NonZeroU16::MIN,
    )
    .await?
    .context("start requested plan")?;
    let lease = tasks::claim(&mut tx, TaskKind::Plan, 1, Duration::from_secs(60))
        .await?
        .pop()
        .context("claim planner task")?
        .lease;
    tasks::complete(
        &mut tx,
        lease,
        Completion::Planned {
            blob_sha256: &digest,
            stats: &json!({}),
        },
    )
    .await?;
    let units = ["image", UNIT]
        .into_iter()
        .map(|name| {
            Ok(YoctoPlanUnit {
                unit: name.parse()?,
                pn: "image".into(),
                kind: YoctoPackageKind::Recipe,
                layer: "OscCore".parse()?,
                recipe_path: "recipes/image.bb".parse()?,
                appends: vec![],
                signature: digest.clone(),
                dependencies: vec![],
                missing_sstate: vec![],
                downloads: vec![],
                skip_reason: None,
                reason: None,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let plan = plans::ingest(
        &mut tx,
        &epoch,
        &target,
        task,
        Some(PlanIndex {
            blob_sha256: &digest,
            units: &units,
        }),
    )
    .await?;
    let packstatus = PackStatusSnapshot {
        format: 1,
        packages: [
            (
                "image".parse()?,
                PackageStatus {
                    code: PackageCode::Failed,
                    details: None,
                },
            ),
            (
                UNIT.parse()?,
                PackageStatus {
                    code: PackageCode::Succeeded,
                    details: None,
                },
            ),
        ]
        .into(),
    };
    PgPrpaState
        .store_if_changed(
            &mut tx,
            &epoch,
            &target,
            &PrpaStateUpdate {
                state: RepoStateCode::Published,
                details: None,
                dirty: false,
                packstatus,
                lastcheck: Some(json!({"yocto_plan_id": plan})),
            },
        )
        .await?;
    seed_adoption(
        &mut tx,
        &target,
        plan,
        &digest,
        json!({"bitbake": tool, "core": core, "layers": []}),
        artifact_digest,
    )
    .await?;
    tx.commit().await?;
    Ok(target)
}

async fn snapshot(tx: &mut PgTransaction<'_>, project: &str, digest: &Sha256) -> Result<Value> {
    let (snapshot_id, project_id): (i64, i64) = sqlx::query_as(
        "INSERT INTO yocto_layer_snapshots (project_id, commit_sha, subdir, manifest_sha256)
         SELECT id, $2, '', $3 FROM projects WHERE name = $1 RETURNING id, project_id",
    )
    .bind(project)
    .bind(COMMIT)
    .bind(digest.as_str())
    .fetch_one(&mut **tx)
    .await?;
    Ok(json!({
        "project": project, "project_id": project_id, "snapshot_id": snapshot_id, "commit": COMMIT
    }))
}

async fn seed_adoption(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    plan: i64,
    digest: &Sha256,
    sources: Value,
    artifact_digest: &str,
) -> Result<()> {
    // Start after typed import, without running BitBake or a scheduler.
    sqlx::query(
        "WITH adoption AS (
             INSERT INTO yocto_history_provenance
                 (repository_id, arch, job_id, attempt, adopted_at, finished_at, plan_id, plan_digest, config_rev, sources)
             VALUES ($1, $2, $3, $4, now(), now(), $5, $6, 1, $7)
             RETURNING repository_id, arch, job_id, attempt, plan_id, adopted_at
         )
         INSERT INTO yocto_unit_history
             (repository_id, arch, job_id, attempt, unit, plan_id, expected_signature, status, adopted_at)
         SELECT repository_id, arch, job_id, attempt, $8, plan_id, $6, 'succeeded', adopted_at FROM adoption",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(JOB)
    .bind(ATTEMPT)
    .bind(plan)
    .bind(digest.as_str())
    .bind(sources)
    .bind(UNIT)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO yocto_import_artifacts (job_id, attempt, unit, path, sha256, size)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(JOB)
    .bind(ATTEMPT)
    .bind(UNIT)
    .bind(ARTIFACT_PATH)
    .bind(artifact_digest)
    .bind(i64::try_from(ARTIFACT_BYTES.len())?)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn seed_repo(digest: &str) -> MockServer {
    let shard = MockServer::start().await;
    let unit_path = format!("/v1/yocto/{PROJECT}/{REPOSITORY}/{ARCH}/{UNIT}");
    let attempt = format!("{unit_path}/{JOB}/{ATTEMPT}");
    let logfile = format!("{attempt}/log");
    let auth = format!("Bearer {SERVICE_TOKEN}");
    Mock::given(method("GET"))
        .and(path(format!("{unit_path}/success")))
        .and(header("authorization", auth.as_str()))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"job_id": JOB, "attempt": ATTEMPT})),
        )
        .mount(&shard)
        .await;
    for slot in ["last", "succeeded"] {
        Mock::given(method("HEAD"))
            .and(path(logfile.as_str()))
            .and(query_param("select", slot))
            .and(header("authorization", auth.as_str()))
            .respond_with(
                ResponseTemplate::new(200).insert_header("content-length", LOG.len().to_string()),
            )
            .mount(&shard)
            .await;
    }
    Mock::given(method("GET"))
        .and(path(logfile.as_str()))
        .and(query_param("select", "last"))
        .and(header("authorization", auth.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_raw(LOG, "application/octet-stream"))
        .mount(&shard)
        .await;
    let end = LOG.len() - 1;
    Mock::given(method("GET"))
        .and(path(logfile))
        .and(query_param("select", "succeeded"))
        .and(header("authorization", auth.as_str()))
        .and(header("range", format!("bytes=4-{end}")))
        .respond_with(
            ResponseTemplate::new(206)
                .insert_header("content-range", format!("bytes 4-{end}/{}", LOG.len()))
                .set_body_raw(&LOG[4..], "application/octet-stream"),
        )
        .mount(&shard)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("{attempt}/artifact")))
        .and(query_param("path", ARTIFACT_PATH))
        .and(query_param("sha256", digest))
        .and(header("authorization", auth.as_str()))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("etag", format!("\"{digest}\""))
                .set_body_raw(ARTIFACT_BYTES, "application/octet-stream"),
        )
        .mount(&shard)
        .await;
    shard
}
