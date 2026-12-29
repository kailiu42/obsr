use std::{fmt::Write as _, time::Duration};

use anyhow::{Context as _, Result};
use obsr_db::build::{
    jobs::{BuildJobRepository, BuildJobSelector, MatchCursor, PgBuildJobQueue, PgBuildJobs},
    meta::{BuildMeta, BuildMetaContents, BuildMetaRepository, PgBuildMeta, meta_md5},
    prpa_state::{PgPrpaState, PrpaStateRepository},
    scheduling::SchedulingTarget,
    success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository},
};
use obsr_db::events::EventConsumer;
use obsr_db::source::{
    meta::FlagSpec,
    packages::{PackageRepository, PgPackages},
    projects::{PgProjects, ProjectRepository},
    revisions::{NewRevision, PgSources, SourceRepository, TreeEntry},
};
use obsr_db::testing::TestDb;
use obsr_model::events::{ProjectChange, ProjectChangedV1, SourceChange, SourceChangedV1};
use obsr_model::types::{
    BuildOutcome, FlagKind, FlagState, MultibuildName, PackageCode, RepoStateCode, Rev,
};
use obsr_solv::Pool;
use obsr_storage_client::buildinfo::proto::{GetBuildInfoRequest, get_build_info_request::Subject};
use obsr_storage_client::v1::OBSR_FULL_GENERATION;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use sqlx::{PgConnection, PgTransaction};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::path};

use super::{append_payload, consumer, mock_storage, process_batch, wait_for_event};
use crate::checker::{Checked, Checker};
use crate::core::lookat::Lookat;
use crate::runtime::fixtures::{Fixture, SRCMD5};
use crate::state::ArchState;
use crate::status::BuildAverage;

const PACKAGES: [&str; 3] = ["good", "retry", "exhausted"];

async fn seed_recipes(tx: &mut PgTransaction<'_>, project: i64, server: &MockServer) -> Result<()> {
    sqlx::query(
        "INSERT INTO project_config_revisions (project_id, rev, content, md5, user_login)
         VALUES ($1, 1, 'Type: spec', md5('Type: spec'), 'tester')",
    )
    .bind(project)
    .execute(&mut **tx)
    .await?;
    let srcmd5 = SRCMD5.parse()?;
    for name in PACKAGES {
        let package = PgPackages.create(tx, project, &name.parse()?).await?;
        let recipe = format!("Name: {name}\nVersion: 1\nRelease: 1\n");
        let md5 = meta_md5(&recipe);
        let mut sha256 = String::with_capacity(64);
        for byte in Sha256::digest(recipe.as_bytes()) {
            write!(sha256, "{byte:02x}")?;
        }
        let filename = format!("{name}.spec");
        PgSources
            .put_tree(
                tx,
                package.id,
                &srcmd5,
                &[TreeEntry::File {
                    name: filename.parse()?,
                    md5: md5.clone(),
                    sha256: sha256.parse()?,
                    size: recipe.len().try_into()?,
                }],
            )
            .await?;
        PgSources
            .insert_revision(
                tx,
                package.id,
                NewRevision {
                    rev: Rev::new(1),
                    vrev: None,
                    srcmd5: &srcmd5,
                    version: None,
                    user_login: &"tester".parse()?,
                    comment: None,
                    request_id: None,
                },
                None,
            )
            .await?;
        Mock::given(path(format!("/v1/src/Project/{name}/{md5}/{filename}")))
            .respond_with(ResponseTemplate::new(200).set_body_string(recipe))
            .mount(server)
            .await;
    }
    let mut solv = Pool::new();
    let repo = solv.repo_from_data("Project", &[])?;
    Mock::given(path("/v1/repo/Project/standard/x86_64/_full.solv"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(OBSR_FULL_GENERATION, "0")
                .set_body_bytes(solv.solv_bytes(repo)?),
        )
        .mount(server)
        .await;
    Ok(())
}

async fn import_results(test: &TestDb, fixture: &Fixture) -> Result<i64> {
    let pool = test.db().pool();
    let (exhausted, shard): (i64, i64) =
        sqlx::query_as("SELECT id, repo_shard_id FROM build_jobs WHERE package_name = 'exhausted'")
            .fetch_one(pool)
            .await?;
    let claims = PgBuildJobQueue::new(test.db())
        .claim_matching(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: fixture.epoch.arch.clone(),
                host_arch: fixture.epoch.arch.clone(),
                session_id: "check-meta-session".into(),
            },
            2,
            Duration::from_secs(60),
            "check-meta-worker",
            &mut MatchCursor::default(),
            |candidate| candidate.id.get() != exhausted,
        )
        .await?;
    assert_eq!(claims.len(), 2);
    let mut tx = pool.begin().await?;
    for claim in claims {
        let lease = claim.item.lease;
        PgBuildJobs.mark_started(&mut tx, lease).await?;
        let name: String = sqlx::query_scalar("SELECT package_name FROM build_jobs WHERE id = $1")
            .bind(lease.job.id.get())
            .fetch_one(&mut *tx)
            .await?;
        let outcome = if name == "good" {
            BuildOutcome::Succeeded
        } else {
            BuildOutcome::Failed
        };
        PgBuildJobs
            .commit_result(&mut tx, lease, &outcome, &[])
            .await?;
    }
    let imports = PgBuildJobs.claim_imports(&mut tx, shard, 2).await?;
    assert_eq!(imports.len(), 2);
    for import in imports {
        let source = import.verifymd5.unwrap_or(import.srcmd5);
        let failed = import.outcome == BuildOutcome::Failed;
        let text = if failed {
            format!(
                "{source}  {}\nfake to detect source changes...  fake\n",
                import.package_name
            )
        } else {
            import.meta.context("scheduled metadata")?
        };
        let metadata = BuildMeta {
            srcmd5: source,
            meta_md5: meta_md5(&text),
            is_fake: failed,
            contents: BuildMetaContents::Inline(text),
            job_id: import.job.id,
            job_attempt: import.job.attempt,
            consecutive_failures: u32::from(failed),
        };
        PgBuildMeta
            .put(&mut tx, &import.target, &import.package_name, &metadata)
            .await?;
        if !failed {
            PgSuccessMeta
                .put(
                    &mut tx,
                    &import.target,
                    &import.package_name,
                    &SuccessMeta {
                        srcmd5: metadata.srcmd5,
                        meta_md5: metadata.meta_md5,
                        contents: metadata.contents,
                        job_id: metadata.job_id,
                        job_attempt: metadata.job_attempt,
                    },
                )
                .await?;
        }
        PgBuildJobs
            .mark_imported_with_files(&mut tx, import.job, &[])
            .await?;
    }
    sqlx::query("UPDATE build_jobs SET attempt = max_attempts WHERE id = $1")
        .bind(exhausted)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(exhausted)
}

async fn edit_check_flags(
    tx: &mut PgTransaction<'_>,
    target: &SchedulingTarget,
    project_wide: bool,
    state: FlagState,
) -> Result<i64> {
    let update = |flags: &mut Vec<FlagSpec>| {
        flags.retain(|flag| flag.kind != FlagKind::Check);
        flags.push(FlagSpec {
            kind: FlagKind::Check,
            state,
            repository: None,
            arch: None,
        });
    };
    if project_wide {
        let mut meta = PgProjects.load_meta(tx, target.project_id).await?;
        update(&mut meta.children.flags);
        PgProjects
            .replace_meta(tx, target.project_id, &meta)
            .await?;
        return append_payload(
            tx,
            &ProjectChangedV1::new(target.project.clone(), ProjectChange::Meta),
        )
        .await;
    }
    let mut last = None;
    for name in PACKAGES {
        let name = name.parse()?;
        let package = PgPackages
            .get_by_name(tx, target.project_id, &name)
            .await?
            .context("package for check edit")?;
        let mut meta = PgPackages.load_meta(tx, package.id).await?;
        update(&mut meta.children.flags);
        PgPackages.replace_meta(tx, package.id, &meta).await?;
        last = Some(
            append_payload(
                tx,
                &SourceChangedV1::new(target.project.clone(), name, SourceChange::Meta),
            )
            .await?,
        );
    }
    last.context("no package flag edits")
}

async fn service_wakeup(
    event: i64,
    consumer: &EventConsumer,
    fixture: &Fixture,
    state: &mut ArchState,
    queue: &mut Lookat,
    checker: &Checker,
) -> Result<Checked> {
    wait_for_event(consumer, event).await?;
    let mut average = BuildAverage::default();
    while process_batch(
        consumer,
        &fixture.epoch,
        state,
        queue,
        checker,
        &mut average,
    )
    .await?
    {}
    let id = queue
        .pop(0)
        .context("outbox event should wake the target")?;
    assert_eq!(id, fixture.target.repository_id);
    assert_eq!(queue.pop(0), None);
    checker
        .check(&fixture.epoch, id, &state.targets, state.states())
        .await
}

type JobRow = (i64, String, i32, String, Option<String>);

async fn job_rows(conn: &mut PgConnection) -> Result<Vec<JobRow>> {
    Ok(sqlx::query_as(
        "SELECT id, state, attempt, buildinfo, cancel_mode FROM build_jobs ORDER BY id",
    )
    .fetch_all(conn)
    .await?)
}

async fn output_events(conn: &mut PgConnection) -> Result<Vec<(i64, String)>> {
    Ok(sqlx::query_as(
        "SELECT id, kind FROM events WHERE kind IN ('build.cancelled', 'repo.finished') ORDER BY id",
    )
    .fetch_all(conn)
    .await?)
}

#[tokio::test]
async fn check_only_outbox_edits_preserve_results_and_backoff() -> Result<()> {
    let test = TestDb::start().await;
    let fixture = Fixture::new(test.db()).await;
    let pool = test.db().pool();
    let id = fixture.target.repository_id;
    let mut state = ArchState::default();
    let server = MockServer::start().await;
    let mut tx = pool.begin().await?;
    state.reload(&mut tx, &fixture.epoch.arch).await?;
    seed_recipes(&mut tx, state.targets[&id].project_id, &server).await?;
    tx.commit().await?;
    let temp = tempfile::tempdir()?;
    let checker = Checker::new(
        pool.clone(),
        mock_storage(&server, temp.path())?,
        temp.path().join("cache"),
    );
    let consumer = consumer(pool, &fixture.epoch.arch).await?;
    let mut queue = Lookat::default();
    let initial = checker
        .check(&fixture.epoch, id, &state.targets, state.states())
        .await?;
    assert_eq!(initial.created, PACKAGES.len());
    state.set_state(id, initial.state);
    let mut conn = pool.acquire().await?;
    let queued = job_rows(&mut conn).await?;
    drop(conn);
    let mut tx = pool.begin().await?;
    let edit = edit_check_flags(&mut tx, &state.targets[&id], true, FlagState::Disable).await?;
    tx.commit().await?;
    let checked =
        service_wakeup(edit, &consumer, &fixture, &mut state, &mut queue, &checker).await?;
    assert_eq!(checked.created, 0);
    state.set_state(id, checked.state);
    let mut conn = pool.acquire().await?;
    assert_eq!(job_rows(&mut conn).await?, queued);
    assert!(output_events(&mut conn).await?.is_empty());
    drop(conn);

    let exhausted = import_results(&test, &fixture).await?;
    fixture
        .settle_exhausted(pool, &mut state, &mut queue)
        .await?;
    let mut conn = pool.acquire().await?;
    let completion: i64 =
        sqlx::query_scalar("SELECT max(id) FROM events WHERE kind = 'build.finished'")
            .fetch_one(&mut *conn)
            .await?;
    drop(conn);
    let baseline = service_wakeup(
        completion, &consumer, &fixture, &mut state, &mut queue, &checker,
    )
    .await?;
    assert_eq!(baseline.created, 0);
    assert_eq!(baseline.state.state, RepoStateCode::Finished);
    assert!(baseline.stale.is_empty());
    let checkpoint = baseline
        .state
        .lastcheck
        .as_ref()
        .context("initial checkpoint")?;
    let quick = checkpoint["quick"]["good"]
        .as_str()
        .context("warm comparison key")?;
    let guard = &checkpoint["exhausted"]["exhausted"];
    assert_eq!(guard["job"], exhausted);
    assert!(guard["meta_md5"].is_string());

    let good: MultibuildName = "good".parse()?;
    let retry: MultibuildName = "retry".parse()?;
    let exhausted_name: MultibuildName = "exhausted".parse()?;
    let statuses = &baseline.state.packstatus.packages;
    assert_eq!(statuses[&good].code, PackageCode::Succeeded);
    assert_eq!(statuses[&retry].code, PackageCode::Failed);
    assert_eq!(statuses[&exhausted_name].code, PackageCode::Failed);
    let mut conn = pool.acquire().await?;
    let good_names = std::slice::from_ref(&good);
    let success = PgSuccessMeta
        .get_many(&mut conn, &fixture.target, good_names)
        .await?;
    assert!(success.contains_key(&good));
    let results = PgBuildMeta.list(&mut conn, &fixture.target).await?;
    assert!(
        results
            .iter()
            .any(|meta| meta.package_name == retry && meta.is_fake)
    );
    let jobs = job_rows(&mut conn).await?;
    let events = output_events(&mut conn).await?;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].1, "repo.finished");
    drop(conn);
    state.set_state(id, baseline.state.clone());

    for (project_wide, cold, flag) in [
        (true, false, FlagState::Enable),
        (true, true, FlagState::Disable),
        (false, false, FlagState::Enable),
        (false, true, FlagState::Disable),
    ] {
        let mut tx = pool.begin().await?;
        if cold {
            // Remove only the quick comparison key so a full metadata comparison is required.
            let mut cold_state = state.state(id).context("current repository state")?.clone();
            cold_state
                .lastcheck
                .as_mut()
                .context("current checkpoint")?["quick"] = json!({});
            PgPrpaState
                .store_if_changed(&mut tx, &fixture.epoch, &fixture.target, &cold_state)
                .await?;
            state.set_state(id, cold_state);
        }
        let event = edit_check_flags(&mut tx, &state.targets[&id], project_wide, flag).await?;
        tx.commit().await?;
        let checked =
            service_wakeup(event, &consumer, &fixture, &mut state, &mut queue, &checker).await?;
        assert_eq!(checked.created, 0);
        assert!(checked.stale.is_empty());
        assert_eq!(checked.state.state, RepoStateCode::Finished);
        assert_eq!(&checked.state.packstatus.packages, statuses);
        let lastcheck = checked
            .state
            .lastcheck
            .as_ref()
            .context("post-edit checkpoint")?;
        assert_eq!(lastcheck["quick"]["good"], quick);
        assert_eq!(&lastcheck["exhausted"]["exhausted"], guard);
        let preview = checker
            .buildinfo(GetBuildInfoRequest {
                project: "Project".into(),
                repository: "standard".into(),
                arch: "x86_64".into(),
                subject: Some(Subject::Package(good.to_string())),
                ..Default::default()
            })
            .await?;
        assert_eq!(preview.error, None);
        assert_eq!(preview.check, Some(flag == FlagState::Enable));
        state.set_state(id, checked.state);

        let mut conn = pool.acquire().await?;
        assert_eq!(job_rows(&mut conn).await?, jobs);
        assert_eq!(output_events(&mut conn).await?, events);
        assert_eq!(PgBuildMeta.list(&mut conn, &fixture.target).await?, results);
        assert_eq!(
            PgSuccessMeta
                .get_many(&mut conn, &fixture.target, good_names)
                .await?,
            success
        );
    }
    drop(fixture);
    test.close().await;
    Ok(())
}
