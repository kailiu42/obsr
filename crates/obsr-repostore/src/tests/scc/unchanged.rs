use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository as _};

use super::*;

#[tokio::test]
async fn unchanged_promotion_supersedes_failure_without_replacing_success() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let succeeded = f.commit_rpm(RPM_1, FIRST_LOG).await?;
    assert!(importer::import_package(&f.store.state).await?);
    let failed = f.schedule().await?;
    let files = f.stage(failed, &[("logfile", b"failed build\n")]).await;
    assert_eq!(
        settlement(f.commit(failed, BuildOutcome::Failed, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&f.store.state).await?);
    let mut tx = f.db().pool().begin().await?;
    let prior = PgBuildMeta
        .get(&mut tx, &f.target, &f.package)
        .await?
        .context("failed current attempt")?;
    assert_eq!(prior.metadata.job_id, failed.job.id);

    let arch = f.target.arch.clone();
    let leadership = LeaderElector::new(f.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "scc-unchanged-test")
        .await?
        .context("scheduler leadership")?;
    let scheduler = SchedulerEpoch {
        arch,
        epoch: leadership.epoch(),
    };
    let project = PgProjects
        .get_by_name(&mut tx, &PROJECT.parse()?)
        .await?
        .context("test project")?;
    let policy = policy::write_policy(
        &mut tx,
        project.id,
        PolicyRevision(0),
        PolicyOptions {
            mode: Some(PolicyMode::Bounded),
            ..PolicyOptions::default()
        },
        &"test-scc".parse()?,
    )
    .await?;
    let components = [Component {
        key: "legacy-seeded-ring",
        graph_hash: "same-graph",
        members: std::slice::from_ref(&f.package),
        candidate: None,
    }];
    let Started::New(_, runs) = ledger::start(
        &mut tx,
        &scheduler,
        &f.target,
        Start {
            events: &["retry"],
            policy_revision: policy.revision,
            stable: None,
            replaces: &[],
            components: &components,
        },
    )
    .await?
    else {
        anyhow::bail!("expected a new bounded generation");
    };
    let prepared = f.store.prepare_scc_inputs(&[]).await?;
    let run = dispatch(
        &mut tx,
        &f,
        &scheduler,
        runs[0],
        &f.package,
        prepared.reference(),
    )
    .await?;
    prepared.bind(&mut tx).await?;
    tx.commit().await?;

    let unchanged = f.claim().await?;
    let files = f.stage(unchanged, &[("logfile", b"same result\n")]).await;
    assert_eq!(
        settlement(f.commit(unchanged, BuildOutcome::Unchanged, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&f.store.state).await?);
    let mut conn = f.db().pool().acquire().await?;
    let current = PgBuildMeta
        .get(&mut conn, &f.target, &f.package)
        .await?
        .context("public current metadata")?;
    assert_eq!(current.metadata.job_id, failed.job.id);
    let ready = ledger::read_run(&mut conn, &f.target, run.id)
        .await?
        .context("candidate run")?;
    drop(conn);
    let [successor] = reconciled(
        reconcile_http(
            &f,
            &scheduler,
            None,
            &[ready.version],
            &[successor("unchanged-successor", &[&f.package])],
        )
        .await?,
    )
    .await?;
    let interrupted = f
        .store
        .interrupt_scc_projection(
            &scheduler,
            &f.target,
            Guard {
                run: successor,
                stable: None,
            },
        )
        .await
        .expect_err("interrupt after committing the unchanged result");
    assert_eq!(
        interrupted.to_string(),
        "interrupted after committing SCC promotion"
    );
    importer::recover(&f.store.state).await?;
    importer::recover(&f.store.state).await?;

    let mut conn = f.db().pool().acquire().await?;
    let current = PgBuildMeta
        .get(&mut conn, &f.target, &f.package)
        .await?
        .context("promoted current metadata")?;
    assert_eq!(current.metadata.job_id, unchanged.job.id);
    assert_eq!(current.metadata.consecutive_failures, 0);
    let success = PgSuccessMeta
        .get_many(&mut conn, &f.target, std::slice::from_ref(&f.package))
        .await?;
    assert_eq!(success[&f.package].metadata.job_id, succeeded.job.id);
    drop(conn);
    let binary = f
        .download(&format!("{REPO_URL}/{PACKAGE}/payload.rpm"))
        .await;
    assert_eq!(binary.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(binary.into_body(), RPM_1.len()).await?.as_ref(),
        RPM_1
    );
    let log = f.download(&format!("{REPO_URL}/{PACKAGE}/_log")).await;
    assert_eq!(log.status(), StatusCode::OK);
    let log = to_bytes(log.into_body(), 4096).await?;
    assert!(log.starts_with(FIRST_LOG));
    assert!(log.ends_with(b"returned same result, skipped\n"));
    let success_log = f
        .download(&format!("{REPO_URL}/{PACKAGE}/_log?which=succeeded"))
        .await;
    assert_eq!(success_log.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(success_log.into_body(), FIRST_LOG.len())
            .await?
            .as_ref(),
        FIRST_LOG
    );
    let failure = RepoLayout::failure_log(f.target.repository_id, &f.target.arch, &f.package)?;
    assert!(matches!(
        f.store.state.volume.open_object(&failure).await,
        Err(obsr_filestore::StoreError::NotFound)
    ));
    Ok(())
}
