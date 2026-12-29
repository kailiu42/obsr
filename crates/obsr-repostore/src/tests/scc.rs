use obsr_db::build::scc::{
    SccError,
    ledger::{self, Component, Dispatch, Dispatched, Guard, Start, Started},
    policy,
};
use obsr_model::{
    scc::{ArtifactRef, PolicyMode, PolicyOptions, PolicyRevision, ViewRevision},
    types::{FileName, Producer},
};
use obsr_storage_client::{routes::SCC_RECONCILE_PATH, scc as wire, scc::FixedInput};

use super::*;

mod freeze;
mod unchanged;

fn successor(key: &str, members: &[&MultibuildName]) -> wire::Component {
    wire::Component {
        key: key.to_owned(),
        graph_hash: format!("{key}-graph"),
        members: members.iter().map(ToString::to_string).collect(),
    }
}

async fn reconcile_http(
    f: &Fixture,
    scheduler: &SchedulerEpoch,
    stable: Option<ViewRevision>,
    predecessors: &[ledger::RunVersion],
    successors: &[wire::Component],
) -> anyhow::Result<Response> {
    let request = wire::ReconcileRequest {
        prpa: format!("{PROJECT}/{REPO}/{ARCH}").parse::<Prpa>()?,
        epoch: wire::SchedulerEpoch {
            arch: scheduler.arch.clone(),
            epoch: scheduler.epoch,
        },
        stable,
        predecessors: predecessors
            .iter()
            .map(|run| wire::RunVersion {
                id: run.id,
                generation: run.generation,
                revision: run.revision,
            })
            .collect::<Vec<_>>(),
        successors,
    };
    Ok(send(
        &f.app,
        Method::POST,
        SCC_RECONCILE_PATH,
        SERVICE,
        &[("content-type", "application/json")],
        serde_json::to_vec(&request)?,
    )
    .await)
}

async fn reconciled<const N: usize>(response: Response) -> anyhow::Result<[ledger::RunVersion; N]> {
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 * 1024).await?;
    anyhow::ensure!(status == StatusCode::OK, "{status}: {body:?}");
    let runs: [wire::RunVersion; N] = serde_json::from_slice::<Vec<_>>(&body)?
        .try_into()
        .expect("one version per successor");
    Ok(runs.map(|run| ledger::RunVersion {
        id: run.id,
        generation: run.generation,
        revision: run.revision,
    }))
}

#[tokio::test]
async fn restart_reclaims_an_unbound_local_prepare() -> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let state = &f.store.state;
    let pin = crate::scc::prepare(state).await?;
    let contents = b"candidate staged before process exit";
    let hash = hex::encode(Sha256::digest(contents));
    let path = format!("scc/objects/{hash}").parse()?;
    importer::journal::write(&state.volume, &path, contents).await?;
    assert_eq!(crate::scc::gc::sweep(state).await?, 0);

    // Disarm normal Drop: the old producer stopped before binding its root.
    pin.persist();
    crate::scc::recover_prepares(state).await?;
    crate::scc::recover_prepares(state).await?;
    assert_eq!(crate::scc::gc::sweep(state).await?, 1);
    assert!(matches!(
        state.volume.open_object(&path).await,
        Err(obsr_filestore::StoreError::NotFound)
    ));
    Ok(())
}

async fn dispatch(
    tx: &mut sqlx::PgTransaction<'_>,
    f: &Fixture,
    scheduler: &SchedulerEpoch,
    run: ledger::RunVersion,
    member: &MultibuildName,
    actual: &ArtifactRef,
) -> anyhow::Result<ledger::RunVersion> {
    let meta = format!("{VERIFY}  {PACKAGE}\n");
    let Dispatched::New(_, run) = ledger::dispatch(
        tx,
        scheduler,
        Guard { run, stable: None },
        Dispatch {
            job: NewBuildJob {
                target: &f.target,
                package_name: member,
                job_name: member.as_str(),
                srcmd5: &SRC.parse()?,
                verifymd5: Some(&VERIFY.parse()?),
                rev: None,
                versrel: "1-1",
                recipe_type: None,
                recipe_max_jobs: None,
                bcnt: 1,
                reason: None,
                buildinfo: "<buildinfo/>",
                meta: &meta,
                meta_md5: &meta_md5(&meta),
                sign: false,
                dispatch_score: 0.0,
            },
            producer_id: f.package_id,
            actual,
            input_view: None,
        },
    )
    .await?
    else {
        anyhow::bail!("expected a new bounded job");
    };
    Ok(run)
}

#[tokio::test]
async fn rejected_scc_object_write_does_not_replace_existing_bytes() -> anyhow::Result<()> {
    let dir = tempfile::tempdir()?;
    let identity = VolumeIdentity::new("repo", "scc-space-test");
    let volume = Volume::open(dir.path(), identity, VolumeOptions::default()).await?;
    let source = "source.rpm".parse()?;
    importer::journal::write(&volume, &source, RPM_1).await?;
    let old = file("source.rpm", RPM_1);
    let stable = crate::scc::store_binary(
        &volume,
        volume.open_object(&source).await?,
        &old.sha256,
        old.size,
    )
    .await?;
    let new_source = "second.rpm".parse()?;
    importer::journal::write(&volume, &new_source, RPM_2).await?;
    drop(volume);
    let limited = Volume::open(
        dir.path(),
        VolumeIdentity::new("repo", "scc-space-test"),
        VolumeOptions {
            reserve_free_bytes: u64::MAX,
            ..VolumeOptions::default()
        },
    )
    .await?;
    let new = file("second.rpm", RPM_2);
    let error = crate::scc::store_binary(
        &limited,
        limited.open_object(&new_source).await?,
        &new.sha256,
        new.size,
    )
    .await
    .expect_err("volume free-space reserve blocks candidate object creation");
    assert!(matches!(
        error.downcast_ref::<obsr_filestore::StoreError>(),
        Some(obsr_filestore::StoreError::InsufficientSpace)
    ));
    let reader = limited.open_object(&stable.key.parse()?).await?;
    assert_eq!(
        importer::journal::read_prefix(reader, old.size).await?,
        RPM_1
    );
    let absent = format!("scc/objects/{}", new.sha256).parse()?;
    assert!(matches!(
        limited.open_object(&absent).await,
        Err(obsr_filestore::StoreError::NotFound)
    ));
    Ok(())
}

#[tokio::test]
async fn bounded_import_is_private_until_promoted_and_worker_input_stays_fixed()
-> anyhow::Result<()> {
    let f = Fixture::start().await?;
    let readiness = obsr_storage_client::routes::SCC_READINESS_PATH;
    assert_eq!(
        f.download(readiness).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        send(
            &f.app,
            Method::GET,
            readiness,
            "invalid-service",
            &[],
            Vec::new()
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED,
    );
    let arch = &f.target.arch;
    let leadership = LeaderElector::new(f.db())
        .acquire(&SchedulerEpoch::election_name(arch), "scc-repostore-test")
        .await?
        .context("scheduler leadership")?;
    let scheduler = SchedulerEpoch {
        arch: arch.clone(),
        epoch: leadership.epoch(),
    };
    let mut tx = f.db().pool().begin().await?;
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
    let members = [f.package.clone()];
    let other: MultibuildName = format!("{PACKAGE}:other").parse()?;
    let components = [
        Component {
            key: "ring",
            graph_hash: "graph",
            members: &members,
            candidate: None,
        },
        Component {
            key: "independent-ring",
            graph_hash: "other-graph",
            members: std::slice::from_ref(&other),
            candidate: None,
        },
    ];
    let Started::New(_, runs) = ledger::start(
        &mut tx,
        &scheduler,
        &f.target,
        Start {
            events: &["fixture"],
            policy_revision: policy.revision,
            stable: None,
            replaces: &[],
            components: &components,
        },
    )
    .await?
    else {
        anyhow::bail!("expected a fresh run");
    };
    tx.commit().await?;
    let [without_candidate] = reconciled(
        reconcile_http(
            &f,
            &scheduler,
            None,
            &runs[..1],
            &[successor("concrete-ring", &[&f.package])],
        )
        .await?,
    )
    .await?;
    let volume = &f.store.state.volume;
    let input_pin = crate::scc::prepare(&f.store.state).await?;
    // Install input bytes of the same filename from before this build. These need not
    // appear in the public catalog: they are an exact frozen input for this attempt.
    let source = "fixed-input-source".parse()?;
    importer::journal::write(volume, &source, RPM_1).await?;
    let commit_file = file("payload.rpm", RPM_1);
    let name: FileName = "payload.rpm".parse()?;
    let input = FixedInput {
        name: RPM_NAME.to_owned(),
        prpa: format!("{PROJECT}/{REPO}/{ARCH}").parse()?,
        producer: Producer::from(f.package.clone()),
        filename: name,
        sha256: commit_file.sha256.clone(),
        size: commit_file.size,
        artifact: crate::scc::store_binary(
            volume,
            volume.open_object(&source).await?,
            &commit_file.sha256,
            commit_file.size,
        )
        .await?,
        shard: project.repo_shard_id,
    };
    let retained_input = input.artifact.key.parse()?;
    let actual = crate::scc::store_inputs(volume, &[input]).await?;
    let independent_inputs = crate::scc::store_inputs(volume, &[]).await?;
    let mut tx = f.db().pool().begin().await?;
    let run = dispatch(
        &mut tx,
        &f,
        &scheduler,
        without_candidate,
        &f.package,
        &actual,
    )
    .await?;
    let independent = dispatch(
        &mut tx,
        &f,
        &scheduler,
        runs[1],
        &other,
        &independent_inputs,
    )
    .await?;
    input_pin.release_in(&mut tx).await?;
    tx.commit().await?;
    let lease = f.claim().await?;
    let token = capability(lease, 0, 0);
    let url = obsr_storage_client::routes::worker_binary_url(
        &"https://fixture.invalid/".parse()?,
        &format!("{PROJECT}/{REPO}/{ARCH}").parse()?,
        &Producer::from(f.package.clone()),
        &"payload.rpm".parse()?,
    )?;
    let fixed = send(
        &f.app,
        Method::GET,
        url.path(),
        token.as_str(),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(fixed.status(), StatusCode::OK);
    let files = f.stage_rpm(lease, RPM_2).await;
    assert_eq!(
        settlement(f.commit(lease, BuildOutcome::Succeeded, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&f.store.state).await?);
    let mut conn = f.db().pool().acquire().await?;
    let current = ledger::read_run(&mut conn, &f.target, run.id)
        .await?
        .context("live SCC run")?;
    assert!(current.candidate_view.is_some());
    let public = format!("{REPO_URL}/_repository/{FULL_NAME}");
    assert_eq!(f.download(&public).await.status(), StatusCode::NOT_FOUND);
    let stale = send(
        &f.app,
        Method::GET,
        url.path(),
        token.as_str(),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(stale.status(), StatusCode::FORBIDDEN);
    drop(conn);

    let second = f.claim().await?;
    let files = f.stage_rpm(second, RPM_1).await;
    assert_eq!(
        settlement(f.commit(second, BuildOutcome::Succeeded, files).await).await,
        CommitResponse::Accepted
    );
    assert!(importer::import_package(&f.store.state).await?);
    let mut conn = f.db().pool().acquire().await?;
    let independent = ledger::read_run(&mut conn, &f.target, independent.id)
        .await?
        .context("second component candidate")?
        .version;
    drop(conn);

    let predecessors = [current.version, independent];
    let newcomer: MultibuildName = format!("{PACKAGE}:new").parse()?;
    let combined = successor("combined", &[&f.package, &other, &newcomer]);
    let first_only = successor("first", &[&f.package]);
    let rejected = reconcile_http(
        &f,
        &scheduler,
        None,
        &predecessors,
        std::slice::from_ref(&first_only),
    )
    .await?;
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    let stale = reconcile_http(
        &f,
        &scheduler,
        Some(ViewRevision(1)),
        &predecessors,
        std::slice::from_ref(&combined),
    )
    .await?;
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    let [merged] =
        reconciled(reconcile_http(&f, &scheduler, None, &predecessors, &[combined]).await?).await?;
    let merged_snapshot = f
        .store
        .scc_snapshot(&scheduler, &f.target, Some(merged))
        .await?;
    assert!(merged_snapshot.stable.is_none());
    assert!(merged_snapshot.packages.contains_key(&f.package));
    assert!(merged_snapshot.packages.contains_key(&other));
    assert!(!merged_snapshot.packages.contains_key(&newcomer));
    let mut conn = f.db().pool().acquire().await?;
    assert!(
        ledger::run_members(&mut conn, &f.target, merged.id)
            .await?
            .contains(&newcomer.to_string())
    );
    assert!(
        ledger::spent_slots(&mut conn, &f.target, merged.generation)
            .await?
            .iter()
            .all(|slot| slot.member != newcomer.as_str())
    );
    drop(conn);
    let [first, independent] = reconciled(
        reconcile_http(
            &f,
            &scheduler,
            None,
            &[merged],
            &[first_only, successor("second", &[&other, &newcomer])],
        )
        .await?,
    )
    .await?;
    let first_snapshot = f
        .store
        .scc_snapshot(&scheduler, &f.target, Some(first))
        .await?;
    assert!(first_snapshot.packages.contains_key(&f.package));
    assert!(!first_snapshot.packages.contains_key(&other));

    let expected = Guard {
        run: first,
        stable: None,
    };
    let rejected = send(
        &f.app,
        Method::POST,
        obsr_storage_client::routes::SCC_PROMOTE_PATH,
        SERVICE,
        &[("content-type", "application/json")],
        serde_json::to_vec(&serde_json::json!({
            "prpa": format!("{PROJECT}/{REPO}/{ARCH}"),
            "epoch": {"arch": ARCH, "epoch": scheduler.epoch},
            "operation": {
                "guard": {"run": {"id": first.id, "generation": first.generation, "revision": first.revision}, "stable": null},
                "repositories": {(f.target.repository_id.to_string()): u64::MAX},
                "source_heads": {},
                "configs": {}
            }
        }))?,
    ).await;
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    assert_eq!(f.download(&public).await.status(), StatusCode::NOT_FOUND);
    let interrupted = f
        .store
        .interrupt_scc_projection(&scheduler, &f.target, expected)
        .await
        .expect_err("the committed promotion must leave an intent for recovery");
    assert_eq!(
        interrupted.to_string(),
        "interrupted after committing SCC promotion"
    );
    importer::recover(&f.store.state).await?;
    importer::recover(&f.store.state).await?;
    let published = f.download(&public).await;
    assert_eq!(published.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(published.into_body(), RPM_2.len()).await?.as_ref(),
        RPM_2
    );
    let mut conn = f.db().pool().acquire().await?;
    let rows = PgBinaries
        .list_package(&mut conn, &f.target, &Producer::from(f.package.clone()))
        .await?;
    let [row]: [_; 1] = rows.try_into().expect("one promoted binary");
    f.assert_provenance(
        &mut conn,
        lease.job,
        &[(row.id, &file("payload.rpm", RPM_2))],
    )
    .await?;
    drop(conn);
    assert_eq!(
        to_bytes(fixed.into_body(), RPM_1.len()).await?.as_ref(),
        RPM_1
    );
    let orphan = "detached SCC object";
    let digest = hex::encode(Sha256::digest(orphan.as_bytes()));
    let orphan_path = format!("scc/objects/{digest}").parse()?;
    let orphan_pin = crate::scc::prepare(&f.store.state).await?;
    importer::journal::write(volume, &orphan_path, orphan.as_bytes()).await?;
    assert_eq!(crate::scc::gc::sweep(&f.store.state).await?, 0);
    let mut tx = f.db().pool().begin().await?;
    orphan_pin.release_in(&mut tx).await?;
    tx.commit().await?;
    assert_eq!(crate::scc::gc::sweep(&f.store.state).await?, 1);
    assert!(matches!(
        volume.open_object(&orphan_path).await,
        Err(obsr_filestore::StoreError::NotFound)
    ));
    assert_eq!(
        volume.open_object(&retained_input).await?.len(),
        RPM_1.len() as u64
    );
    let stale_base = Guard {
        run: independent,
        stable: None,
    };
    assert!(
        f.store
            .promote_scc(&scheduler, &f.target, stale_base, None)
            .await
            .expect_err("the first promotion changed the stable merge base")
            .is::<SccError>()
    );
    let stable = f
        .store
        .scc_snapshot(&scheduler, &f.target, None)
        .await?
        .stable;
    // The test components have disjoint producers; the second component's
    // selected dependency envelope was not changed by the publication.
    let rebased = f
        .store
        .rebase_scc_candidate(&scheduler, &f.target, independent, stable)
        .await?;
    let interrupted = f
        .store
        .interrupt_scc_projection(
            &scheduler,
            &f.target,
            Guard {
                run: rebased,
                stable,
            },
        )
        .await
        .expect_err("second promotion committed before projecting its files");
    assert_eq!(
        interrupted.to_string(),
        "interrupted after committing SCC promotion"
    );
    let mut tx = f.db().pool().begin().await?;
    assert!(
        ledger::retire_terminal(
            &mut tx,
            &f.target,
            time::OffsetDateTime::now_utc() + time::Duration::hours(1),
        )
        .await?
            > 0
    );
    assert!(
        ledger::read_run(&mut tx, &f.target, rebased.id)
            .await?
            .is_none()
    );
    tx.commit().await?;
    importer::recover(&f.store.state).await?;
    importer::recover(&f.store.state).await?;
    for (member, rpm) in [(&f.package, RPM_2), (&other, RPM_1)] {
        let url = format!("{REPO_URL}/{member}/payload.rpm");
        let response = f.download(&url).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            to_bytes(response.into_body(), rpm.len()).await?.as_ref(),
            rpm
        );
    }
    let stale = f
        .store
        .promote_scc(&scheduler, &f.target, expected, None)
        .await
        .expect_err("obsolete generation");
    assert!(stale.is::<SccError>());

    let mut conn = f.db().pool().acquire().await?;
    let meta = PgBuildMeta
        .get(&mut conn, &f.target, &other)
        .await?
        .context("second promoted metadata")?;
    assert_eq!(meta.metadata.job_id, second.job.id);
    let rows = PgBinaries
        .list_package(&mut conn, &f.target, &Producer::from(other))
        .await?;
    assert_eq!(rows[0].file.sha256, file("payload.rpm", RPM_1).sha256);
    drop(conn);
    let retired = send(
        &f.app,
        Method::GET,
        url.path(),
        token.as_str(),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(
        retired.status(),
        StatusCode::FORBIDDEN,
        "a retired bounded job must not read the public binary now available at this URL"
    );
    Ok(())
}
