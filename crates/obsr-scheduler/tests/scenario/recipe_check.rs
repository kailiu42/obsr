use anyhow::{Context, Result};
use obsr_db::{
    build::{
        jobs::{BuildJobRepository, PgBuildJobs},
        meta::{BuildMetaRepository, PgBuildMeta},
        prpa_state::{PgPrpaState, PrpaStateRepository},
        scheduling::list_target_jobs,
    },
    events::{NewEvent, append},
    source::{
        meta::FlagSpec,
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectRepository},
    },
};
use obsr_model::{
    events::{
        EventPayload, ProjectChange, ProjectChangedV1, RepoRebuildV1, SourceChange, SourceChangedV1,
    },
    types::{BuildOutcome, FlagKind, FlagState, JobId, MultibuildName, PackageCode},
    xml::{self, BuildInfo},
};
use obsr_storage_client::buildinfo::proto::{GetBuildInfoRequest, get_build_info_request::Subject};
use serde_json::json;
use sqlx::PgConnection;
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::timeout;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_json, method, path},
};

use super::{
    APP, STARTER,
    common::{ARCH, Fixture, REPO},
};

async fn emit<E: EventPayload>(conn: &mut PgConnection, event: &E) -> Result<()> {
    let payload = serde_json::to_value(event)?;
    append(
        conn,
        &NewEvent {
            kind: E::TYPE,
            version: i16::try_from(E::VERSION)?,
            payload: &payload,
        },
    )
    .await?;
    Ok(())
}

fn check_rule(state: FlagState) -> FlagSpec {
    FlagSpec {
        kind: FlagKind::Check,
        state,
        repository: None,
        arch: None,
    }
}

async fn set_project_checks(f: &Fixture, project: &str, rules: Vec<FlagSpec>) -> Result<()> {
    let target = f.target(project);
    let mut tx = f.pool().begin().await?;
    let mut meta = PgProjects.load_meta(&mut tx, target.project_id).await?;
    meta.children
        .flags
        .retain(|rule| rule.kind != FlagKind::Check);
    meta.children.flags.extend(rules);
    PgProjects
        .replace_meta(&mut tx, target.project_id, &meta)
        .await?;
    emit(
        &mut tx,
        &ProjectChangedV1::new(target.project.clone(), ProjectChange::Meta),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

async fn set_package_checks(f: &Fixture, state: FlagState) -> Result<()> {
    let target = f.target(STARTER);
    let name = APP.parse()?;
    let mut tx = f.pool().begin().await?;
    let package = PgPackages
        .get_by_name(&mut tx, target.project_id, &name)
        .await?
        .context("test source package")?;
    let mut meta = PgPackages.load_meta(&mut tx, package.id).await?;
    meta.children
        .flags
        .retain(|rule| rule.kind != FlagKind::Check);
    meta.children.flags.push(check_rule(state));
    PgPackages.replace_meta(&mut tx, package.id, &meta).await?;
    emit(
        &mut tx,
        &SourceChangedV1::new(target.project.clone(), name, SourceChange::Meta),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

fn request(project: &str, subject: Subject) -> GetBuildInfoRequest {
    GetBuildInfoRequest {
        project: project.into(),
        repository: REPO.into(),
        arch: ARCH.into(),
        subject: Some(subject),
        ..Default::default()
    }
}

async fn assert_preview(f: &Fixture, project: &str, package: &str, check: bool) -> Result<()> {
    let info = f
        .checker
        .buildinfo(request(project, Subject::Package(package.into())))
        .await?;
    assert_eq!(info.error, None, "{project}/{package}");
    assert_eq!(info.check, Some(check), "{project}/{package}");
    Ok(())
}

async fn dispatch_xml(f: &Fixture, job: JobId) -> Result<String> {
    let mut conn = f.pool().acquire().await?;
    Ok(PgBuildJobs
        .dispatch_inputs(&mut conn, job)
        .await?
        .context("serialized build job")?
        .buildinfo)
}

#[tokio::test]
async fn check_rules_follow_the_target_project_and_linked_flavor_mother() -> Result<()> {
    let source = "Source";
    let target = "Target";
    let default = "Default";
    let flavor = "app:extra";
    let mut f = Fixture::start_inline(
        r#"
projects:
  Source:
    config: "Type: spec"
    flags: {check: enable}
    packages:
      app:
        flags: {check: enable}
        files:
          app.spec: |
            Name: app
            Version: 1
            Release: 1
          _multibuild: '<multibuild buildemptyflavor="false"><flavor>extra</flavor></multibuild>'
      inherited:
        files:
          inherited.spec: |
            Name: inherited
            Version: 1
            Release: 1
  Target:
    config: "Type: spec"
    link: Source
    linkedbuild: all
  Default:
    config: |
      Type: spec
      BuildFlags: nocheck
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            Release: 1
"#,
    )
    .await?;
    let scoped = |state, repository: bool, arch: bool| -> Result<_> {
        Ok(FlagSpec {
            repository: repository.then(|| REPO.parse()).transpose()?,
            arch: arch.then(|| ARCH.parse()).transpose()?,
            ..check_rule(state)
        })
    };
    set_project_checks(
        &f,
        target,
        vec![
            scoped(FlagState::Disable, true, true)?,
            scoped(FlagState::Enable, true, false)?,
            scoped(FlagState::Enable, false, true)?,
        ],
    )
    .await?;

    assert_preview(&f, source, "inherited", true).await?;
    assert_preview(&f, target, "inherited", false).await?;
    assert_preview(&f, target, flavor, true).await?;
    assert_preview(&f, default, APP, true).await?;

    for (subject, expected) in [
        (Subject::Package(flavor.into()), true),
        (Subject::RepositoryFlavor("extra".into()), false),
    ] {
        let info = f
            .checker
            .buildinfo(GetBuildInfoRequest {
                upload: Some(b"Name: app\nVersion: 1\nRelease: 1\n".to_vec()),
                ..request(target, subject)
            })
            .await?;
        assert_eq!(info.error, None);
        assert_eq!(info.check, Some(expected));
    }

    assert_eq!(f.check(target).await?.created, 2);
    assert_eq!(f.check(default).await?.created, 1);
    for (project, package, expected) in [
        (target, flavor, true),
        (target, "inherited", false),
        (default, APP, true),
    ] {
        let lease = f.claim(project, package).await?;
        let info: BuildInfo = xml::from_str(&dispatch_xml(&f, lease.job.id).await?)?;
        assert_eq!(info.check, Some(expected), "{project}/{package}");
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn check_only_edits_keep_the_queued_snapshot_and_completed_result() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    let target = f.target(STARTER).target.clone();
    let app: MultibuildName = APP.parse()?;

    assert_eq!(f.check(STARTER).await?.created, 1);
    let old = {
        let mut conn = f.pool().acquire().await?;
        let jobs = list_target_jobs(&mut conn, &target).await?;
        let [job] = jobs.as_slice() else {
            anyhow::bail!("expected exactly one queued build");
        };
        job.job.id
    };
    let frozen = dispatch_xml(&f, old).await?;
    let frozen_info: BuildInfo = xml::from_str(&frozen)?;
    assert_eq!(frozen_info.check, Some(true));

    set_project_checks(&f, STARTER, vec![check_rule(FlagState::Disable)]).await?;
    assert_preview(&f, STARTER, APP, false).await?;
    let queued = f.check(STARTER).await?;
    assert_eq!(queued.created, 0);
    assert_eq!(
        queued.state.packstatus.packages[&app].code,
        PackageCode::Scheduled
    );
    assert_eq!(f.job_count(STARTER).await?, 1);
    let lease = f.claim(STARTER, APP).await?;
    assert_eq!(lease.job.id, old);
    assert_eq!(dispatch_xml(&f, old).await?, frozen);

    f.import(lease, BuildOutcome::Succeeded).await?;
    let imported = f.check(STARTER).await?;
    assert_eq!(
        imported.state.packstatus.packages[&app].code,
        PackageCode::Succeeded
    );
    let imported_checkpoint = imported.state.lastcheck.context("imported checkpoint")?;
    let quick = &imported_checkpoint["quick"][APP];
    assert!(quick.is_string(), "a warm metadata checkpoint is needed");
    let finished = f.events("repo.finished").await?;
    assert_eq!(finished.len(), 1);

    set_package_checks(&f, FlagState::Enable).await?;
    assert_preview(&f, STARTER, APP, true).await?;
    let mut warm = f.check(STARTER).await?;
    assert_eq!(warm.created, 0);
    assert_eq!(
        warm.state.packstatus.packages[&app].code,
        PackageCode::Succeeded
    );
    let checkpoint = warm.state.lastcheck.as_mut().context("warm checkpoint")?;
    assert_eq!(&checkpoint["quick"][APP], quick);

    // Drop only the optimization, forcing the next pass to compare full metadata.
    checkpoint["quick"] = json!({});
    let mut tx = f.pool().begin().await?;
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &target, &warm.state)
        .await?;
    tx.commit().await?;
    set_package_checks(&f, FlagState::Disable).await?;
    assert_preview(&f, STARTER, APP, false).await?;
    let cold = f.check(STARTER).await?;
    assert_eq!(cold.created, 0);
    assert_eq!(
        cold.state.packstatus.packages[&app].code,
        PackageCode::Succeeded
    );
    let cold_checkpoint = cold.state.lastcheck.context("cold checkpoint")?;
    assert_eq!(&cold_checkpoint["quick"][APP], quick);
    assert_eq!(f.job_count(STARTER).await?, 1);
    assert_eq!(f.events("repo.finished").await?, finished);

    // A scoped explicit rebuild removes the last metadata and emits its outbox event.
    let scheduled = f.target(STARTER);
    let mut event = RepoRebuildV1::new(scheduled.project.clone());
    event.package = Some(app.clone());
    event.repository = Some(scheduled.repository.clone());
    event.arch = Some(target.arch.clone());
    let mut tx = f.pool().begin().await?;
    assert_eq!(PgBuildMeta.delete_many(&mut tx, &target, &[app]).await?, 1);
    emit(&mut tx, &event).await?;
    tx.commit().await?;

    assert_eq!(f.check(STARTER).await?.created, 1);
    let rebuilt = f.claim(STARTER, APP).await?;
    assert_ne!(rebuilt.job.id, old);
    let info: BuildInfo = xml::from_str(&dispatch_xml(&f, rebuilt.job.id).await?)?;
    assert_eq!(info.check, Some(false));
    assert_eq!(info.srcmd5, frozen_info.srcmd5);
    assert_eq!(dispatch_xml(&f, old).await?, frozen);
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn source_rebuild_freezes_rules_committed_after_evaluation() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    let lease = f.claim(STARTER, APP).await?;
    let old: BuildInfo = xml::from_str(&dispatch_xml(&f, lease.job.id).await?)?;
    f.import(lease, BuildOutcome::Succeeded).await?;
    f.check(STARTER).await?;

    let id = f.target(STARTER).target.repository_id;
    let mut state = f.states[&id].clone();
    let status = state.packstatus.packages[APP].clone();
    state.packstatus.packages.insert("removed".parse()?, status);
    let mut tx = f.pool().begin().await?;
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &f.targets[&id].target, &state)
        .await?;
    tx.commit().await?;
    f.states.insert(id, state);
    f.change_source(STARTER, APP).await?;

    // The obsolete-package wipe sits between scheduler evaluation and enqueue.
    let entered = std::sync::Arc::new(Notify::new());
    let on_request = entered.clone();
    let (resume, wait) = std::sync::mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    Mock::given(method("POST"))
        .and(path(format!("/v1/repo/{STARTER}/{REPO}/{ARCH}/_wipe")))
        .and(body_json(json!({"packages":["removed"]})))
        .respond_with(move |_: &wiremock::Request| {
            on_request.notify_one();
            wait.lock()
                .expect("response lock")
                .recv_timeout(Duration::from_secs(10))
                .expect("check edit committed");
            ResponseTemplate::new(200).set_body_json(json!({"generation": 0}))
        })
        .expect(1)
        .mount(&f.server)
        .await;
    let update = async {
        timeout(Duration::from_secs(10), entered.notified()).await?;
        set_project_checks(&f, STARTER, vec![check_rule(FlagState::Disable)]).await?;
        resume.send(())?;
        Ok::<_, anyhow::Error>(())
    };
    let (checked, ()) =
        tokio::try_join!(f.checker.check(&f.epoch, id, &f.targets, &f.states), update)?;
    assert_eq!(checked.created, 1);
    let job = f.claim(STARTER, APP).await?.job.id;
    let current: BuildInfo = xml::from_str(&dispatch_xml(&f, job).await?)?;
    assert_ne!(current.srcmd5, old.srcmd5);
    assert_eq!(current.reason.as_deref(), Some("source change"));
    assert_eq!(current.check, Some(false));
    assert_eq!(old.check, Some(true));
    f.close().await;
    Ok(())
}
