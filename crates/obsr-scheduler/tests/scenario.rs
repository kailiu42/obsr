#[expect(dead_code, reason = "the conflict tests use different fixture helpers")]
mod common;

#[path = "scenario/dispatch_tail.rs"]
mod dispatch_tail;
#[path = "scenario/recipe_check.rs"]
mod recipe_check;

use std::{collections::BTreeSet, time::Duration};

use anyhow::{Context, Result};
use common::{ARCH, Fixture, HDR, NEW_SOURCE, OLD_SOURCE, REPO, binary};
use obsr_buildrecipe::prjconf::RepositoryFormat;
use obsr_db::{
    advisory,
    build::{
        BuildError, SchedulerEpoch,
        binaries::{BinaryRepository, PgBinaries},
        jobs::{BuildJobRepository, BuildJobState, CancelMode, PgBuildJobs},
        meta::{BuildMetaContents, BuildMetaRepository, PgBuildMeta, meta_md5},
        provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch},
        prpa_state::{PgPrpaState, PrpaStateRepository},
        success_meta::{PgSuccessMeta, SuccessMeta, SuccessMetaRepository},
    },
    leader::LeaderElector,
    publish::{PgPublishedRepos, PublishedRepoRepository},
    source::{
        packages::{PackageRepository, PgPackages},
        prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository},
    },
    testing::terminate_advisory_lock_holder,
};
use obsr_model::{
    types::{BuildOutcome, JobId, MultibuildName, PackageCode, RepoStateCode},
    xml::{self, BuildInfo},
};
use obsr_scheduler::conflict::ConflictCause;
use serde_json::json;
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_json, method, path},
};

const CHANGED_HDR: &str = "fedcba9876543210fedcba9876543210";
const STARTER: &str = "Starter";
const APP: &str = "app";
const FORMAT_SWITCH: &str = r#"
projects:
  Starter:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            Release: 1
          app.dsc: |
            Format: 3.0 (native)
            Source: app
            Version: 1
"#;

async fn set_starter_config(f: &Fixture, content: &str) -> Result<()> {
    let mut tx = f.pool().begin().await?;
    PgProjectConfigs
        .commit(
            &mut tx,
            f.target(STARTER).project_id,
            NewProjectConfig {
                content,
                user_login: &"fixture".parse()?,
                comment: None,
                request_id: None,
            },
        )
        .await?;
    tx.commit().await?;
    Ok(())
}

async fn assert_recipe(f: &Fixture, job: JobId, file: &str) -> Result<()> {
    let mut conn = f.pool().acquire().await?;
    let inputs = PgBuildJobs
        .dispatch_inputs(&mut conn, job)
        .await?
        .context("scheduled build inputs")?;
    let info: BuildInfo = xml::from_str(&inputs.buildinfo)?;
    assert_eq!(info.file.as_deref(), Some(file));
    assert_eq!(
        info.srcmd5.as_ref().map(|src| src.as_str()),
        Some(OLD_SOURCE)
    );
    Ok(())
}

#[tokio::test]
async fn path_import_during_check_keeps_jobs_and_defers_completion() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.race_solv("Inputs");
    let checked = f.check(STARTER).await?;
    assert_eq!(
        checked.stale,
        BTreeSet::from([ConflictCause::PathGeneration])
    );
    assert_eq!(checked.created, 1);
    assert_eq!(f.job_count(STARTER).await?, 1);
    assert!(checked.state.dirty);
    assert!(f.events("repo.finished").await?.is_empty());

    f.import(f.claim(STARTER, APP).await?, BuildOutcome::Succeeded)
        .await?;
    let published = f.check(STARTER).await?;
    let generation =
        published.state.lastcheck.context("published checkpoint")?["published_generation"]
            .as_i64()
            .context("published generation")?;
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    // A source-only rebuild changes readiness without advancing the local
    // generation. The suppressed transition must still publish on recheck.
    f.change_source(STARTER, APP).await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.import(f.claim(STARTER, APP).await?, BuildOutcome::Succeeded)
        .await?;
    f.race_solv("Inputs");
    let stale = f.check(STARTER).await?;
    assert_eq!(stale.stale, BTreeSet::from([ConflictCause::PathGeneration]));
    assert!(stale.state.dirty);
    assert_eq!(stale.state.state, RepoStateCode::Finished);
    assert_eq!(
        stale.state.lastcheck.context("stale checkpoint")?["published_generation"],
        generation,
    );
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    let clean = f.check(STARTER).await?;
    assert!(clean.stale.is_empty());
    f.assert_expected(STARTER, "imported").await?;
    assert_eq!(
        clean.state.lastcheck.context("clean checkpoint")?["published_generation"],
        generation,
    );
    assert_eq!(f.events("repo.finished").await?.len(), 2);
    f.check(STARTER).await?;
    assert_eq!(f.events("repo.finished").await?.len(), 2);
    f.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dispatch_during_check_preserves_the_lease_and_commits_the_snapshot() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    let id = f.target(STARTER).target.repository_id;
    // The obsolete-package wipe runs after evaluation and before the fenced
    // write. Hold that response until another connection starts the job.
    let mut old = f.states[&id].clone();
    let package = APP.parse::<MultibuildName>()?;
    old.packstatus.packages.insert(
        "removed".parse()?,
        old.packstatus.packages[&package].clone(),
    );
    old.dirty = true;
    let mut tx = f.pool().begin().await?;
    PgPrpaState
        .store_if_changed(&mut tx, &f.epoch, &f.targets[&id].target, &old)
        .await?;
    tx.commit().await?;
    f.states.insert(id, old);
    let started = std::sync::Arc::new(tokio::sync::Notify::new());
    let on_request = started.clone();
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
                .expect("job starts");
            ResponseTemplate::new(200).set_body_json(json!({"generation":0}))
        })
        .expect(1)
        .mount(&f.server)
        .await;
    let dispatch = async {
        tokio::time::timeout(Duration::from_secs(10), started.notified()).await?;
        let lease = f.claim(STARTER, APP).await?;
        resume.send(())?;
        Ok::<_, anyhow::Error>(lease)
    };
    let (checked, lease) = tokio::try_join!(
        f.checker.check(&f.epoch, id, &f.targets, &f.states),
        dispatch
    )?;
    assert_eq!(checked.created, 0);
    let mut conn = f.pool().acquire().await?;
    let current = PgBuildJobs
        .locate(&mut conn, lease.job.id)
        .await?
        .context("active attempt")?;
    assert_eq!(current.job, lease.job);
    assert_eq!(current.state, obsr_db::build::jobs::BuildJobState::Building);
    assert_eq!(current.cancel_mode, None);
    let state = PgPrpaState
        .load(&mut conn, &f.targets[&id].target)
        .await?
        .context("snapshot")?;
    assert!(!state.content.dirty);
    assert_eq!(state.content, checked.state);
    assert_eq!(state.content.packstatus.packages.len(), 1);
    drop(conn);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_success_meta_only_breaks_its_consumer() -> Result<()> {
    let mut f = Fixture::start("rebuild").await?;
    let project = "Transitive";
    f.check(project).await?;
    let lease = f.claim(project, "provider").await?;
    f.import_binary(
        project,
        lease,
        binary("provider-lib", "provider", HDR),
        RepositoryFormat::Rpm,
    )
    .await?;
    let mut tx = f.pool().begin().await?;
    let provider: MultibuildName = "provider".parse()?;
    let consumer: MultibuildName = "consumer".parse()?;
    let text = format!("{OLD_SOURCE}  provider\nmalformed dependency\n");
    PgSuccessMeta
        .put(
            &mut tx,
            &f.target(project).target,
            &provider,
            &SuccessMeta {
                srcmd5: OLD_SOURCE.parse()?,
                meta_md5: meta_md5(&text),
                contents: BuildMetaContents::Inline(text),
                job_id: lease.job.id,
                job_attempt: lease.job.attempt,
            },
        )
        .await?;
    tx.commit().await?;
    let result = f.check(project).await?;
    assert_eq!(result.created, 0);
    let packages = result.state.packstatus.packages;
    assert_eq!(packages[&provider].code, PackageCode::Succeeded);
    assert_eq!(packages[&consumer].code, PackageCode::Broken);
    assert!(
        packages[&consumer]
            .details
            .as_deref()
            .is_some_and(|s| s.contains("provider"))
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn first_build_pins_inputs_and_import_does_not_loop() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.assert_expected(STARTER, "initial").await?;
    assert!(f.events("repo.finished").await?.is_empty());

    let lease = f.claim(STARTER, APP).await?;
    f.import(lease, BuildOutcome::Succeeded).await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    f.assert_expected(STARTER, "imported").await?;
    let event = f.finished_event(STARTER, None);
    assert_eq!(
        f.events("repo.finished").await?,
        std::slice::from_ref(&event)
    );

    assert_eq!(f.check(STARTER).await?.created, 0);
    f.assert_expected(STARTER, "imported").await?;
    assert_eq!(
        f.job_count(STARTER).await?,
        1,
        "the imported attempt must be the only job"
    );
    assert_eq!(
        f.events("repo.finished").await?,
        std::slice::from_ref(&event)
    );

    f.update_solv(STARTER, []).await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    assert_eq!(f.check(STARTER).await?.created, 0);
    assert_eq!(f.events("repo.finished").await?, [event.clone(), event]);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn format_change_rebuilds_a_completed_source_but_publish_flags_do_not() -> Result<()> {
    let mut f = Fixture::start_inline(FORMAT_SWITCH).await?;
    let app: MultibuildName = APP.parse()?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    let rpm = f.claim(STARTER, APP).await?;
    assert_recipe(&f, rpm.job.id, "app.spec").await?;
    f.import(rpm, BuildOutcome::Succeeded).await?;
    let checked = f.check(STARTER).await?;
    assert_eq!(
        checked.state.packstatus.packages[&app].code,
        PackageCode::Succeeded
    );
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    set_starter_config(&f, "Type: spec\nPublishFlags: createempty\n").await?;
    let checked = f.check(STARTER).await?;
    assert_eq!(checked.created, 0);
    assert_eq!(f.job_count(STARTER).await?, 1);
    assert_eq!(f.events("repo.finished").await?.len(), 2);

    // Neither the source tree nor its dependency metadata has changed.
    set_starter_config(&f, "Type: dsc\nPublishFlags: createempty\n").await?;
    let switched = f.check(STARTER).await?;
    assert_eq!(switched.created, 1);
    assert_eq!(
        switched.state.packstatus.packages[&app].code,
        PackageCode::Scheduled
    );
    assert_eq!(f.events("repo.finished").await?.len(), 2);
    let deb = f.claim(STARTER, APP).await?;
    assert_recipe(&f, deb.job.id, "app.dsc").await?;
    f.import(deb, BuildOutcome::Succeeded).await?;

    let checked = f.check(STARTER).await?;
    assert_eq!(checked.created, 0);
    assert_eq!(
        checked.state.packstatus.packages[&app].code,
        PackageCode::Succeeded
    );
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn format_change_discards_a_leased_job_for_the_same_source() -> Result<()> {
    let mut f = Fixture::start_inline(FORMAT_SWITCH).await?;
    let app: MultibuildName = APP.parse()?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    let rpm = f.claim(STARTER, APP).await?;
    assert_recipe(&f, rpm.job.id, "app.spec").await?;

    set_starter_config(&f, "Type: spec\nPublishFlags: createempty\n").await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    let mut conn = f.pool().acquire().await?;
    let old = PgBuildJobs
        .locate(&mut conn, rpm.job.id)
        .await?
        .context("RPM job")?;
    assert_eq!(
        old.cancel_mode, None,
        "publish flags must not affect an active job"
    );
    drop(conn);

    set_starter_config(&f, "Type: dsc\nPublishFlags: createempty\n").await?;
    let checked = f.check(STARTER).await?;
    assert_eq!(
        checked.created, 0,
        "the old worker still owns the runnable slot"
    );
    assert_eq!(
        checked.state.packstatus.packages[&app].code,
        PackageCode::Scheduled
    );
    assert!(f.events("repo.finished").await?.is_empty());
    let mut tx = f.pool().begin().await?;
    let old = PgBuildJobs
        .locate(&mut tx, rpm.job.id)
        .await?
        .context("RPM job")?;
    assert_eq!(old.cancel_mode, Some(CancelMode::Discard));
    PgBuildJobs.release(&mut tx, rpm).await?;
    tx.commit().await?;

    assert_eq!(f.check(STARTER).await?.created, 1);
    let replacement = f.claim(STARTER, APP).await?;
    assert_ne!(replacement.job.id, rpm.job.id);
    assert_recipe(&f, replacement.job.id, "app.dsc").await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    assert_eq!(f.job_count(STARTER).await?, 2);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn completion_waits_for_unpublish_and_records_its_generation() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    f.import(f.claim(STARTER, APP).await?, BuildOutcome::Succeeded)
        .await?;
    let id = f.target(STARTER).target.repository_id;
    let mut tx = f.pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &id.to_string()).await?;
    let started = PgPublishedRepos.begin(&mut tx, id).await?;
    let withdrawn = PgPublishedRepos.unpublish(&mut tx, id, started).await?;

    // Wait for actual contention, not a delay that could let the scheduler
    // start after the commit and miss a read-before-lock regression.
    let commit = async move {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_locks
                 WHERE locktype = 'advisory' AND NOT granted
                   AND pg_backend_pid() = ANY(pg_blocking_pids(pid))
             )",
        )
        .fetch_one(&mut *tx)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tx.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(f.check(STARTER), commit)
    })
    .await
    .context("scheduler must wait for the publication order lock")??;

    // The completion and the finished state must be the same committed write.
    let (version, payload): (i16, serde_json::Value) = sqlx::query_as(
        "SELECT e.version, e.payload FROM events e JOIN prpa_state s ON e.xmin = s.xmin
         WHERE e.kind = 'repo.finished' AND s.repository_id = $1 AND s.arch = $2",
    )
    .bind(id)
    .bind(ARCH)
    .fetch_one(f.pool())
    .await?;
    assert_eq!(version, 2);
    assert_eq!(payload, f.finished_event(STARTER, Some(withdrawn)));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn dependency_and_policy_golden_cases() -> Result<()> {
    let mut f = Fixture::start("policies").await?;
    for project in [
        "Upstream",
        "Blocked",
        "Local",
        "Shadowed",
        "Never",
        "Chain",
        "Errors",
        "Flags",
        "Broken",
        "Cycle",
        "LinkOff",
        "LinkLocal",
        "LinkAll",
    ] {
        f.check(project).await?;
        f.assert_expected(project, project).await?;
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn multibuild_golden_cases() -> Result<()> {
    let mut f = Fixture::start("multibuild").await?;
    f.check("Multibuild").await?;
    f.assert_expected("Multibuild", "Multibuild").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn multibuild_base_without_matching_spec_schedules_only_flavors() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Starter:
    config: "Type: spec"
    packages:
      000release-packages:
        files:
          _multibuild: |
            <multibuild>
              <package>openSUSE-release</package>
              <package>openSUSE-release-appliance</package>
            </multibuild>
          openSUSE-release.spec: |
            Name: openSUSE-release
            Version: 1
            Release: 1
          openSUSE-release-appliance.spec: |
            Name: openSUSE-release-appliance
            Version: 1
            Release: 1
          stub.spec: |
            Name: stub
            Version: 1
            Release: 1
"#,
    )
    .await?;
    let base: MultibuildName = "000release-packages".parse()?;
    let flavors = [
        (
            "000release-packages:openSUSE-release",
            "openSUSE-release.spec",
        ),
        (
            "000release-packages:openSUSE-release-appliance",
            "openSUSE-release-appliance.spec",
        ),
    ];

    let initial = f.check(STARTER).await?;
    assert_eq!(initial.created, 2);
    let packages = &initial.state.packstatus.packages;
    assert_eq!(packages[&base].code, PackageCode::Excluded);
    for (package, recipe) in flavors {
        let name: MultibuildName = package.parse()?;
        assert_eq!(packages[&name].code, PackageCode::Scheduled);
        let lease = f.claim(STARTER, package).await?;
        assert_recipe(&f, lease.job.id, recipe).await?;
    }
    assert_eq!(f.job_count(STARTER).await?, 2);

    let repeated = f.check(STARTER).await?;
    assert_eq!(repeated.created, 0);
    assert_eq!(
        repeated.state.packstatus.packages[&base].code,
        PackageCode::Excluded
    );
    assert_eq!(f.job_count(STARTER).await?, 2);
    for (package, _) in flavors {
        assert!(f.try_claim(STARTER, package).await?.is_none(), "{package}");
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn a_linked_flavor_keeps_its_original_base_package_id() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Base:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            Release: 1
          _multibuild: '<multibuild buildemptyflavor="false"><flavor>extra</flavor></multibuild>'
  Destination:
    config: "Type: spec"
    link: Base
    linkedbuild: all
"#,
    )
    .await?;
    let flavor = "app:extra";
    assert_eq!(f.check("Destination").await?.created, 1);
    let lease = f.claim("Destination", flavor).await?;

    let base = APP.parse()?;
    let project = f.target("Base").project_id;
    let mut tx = f.pool().begin().await?;
    let original = PgPackages
        .get_by_name(&mut tx, project, &base)
        .await?
        .context("linked base package")?;
    PgPackages.soft_delete(&mut tx, original.id).await?;
    let replacement = PgPackages.create(&mut tx, project, &base).await?;
    assert_ne!(replacement.id, original.id);
    tx.commit().await?;

    f.import_binary(
        "Destination",
        lease,
        binary("app-extra", flavor, HDR),
        RepositoryFormat::Rpm,
    )
    .await?;
    let target = &f.target("Destination").target;
    let mut conn = f.pool().acquire().await?;
    let full = PgBinaries.list_full(&mut conn, target).await?;
    let [entry] = full.as_slice() else {
        anyhow::bail!("expected the linked flavor's output: {full:?}");
    };
    let producer = flavor.parse()?;
    let evidence = BinaryEvidence {
        binary_id: entry.binary.id,
        target,
        producer: &producer,
        sha256: &entry.binary.file.sha256,
        size: entry.binary.file.size,
        job: Some(lease.job),
    };
    assert_eq!(
        PgBinaryProvenance.verify(&mut conn, &[evidence]).await?,
        [ProvenanceMatch::Verified {
            package_id: original.id,
            job: lease.job,
        }]
    );
    drop(conn);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn support_installs_do_not_mask_explicit_rebuild_inputs() -> Result<()> {
    // Build.pm get_deps removes pure Support from tracked packages. With
    // ignorerebuildforsupport it also stops traversal through that package.
    let mut f = Fixture::start_inline(
        r#"
projects:
  Inputs:
    config: "Type: spec"
  Default:
    paths: [Inputs]
    config: |
      Type: spec
      Support: helper
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            BuildRequires: compiler
  Ignore:
    paths: [Inputs]
    config: |
      Type: spec
      Support: helper
      ExpandFlags: ignorerebuildforsupport
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            BuildRequires: compiler
      explicit:
        files:
          explicit.spec: |
            Name: explicit
            Version: 1
            BuildRequires: helper
"#,
    )
    .await?;
    let inputs = |helper, runtime| {
        let mut compiler = binary("compiler", "compiler", OLD_SOURCE);
        compiler.requires.push("helper".into());
        let mut tool = binary("helper", "helper", helper);
        tool.requires.push("runtime".into());
        [compiler, tool, binary("runtime", "runtime", runtime)]
    };
    f.update_solv("Inputs", inputs(OLD_SOURCE, OLD_SOURCE))
        .await?;
    for (project, packages) in [("Default", &[APP][..]), ("Ignore", &[APP, "explicit"][..])] {
        assert_eq!(f.check(project).await?.created, packages.len());
        for package in packages {
            let lease = f.claim(project, package).await?;
            let mut conn = f.pool().acquire().await?;
            let job = PgBuildJobs
                .dispatch_inputs(&mut conn, lease.job.id)
                .await?
                .context("queued inputs")?;
            drop(conn);
            let info: obsr_model::xml::BuildInfo = obsr_model::xml::from_str(&job.buildinfo)?;
            let helper = info
                .build_dependencies
                .iter()
                .find(|dep| dep.name.as_deref() == Some("helper"))
                .context("Support must be installed")?;
            assert_eq!(helper.notmeta == Some(true), *package == APP);
            f.import(lease, BuildOutcome::Succeeded).await?;
        }
        assert_eq!(f.check(project).await?.created, 0);
    }
    f.update_solv("Inputs", inputs(CHANGED_HDR, OLD_SOURCE))
        .await?;
    assert_eq!(f.check("Default").await?.created, 0);
    assert_eq!(f.check("Ignore").await?.created, 1);
    f.import(
        f.claim("Ignore", "explicit").await?,
        BuildOutcome::Succeeded,
    )
    .await?;
    f.update_solv("Inputs", inputs(CHANGED_HDR, CHANGED_HDR))
        .await?;
    assert_eq!(f.check("Default").await?.created, 1);
    assert_eq!(f.check("Ignore").await?.created, 1);
    f.claim("Ignore", "explicit").await?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn kernel_bootstrap_rebuilds_on_a_debian_build_dependency_object_change() -> Result<()> {
    const ROOT: &str = "Bootstrap";
    const INPUTS: &str = "DebianInputs";
    const BOOTSTRAP: &str = "kernel-obs-build";
    const CONSUMER: &str = "Consumer";
    let mut f = Fixture::start_inline(
        r#"
projects:
  DebianInputs:
    config: "Type: dsc"
  Bootstrap:
    paths: [DebianInputs]
    rebuild: direct
    config: |
      Type: dsc
      Support: system-tool
    packages:
      kernel-obs-build:
        files:
          kernel-obs-build.dsc: |
            Format: 3.0 (native)
            Source: kernel-obs-build
            Version: 1
            Build-Depends: kernel-meta
      app:
        files:
          app.dsc: |
            Format: 3.0 (native)
            Source: app
            Version: 1
            Build-Depends: kernel-meta
  Consumer:
    paths: [Bootstrap]
    config: "VMinstall: kernel-obs-build\n"
    packages:
      app:
        files:
          app.dsc: |
            Format: 3.0 (native)
            Source: app
            Version: 1
"#,
    )
    .await?;
    let selection = |kernel_sha: &str, system_sha: &str, system_header: &str| -> Result<_> {
        let mut meta = binary("kernel-meta", "kernel-meta", HDR);
        meta.arch = "all".into();
        meta.requires.push("kernel-image".into());
        let mut kernel = binary("kernel-image", "kernel-image", HDR);
        kernel.arch = "amd64".into();
        let mut system = binary("system-tool", "system-tool", system_header);
        system.arch = "all".into();
        Ok([
            (meta, None),
            (kernel, Some(kernel_sha.parse()?)),
            (system, Some(system_sha.parse()?)),
        ])
    };
    let old_kernel = "1".repeat(64);
    let new_kernel = "2".repeat(64);
    let old_system = "3".repeat(64);
    let new_system = "4".repeat(64);
    let boot_binary = |version: &str| {
        let mut kernel = binary(BOOTSTRAP, BOOTSTRAP, HDR);
        kernel.version = version.to_owned();
        kernel.arch = "amd64".to_owned();
        kernel
    };
    f.update_selection(
        INPUTS,
        selection(&old_kernel, &old_system, HDR)?,
        RepositoryFormat::Debian,
    )
    .await?;
    assert_eq!(f.check(ROOT).await?.created, 2);
    let bootstrap = f.claim(ROOT, BOOTSTRAP).await?;
    let mut conn = f.pool().acquire().await?;
    let job = PgBuildJobs
        .dispatch_inputs(&mut conn, bootstrap.job.id)
        .await?
        .context("queued bootstrap inputs")?;
    drop(conn);
    let info: BuildInfo = xml::from_str(&job.buildinfo)?;
    let system = info
        .build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some("system-tool"))
        .context("the system-only tool must still be installed")?;
    assert_eq!(system.notmeta, Some(true));
    let image = info
        .build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some("kernel-image"))
        .context("kernel metapackage must expand to the actual image")?;
    assert_eq!(
        image
            .annotation
            .as_deref()
            .and_then(|pin| pin.strip_prefix("obsr-rebuild-sha256:")),
        Some(old_kernel.as_str())
    );
    f.import_binary(ROOT, bootstrap, boot_binary("1"), RepositoryFormat::Debian)
        .await?;
    f.import(f.claim(ROOT, APP).await?, BuildOutcome::Succeeded)
        .await?;
    assert_eq!(f.check(ROOT).await?.created, 0);

    f.update_selection(
        INPUTS,
        selection(&old_kernel, &new_system, CHANGED_HDR)?,
        RepositoryFormat::Debian,
    )
    .await?;
    assert_eq!(
        f.check(ROOT).await?.created,
        0,
        "a system-only binary must not affect bootstrap metadata"
    );
    f.update_selection(
        INPUTS,
        selection(&new_kernel, &new_system, CHANGED_HDR)?,
        RepositoryFormat::Debian,
    )
    .await?;
    let checked = f.check(ROOT).await?;
    assert_eq!(
        checked.created, 1,
        "an object change below the metapackage must rebuild only kernel-obs-build"
    );
    f.import_binary(
        ROOT,
        f.claim(ROOT, BOOTSTRAP).await?,
        boot_binary("2"),
        RepositoryFormat::Debian,
    )
    .await?;
    assert_eq!(f.check(ROOT).await?.created, 0);
    assert_eq!(f.check(ROOT).await?.created, 0);
    assert_eq!(f.job_count(ROOT).await?, 3);

    // A failed rebuild leaves the last usable binary visible to a fresh solve.
    f.update_selection(
        INPUTS,
        selection(&"5".repeat(64), &new_system, CHANGED_HDR)?,
        RepositoryFormat::Debian,
    )
    .await?;
    assert_eq!(f.check(ROOT).await?.created, 1);
    f.import(f.claim(ROOT, BOOTSTRAP).await?, BuildOutcome::Failed)
        .await?;
    assert_eq!(f.check(CONSUMER).await?.created, 1);
    let assigned = f
        .claim_assignment(CONSUMER, APP)
        .await?
        .context("claim consumer after failed bootstrap rebuild")?;
    let info: BuildInfo = xml::from_str(&assigned.buildinfo)?;
    let kernel = info
        .build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some(BOOTSTRAP))
        .context("consumer retains the successfully published boot binary")?;
    assert_eq!(kernel.vminstall, Some(true));
    assert_eq!(kernel.version.as_deref(), Some("2"));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn meta_change_propagates_according_to_repository_rebuild_policy() -> Result<()> {
    let mut f = Fixture::start("rebuild").await?;
    for project in ["Transitive", "Direct", "Local"] {
        assert_eq!(f.check(project).await?.created, 1);
        f.assert_expected(project, "provider_first").await?;
        f.import_binary(
            project,
            f.claim(project, "provider").await?,
            binary("provider-lib", "provider", HDR),
            RepositoryFormat::Rpm,
        )
        .await?;
        assert_eq!(f.check(project).await?.created, 1);
        f.assert_expected(project, &format!("{project}_consumer_first"))
            .await?;
        f.import(f.claim(project, "consumer").await?, BuildOutcome::Succeeded)
            .await?;
        assert_eq!(f.check(project).await?.created, 0);
        f.assert_expected(project, "imported").await?;
        assert_eq!(f.job_count(project).await?, 2);
    }

    f.update_solv("Origin", [binary("foundation", "foundation", CHANGED_HDR)])
        .await?;
    for project in ["Transitive", "Direct", "Local"] {
        if project == "Local" {
            assert_eq!(
                f.check(project).await?.created,
                0,
                "local must ignore external metadata"
            );
            f.assert_expected(project, "imported").await?;
            // Force the provider to build despite rebuild=local, as cmd=rebuild does.
            let mut tx = f.pool().begin().await?;
            PgBuildMeta
                .delete_many(&mut tx, &f.target(project).target, &["provider".parse()?])
                .await?;
            tx.commit().await?;
        }
        assert_eq!(f.check(project).await?.created, 1);
        f.assert_expected(
            project,
            if project == "Local" {
                "provider_forced"
            } else {
                "provider_changed"
            },
        )
        .await?;
        f.import_binary(
            project,
            f.claim(project, "provider").await?,
            binary("provider-lib", "provider", CHANGED_HDR),
            RepositoryFormat::Rpm,
        )
        .await?;
        let checked = f.check(project).await?;
        if project == "Transitive" {
            assert_eq!(checked.created, 1);
            f.assert_expected(project, "consumer_changed").await?;
            let checkpoint = checked
                .state
                .lastcheck
                .context("persisted metadata comparison")?;
            assert_eq!(
                checkpoint["packagechange"]["consumer"],
                json!([{ "change": "md5sum", "key": "provider-lib/foundation" }]),
                "the nested foundation input, not the provider's source, changed",
            );
            f.import(f.claim(project, "consumer").await?, BuildOutcome::Succeeded)
                .await?;
            assert_eq!(
                f.check(project).await?.created,
                0,
                "transitive metadata must converge"
            );
        } else {
            assert_eq!(
                checked.created, 0,
                "{project} must ignore changes to nested dependencies"
            );
        }
        f.assert_expected(project, "imported").await?;
        assert_eq!(
            f.job_count(project).await?,
            if project == "Transitive" { 4 } else { 3 }
        );
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn fake_meta_waits_on_database_time_and_success_metadata_detects_source_changes() -> Result<()>
{
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    f.import(f.claim(STARTER, APP).await?, BuildOutcome::Failed)
        .await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    f.assert_expected(STARTER, "failed").await?;
    assert_eq!(
        f.job_count(STARTER).await?,
        1,
        "fresh fake meta must not reschedule the job"
    );

    sqlx::query("UPDATE build_meta SET updated_at = now() - interval '3 hours 59 minutes' WHERE repository_id = $1")
        .bind(f.target(STARTER).target.repository_id)
        .execute(f.pool())
        .await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    f.assert_expected(STARTER, "failed").await?;

    sqlx::query("UPDATE build_meta SET updated_at = now() - interval '4 hours 1 minute' WHERE repository_id = $1")
        .bind(f.target(STARTER).target.repository_id)
        .execute(f.pool())
        .await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.assert_expected(STARTER, "retry").await?;
    f.import(f.claim(STARTER, APP).await?, BuildOutcome::Succeeded)
        .await?;
    f.change_source(STARTER, APP).await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.assert_expected(STARTER, "source_change").await?;
    let source: String = sqlx::query_scalar(
        "SELECT srcmd5 FROM build_jobs WHERE repository_id = $1 AND state = 'scheduled'",
    )
    .bind(f.target(STARTER).target.repository_id)
    .fetch_one(f.pool())
    .await?;
    assert_eq!(source, NEW_SOURCE);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn scheduled_supersession_atomically_replaces_the_old_job() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    f.change_source(STARTER, APP).await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.assert_expected(STARTER, "initial").await?;
    assert_eq!(
        job_rows(&f).await?,
        [
            (OLD_SOURCE.to_owned(), "cancelled".to_owned()),
            (NEW_SOURCE.to_owned(), "scheduled".to_owned())
        ],
    );
    // PostgreSQL records the transaction that wrote each of these two row versions.
    let one_transaction: bool = sqlx::query_scalar(
        "SELECT count(DISTINCT xmin::text) = 1 FROM build_jobs WHERE repository_id = $1",
    )
    .bind(f.target(STARTER).target.repository_id)
    .fetch_one(f.pool())
    .await?;
    assert!(
        one_transaction,
        "cancellation and replacement must commit together"
    );
    assert_eq!(f.events("build.cancelled").await?.len(), 1);
    assert_eq!(f.check(STARTER).await?.created, 0);
    assert_eq!(f.job_count(STARTER).await?, 2);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn leased_supersession_reserves_until_worker_cancellation() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    let lease = f.claim(STARTER, APP).await?;
    f.change_source(STARTER, APP).await?;
    let check = f.check(STARTER).await?;
    assert_eq!(check.created, 0, "runnable key is still held by the worker");
    f.assert_expected(STARTER, "initial").await?;
    let lastcheck = check
        .state
        .lastcheck
        .context("persisted supersession checkpoint")?;
    assert_eq!(lastcheck["reserved"][APP], NEW_SOURCE);
    let cancel_mode: String = sqlx::query_scalar(
        "SELECT cancel_mode FROM build_jobs WHERE id = $1 AND state = 'building'",
    )
    .bind(lease.job.id.get())
    .fetch_one(f.pool())
    .await?;
    assert_eq!(cancel_mode, "discard");
    assert!(
        f.events("build.cancelled").await?.is_empty(),
        "the worker has not acknowledged"
    );

    let mut tx = f.pool().begin().await?;
    PgBuildJobs.release(&mut tx, lease).await?;
    tx.commit().await?;
    assert_eq!(
        f.events("build.cancelled").await?,
        [json!({
            "project": STARTER, "repository": REPO, "arch": ARCH, "package": APP,
            "job_id": lease.job.id, "attempt": lease.job.attempt,
        })],
    );
    // The follow-up check is the same check performed for build.cancelled or by a sweep.
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.assert_expected(STARTER, "initial").await?;
    assert_eq!(
        job_rows(&f).await?,
        [
            (OLD_SOURCE.to_owned(), "cancelled".to_owned()),
            (NEW_SOURCE.to_owned(), "scheduled".to_owned())
        ],
    );
    assert_eq!(f.check(STARTER).await?.created, 0);
    assert_eq!(f.job_count(STARTER).await?, 2);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn restart_reschedules_the_same_source_under_a_new_job_id() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    let lease = f.claim(STARTER, APP).await?;

    // Exercise the checker from the committed cancellation requested by a restart event.
    let mut tx = f.pool().begin().await?;
    let cancelled = PgBuildJobs
        .cancel_live_package(
            &mut tx,
            &f.epoch,
            &f.target(STARTER).target,
            &APP.parse()?,
            CancelMode::Discard,
        )
        .await?
        .context("request restart for the claimed attempt")?;
    assert_eq!(cancelled.job, lease.job);
    let job = PgBuildJobs
        .locate(&mut tx, lease.job.id)
        .await?
        .context("locate the attempt awaiting cancellation")?;
    assert_eq!(job.state, BuildJobState::Building);
    assert_eq!(job.cancel_mode, Some(CancelMode::Discard));
    tx.commit().await?;

    let check = f.check(STARTER).await?;
    assert_eq!(check.created, 0, "the worker still holds the runnable key");
    let lastcheck = check.state.lastcheck.context("restart checkpoint")?;
    assert_eq!(lastcheck["reserved"][APP], OLD_SOURCE);

    let mut tx = f.pool().begin().await?;
    PgBuildJobs.release(&mut tx, lease).await?;
    tx.commit().await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    assert_eq!(
        job_rows(&f).await?,
        [
            (OLD_SOURCE.to_owned(), "cancelled".to_owned()),
            (OLD_SOURCE.to_owned(), "scheduled".to_owned())
        ],
    );
    let replacement = f.claim(STARTER, APP).await?;
    assert_ne!(replacement.job.id, lease.job.id);
    f.close().await;
    Ok(())
}

async fn job_rows(f: &Fixture) -> Result<Vec<(String, String)>> {
    Ok(
        sqlx::query_as("SELECT srcmd5, state FROM build_jobs WHERE repository_id = $1 ORDER BY id")
            .bind(f.target(STARTER).target.repository_id)
            .fetch_all(f.pool())
            .await?,
    )
}

#[tokio::test]
async fn successor_restores_snapshot_and_stale_leader_cannot_schedule() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    let name = SchedulerEpoch::election_name(&f.epoch.arch);
    let elector = LeaderElector::new(f.db.db());
    assert!(elector.acquire(&name, "scenario-b").await?.is_none());
    assert!(
        terminate_advisory_lock_holder(&f.db, "leader", &name)
            .await?
            .is_some()
    );
    let new_leader = elector
        .acquire(&name, "scenario-b")
        .await?
        .context("acquire after failover")?;
    tokio::time::timeout(Duration::from_secs(5), f.leader.lost()).await?;

    let id = f.target(STARTER).target.repository_id;
    let error = f
        .checker
        .check(&f.epoch, id, &f.targets, &f.states)
        .await
        .err()
        .context("the old epoch must be rejected")?;
    assert!(
        matches!(error.downcast_ref::<BuildError>(), Some(BuildError::Fenced)),
        "{error:#}"
    );

    f.states.clear();
    let mut conn = f.pool().acquire().await?;
    let previous = PgPrpaState
        .load(&mut conn, &f.targets[&id].target)
        .await?
        .context("restore previously recorded target")?;
    drop(conn);
    f.states.insert(id, previous.content.clone());
    f.epoch.epoch = new_leader.epoch();
    f.leader = new_leader;
    let check = f.check(STARTER).await?;
    assert_eq!(
        check.state, previous.content,
        "same decision after restoring the target"
    );
    assert_eq!(check.created, 0);
    f.assert_expected(STARTER, "initial").await?;
    assert_eq!(f.job_count(STARTER).await?, 1);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn deleting_a_package_wipes_obsolete_results_once() -> Result<()> {
    let mut f = Fixture::start("first_build").await?;
    f.check(STARTER).await?;
    f.import(f.claim(STARTER, APP).await?, BuildOutcome::Succeeded)
        .await?;
    f.check(STARTER).await?;
    Mock::given(method("POST"))
        .and(path(format!("/v1/repo/{STARTER}/{REPO}/{ARCH}/_wipe")))
        .and(body_json(json!({ "packages": [APP] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "generation": 0 })))
        .expect(1)
        .mount(&f.server)
        .await;
    sqlx::query("UPDATE packages SET deleted_at = now() WHERE project_id = $1 AND name = $2")
        .bind(f.target(STARTER).project_id)
        .bind(APP)
        .execute(f.pool())
        .await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    f.assert_expected(STARTER, "deleted").await?;
    assert_eq!(f.check(STARTER).await?.created, 0);
    f.assert_expected(STARTER, "deleted").await?;
    f.server.verify().await;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn removed_flavor_is_wiped_once_and_scheduled_after_readding() -> Result<()> {
    const PROJECT: &str = "Flavors";
    const FLAVOR: &str = "app:extra";
    const SPEC: &str = "Name: app\nVersion: 1\nRelease: 1\n";
    const WITH_EXTRA: &str = "<multibuild><flavor>extra</flavor></multibuild>";
    const RESTORED_SOURCE: &str = "33333333333333333333333333333333";

    let mut f = Fixture::start_inline(&format!(
        r#"
projects:
  Flavors:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: {SPEC:?}
          _multibuild: '{WITH_EXTRA}'
"#
    ))
    .await?;
    let flavor: MultibuildName = FLAVOR.parse()?;
    let initial = f.check(PROJECT).await?;
    assert_eq!(
        initial.state.packstatus.packages[&flavor].code,
        PackageCode::Scheduled
    );
    Mock::given(method("POST"))
        .and(path(format!("/v1/repo/{PROJECT}/{REPO}/{ARCH}/_wipe")))
        .and(body_json(json!({ "packages": [FLAVOR] })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "generation": 0 })))
        .expect(1)
        .mount(&f.server)
        .await;

    f.replace_source(
        PROJECT,
        APP,
        2,
        NEW_SOURCE,
        &[("app.spec", SPEC), ("_multibuild", "<multibuild/>")],
    )
    .await?;
    for _ in 0..2 {
        let removed = f.check(PROJECT).await?;
        assert!(
            !removed.state.packstatus.packages.contains_key(&flavor),
            "removed flavor remained in the persisted packstatus"
        );
    }
    let cancellations = f.events("build.cancelled").await?;
    assert_eq!(
        cancellations
            .iter()
            .filter(|event| event["package"] == FLAVOR)
            .count(),
        1,
        "the removed flavor's job must be cancelled once"
    );

    f.replace_source(
        PROJECT,
        APP,
        3,
        RESTORED_SOURCE,
        &[
            ("app.spec", SPEC),
            (
                "_multibuild",
                "<multibuild>\n  <flavor>extra</flavor>\n</multibuild>",
            ),
        ],
    )
    .await?;
    let restored = f.check(PROJECT).await?;
    assert_eq!(
        restored.state.packstatus.packages[&flavor].code,
        PackageCode::Scheduled
    );
    let jobs: Vec<(String, String)> = sqlx::query_as(
        "SELECT srcmd5, state FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3 ORDER BY id",
    )
    .bind(f.target(PROJECT).target.repository_id)
    .bind(ARCH)
    .bind(FLAVOR)
    .fetch_all(f.pool())
    .await?;
    assert_eq!(
        jobs,
        [
            (OLD_SOURCE.to_owned(), "cancelled".to_owned()),
            (RESTORED_SOURCE.to_owned(), "scheduled".to_owned()),
        ],
        "re-adding the flavor must schedule a fresh job at the new revision"
    );
    f.server.verify().await;
    f.close().await;
    Ok(())
}
