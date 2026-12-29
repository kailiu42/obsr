#[expect(
    dead_code,
    reason = "the scheduling scenarios use additional fixture helpers"
)]
mod common;

use std::time::Duration;

use anyhow::{Context, Result};
use common::{ARCH, Fixture, HDR, OLD_SOURCE, REPO, binary};
use obsr_buildrecipe::prjconf::{self, RepositoryFormat};
use obsr_db::{
    build::{
        SchedulerEpoch,
        jobs::{
            BuildJobRepository, BuildJobSelector, BuildJobState, MatchCursor, PgBuildJobQueue,
            PgBuildJobs,
        },
        prpa_state::{PgPrpaState, PrpaStateRepository},
        scheduling::list_scheduling_targets,
    },
    config::{ConfigurationRepository, PgConfiguration},
    leader::LeaderElector,
    sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret},
    source::prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository},
};
use obsr_model::{
    types::{Arch, JobId, MultibuildName, PackageCode},
    xml::{self, BuildInfo},
};
use obsr_storage_client::buildinfo::proto::{GetBuildInfoRequest, get_build_info_request::Subject};

const REQUESTED: &str = "Factory:Branch";
const BASE_OBJECT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_OBJECT: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const KERNEL_OBJECT: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const TOOL_OBJECT: &str = "4444444444444444444444444444444444444444444444444444444444444444";

async fn assigned_build_info(fixture: &Fixture, project: &str) -> Result<BuildInfo> {
    let assignment = fixture
        .claim_assignment(project, "app")
        .await?
        .with_context(|| format!("claim {project}/app"))?;
    Ok(xml::from_str(&assignment.buildinfo)?)
}

#[tokio::test]
async fn inherited_macro_expanded_debian_alias_is_canonical_in_the_queued_config() -> Result<()> {
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Base:
    config: |
      %define recipe deb
      Type: %{recipe}
      Repotype: debian
      Macros:
      %deb_build_profiles nocheck
  Branch:
    paths: [Base]
    packages:
      app:
        files:
          debian.control: |
            Source: app
            Build-Depends: skipped <!nocheck>, foreign [arm64]

            Package: app
            Architecture: any
"#,
    )
    .await?;
    let checked = fixture.check("Branch").await?;
    assert_eq!(checked.created, 1, "{:?}", checked.state);
    let mut conn = fixture.pool().acquire().await?;
    let raw = PgProjectConfigs
        .get(&mut conn, fixture.target("Base").project_id, None)
        .await?
        .context("stored project config")?;
    assert_eq!(
        raw.content,
        "%define recipe deb\nType: %{recipe}\nRepotype: debian\nMacros:\n%deb_build_profiles nocheck\n"
    );
    drop(conn);
    let job = assigned_build_info(&fixture, "Branch").await?;
    let text = job.config.as_deref().context("worker config")?;
    assert!(text.contains("\nType: dsc\n"));
    assert!(text.contains("\n%define recipe deb\nType: %{recipe}\n"));
    assert!(text.contains("\n%deb_build_profiles nocheck\n"));
    let arch = job.arch.as_ref().context("assigned architecture")?;
    let config = prjconf::read_config(arch.as_str().as_bytes(), text.as_bytes());
    assert_eq!(config.parse_error, None);
    assert_eq!(
        prjconf::effective_format(&config),
        Ok(prjconf::RepositoryFormat::Debian)
    );
    assert!(job.build_dependencies.is_empty());
    assert_eq!(job.file.as_deref(), Some("debian.control"));
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn scheduler_feature_guarded_rpm_type_is_visible_in_the_queued_config() -> Result<()> {
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Main:
    config: |
      %if 0%{?_obs_feature_exclude_cpu_constraints}
      Type: spec
      %endif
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
    let checked = fixture.check("Main").await?;
    assert_eq!(checked.created, 1, "{:?}", checked.state);
    let job = assigned_build_info(&fixture, "Main").await?;
    let text = job.config.as_deref().context("worker config")?;
    let arch = job.arch.as_ref().context("assigned architecture")?;
    // ResolveInputs parses the stored job config independently of the scheduler.
    let config = prjconf::read_config(arch.as_str().as_bytes(), text.as_bytes());
    assert_eq!(config.parse_error, None);
    assert_eq!(
        prjconf::effective_format(&config),
        Ok(prjconf::RepositoryFormat::Rpm)
    );
    assert_eq!(job.file.as_deref(), Some("app.spec"));
    fixture.close().await;
    Ok(())
}

// Same expected bytes as the backend facade's `_buildconfig`.
const EXPECTED_BUILD_CONFIG: &str = "\
%define _project Factory:Branch

### from Base
%define _repository standard
%define _is_this_project 0
%define _is_in_project 0
#!!line Base:0
Prefer: base

### from Tail
%define _repository standard
#!!line Tail:0
Prefer: tail

### from Shared
%define _repository standard
#!!line Shared:0
Prefer: shared

### from Side
%define _repository standard
#!!line Side:0
Prefer: side

### from Factory:Branch
%define _repository standard
%define _is_this_project 1
%define _is_in_project 1
#!!line Factory:Branch:0
Type: spec
Prefer: requested

Macros:
%vendor obs://build.example.test/Factory
%_project Factory:Branch

%distribution Factory:Branch
%_project Factory:Branch

### from Factory:Branch
%_repository standard
%fixture_macro enabled
";

#[tokio::test]
async fn queued_build_config_expands_only_tail_paths_and_uses_parent_vendor() -> Result<()> {
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Base:
    config: "Prefer: base\n"
  Empty: {}
  Factory: {}
  Factory:Branch:
    config: |
      Type: spec
      Prefer: requested
      Macros:
      %fixture_macro enabled
    paths: [Side, Shared, Tail]
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            Release: 1
  Host:
    config: "Prefer: host\n"
  Shared:
    config: "Prefer: shared\n"
    paths: [Base]
  Side:
    config: "Prefer: side\n"
    paths: [Skipped]
  Skipped:
    config: "Prefer: skipped\n"
  Tail:
    config: "Prefer: tail\n"
    paths: [Empty, Shared]
    hostsystem: Host
"#,
    )
    .await?;
    let parent_id = fixture.target("Factory").project_id;
    let repository_id = fixture.target(REQUESTED).target.repository_id;
    let mut tx = fixture.pool().begin().await?;
    let mut settings = PgConfiguration.get(&mut tx).await?;
    settings.name = "build.example.test".into();
    PgConfiguration.update(&mut tx, &settings).await?;
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(parent_id),
            &NewSigningKey {
                fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
                algorithm: "RSA",
                key_size: 4096,
                user_id: "Build Service",
                public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----",
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("test".into(), vec![1]),
        )
        .await?;
    tx.commit().await?;

    let checked = fixture.check(REQUESTED).await?;
    assert_eq!(checked.created, 1, "scheduler state: {:?}", checked.state);
    let (job_xml, sign): (String, bool) =
        sqlx::query_as("SELECT buildinfo, sign FROM build_jobs WHERE repository_id = $1")
            .bind(repository_id)
            .fetch_one(fixture.pool())
            .await?;
    assert!(sign, "the queued job must use the inherited signing key");
    let job: BuildInfo = xml::from_str(&job_xml)?;
    let config = job.config.as_deref().context("queued job has no config")?;
    assert_eq!(config, EXPECTED_BUILD_CONFIG);
    assert_eq!(
        prjconf::read_config(ARCH.as_bytes(), config.as_bytes()).parse_error,
        None,
        "the queued config must be accepted by the build config parser"
    );
    let path: Vec<_> = job
        .paths
        .iter()
        .map(|path| (path.project.as_deref(), path.repository.as_deref()))
        .collect();
    assert_eq!(
        path,
        [REQUESTED, "Side", "Shared", "Tail", "Empty", "Base"]
            .map(|project| (Some(project), Some(REPO))),
        "keep the empty layer without following Side's path or Tail's hostsystem"
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn claimed_bootstrap_inputs_follow_effective_config_and_repository_order() -> Result<()> {
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Base:
    config: |
      Type: spec
      Preinstall: obsr-guest-agent inherited-tool
      VMinstall: obsr-guest-agent inherited-kernel
      %ifarch x86_64
      VMinstall: kernel-obs-build
      %endif
      %ifarch aarch64
      VMinstall: kernel-arm
      %endif
  Shadow: {}
  Branch:
    config: |
      Preinstall: !inherited-tool project-tool
      VMinstall: !inherited-kernel
    paths: [Base, Shadow]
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

    for (arch, kernel) in [(ARCH, "kernel-obs-build"), ("aarch64", "kernel-arm")] {
        if arch != ARCH {
            select_scheduler_arch(&mut fixture, arch.parse()?).await?;
        }
        let rpm = |name, rpm_arch: &str| {
            let mut rpm = binary(name, name, HDR);
            rpm.arch = rpm_arch.into();
            rpm
        };
        fixture
            .update_rpm_selection(
                "Base",
                [
                    (
                        rpm("obsr-guest-agent", "noarch"),
                        Some(BASE_OBJECT.parse()?),
                    ),
                    (rpm(kernel, arch), Some(KERNEL_OBJECT.parse()?)),
                    (rpm("project-tool", arch), Some(TOOL_OBJECT.parse()?)),
                ],
            )
            .await?;
        // The shadowed RPM has the same filename and header digest, but different bytes.
        fixture
            .update_rpm_selection(
                "Shadow",
                [(
                    rpm("obsr-guest-agent", "noarch"),
                    Some(OTHER_OBJECT.parse()?),
                )],
            )
            .await?;

        let checked = fixture.check("Branch").await?;
        assert_eq!(checked.created, 1, "{arch}: {:?}", checked.state);
        let job = assigned_build_info(&fixture, "Branch").await?;
        assert_eq!(job.arch.as_ref().map(Arch::as_str), Some(arch));
        assert_eq!(job.build_dependencies.len(), 3, "{arch}");
        for (name, rpm_arch, flags, object) in [
            ("obsr-guest-agent", "noarch", [Some(true); 2], BASE_OBJECT),
            (kernel, arch, [None, Some(true)], KERNEL_OBJECT),
            ("project-tool", arch, [Some(true), None], TOOL_OBJECT),
        ] {
            let dep = job
                .build_dependencies
                .iter()
                .find(|dep| dep.name.as_deref() == Some(name))
                .with_context(|| format!("missing {name} from {arch} assignment"))?;
            let filename = format!("{name}-1-2.{rpm_arch}.rpm");
            assert_eq!(
                (
                    dep.project.as_ref().map(|p| p.as_str()),
                    dep.repository.as_ref().map(|r| r.as_str()),
                    dep.repoarch.as_ref().map(Arch::as_str),
                    dep.binary.as_ref().map(|file| file.as_str()),
                    dep.arch.as_ref().map(Arch::as_str),
                    dep.hdrmd5.as_ref().map(|md5| md5.as_str()),
                ),
                (
                    Some("Base"),
                    Some(REPO),
                    Some(arch),
                    Some(filename.as_str()),
                    Some(rpm_arch),
                    Some(HDR),
                ),
                "{arch}: {name}",
            );
            assert_eq!([dep.preinstall, dep.vminstall], flags, "{arch}: {name}");
            assert_eq!(
                dep.annotation
                    .as_deref()
                    .and_then(|pin| pin.strip_prefix("obsr-buildtime-rpm-sha256:")),
                Some(object),
                "{arch}: {name}",
            );
        }
    }
    fixture.close().await;
    Ok(())
}

async fn select_scheduler_arch(fixture: &mut Fixture, arch: Arch) -> Result<()> {
    let mut conn = fixture.pool().acquire().await?;
    sqlx::query(
        "INSERT INTO repository_architectures (repository_id, arch, position)
         SELECT repository_id, $1, 1 FROM repository_architectures WHERE arch = $2",
    )
    .bind(arch.as_str())
    .bind(ARCH)
    .execute(&mut *conn)
    .await?;
    fixture.targets = list_scheduling_targets(&mut conn, &arch)
        .await?
        .into_iter()
        .map(|target| (target.target.repository_id, target))
        .collect();
    drop(conn);
    fixture.leader = LeaderElector::new(fixture.db.db())
        .acquire(&SchedulerEpoch::election_name(&arch), "scenario-a")
        .await?
        .context("acquire scheduler leadership for the second architecture")?;
    fixture.epoch = SchedulerEpoch {
        epoch: fixture.leader.epoch(),
        arch,
    };
    fixture.states.clear();
    // The fixture's solver snapshots are keyed by project, not architecture.
    fixture.update_solv("Branch", []).await?;
    Ok(())
}

#[tokio::test]
async fn non_rpm_boot_inputs_freeze_the_inherited_native_object() -> Result<()> {
    for (format, recipe, arch, foreign, filename) in [
        (
            RepositoryFormat::Debian,
            "app.dsc: \"Format: 3.0 (quilt)\\nSource: app\\nVersion: 1-1\\n\"",
            "amd64",
            "all",
            "kernel-obs-build_1-2_amd64.deb",
        ),
        (
            RepositoryFormat::Arch,
            "PKGBUILD: \"pkgname=app\\npkgver=1\\npkgrel=1\\narch=('any')\\n\"",
            "x86_64",
            "any",
            "kernel-obs-build-1-2-x86_64.pkg.tar.zst",
        ),
        (
            RepositoryFormat::Apk,
            "APKBUILD: \"pkgname=app\\npkgver=1\\npkgrel=0\\narch=all\\n\"",
            "x86_64",
            "noarch",
            "kernel-obs-build-1-r2.apk",
        ),
    ] {
        let pending_recipe = recipe.replace("app", "pending");
        let mut fixture = Fixture::start_inline(&format!(
            r#"
projects:
  Boot:
    config: |
      Type: {}
      Repotype: {}
      VMinstall: kernel-obs-build
  Shadow: {{}}
  Boot:Consumer:
    paths: [Boot, Shadow]
    packages:
      app:
        files:
          {recipe}
      pending:
        files:
          {pending_recipe}
"#,
            format.recipe(),
            format.repository()
        ))
        .await?;
        if matches!(format, RepositoryFormat::Arch | RepositoryFormat::Apk) {
            let mut tx = fixture.pool().begin().await?;
            PgSigningKeys
                .create_or_replace(
                    &mut tx,
                    Some(fixture.target("Boot").project_id),
                    &NewSigningKey {
                        fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567",
                        algorithm: "RSA",
                        key_size: 4096,
                        user_id: "Build Service",
                        public_key: "-----BEGIN PGP PUBLIC KEY BLOCK-----\nfixture\n-----END PGP PUBLIC KEY BLOCK-----",
                        ssl_certificate: None,
                        expires_at: None,
                    },
                    &WrappedSecret::new("test".into(), vec![1]),
                )
                .await?;
            tx.commit().await?;
        }
        let kernel = |arch: &str| {
            let mut kernel = binary("kernel-obs-build", "bootstrap-source", HDR);
            kernel.arch = arch.to_owned();
            if format == RepositoryFormat::Apk {
                kernel.release = Some("r2".to_owned());
            }
            kernel
        };
        let project = "Boot:Consumer";
        let app: MultibuildName = "app".parse()?;
        fixture
            .update_selection(
                "Boot",
                [(kernel(foreign), Some(BASE_OBJECT.parse()?))],
                format,
            )
            .await?;
        let checked = fixture.check(project).await?;
        assert_eq!(
            checked.state.packstatus.packages[&app].code,
            PackageCode::Unresolvable,
            "{format:?}: an architecture-independent binary is not a boot image"
        );
        fixture
            .update_selection(
                "Boot",
                [(kernel(arch), Some(KERNEL_OBJECT.parse()?))],
                format,
            )
            .await?;
        fixture
            .update_selection(
                "Shadow",
                [(kernel(arch), Some(OTHER_OBJECT.parse()?))],
                format,
            )
            .await?;
        let checked = fixture.check(project).await?;
        assert_eq!(checked.created, 2, "{format:?}: {:?}", checked.state);
        let public = fixture
            .checker
            .buildinfo(GetBuildInfoRequest {
                project: project.to_owned(),
                repository: REPO.to_owned(),
                arch: ARCH.to_owned(),
                subject: Some(Subject::Package("app".to_owned())),
                ..Default::default()
            })
            .await?;
        assert!(public.error.is_none(), "{format:?}: {:?}", public.error);
        assert!(public.build_dependencies.iter().any(|dep| {
            dep.name.as_deref() == Some("kernel-obs-build")
                && dep.vminstall == Some(true)
                && dep.annotation.is_none()
        }));
        let assigned = fixture
            .claim_assignment(project, "app")
            .await?
            .context("claim old boot snapshot")?;
        let job: BuildInfo = xml::from_str(&assigned.buildinfo)?;
        let boot = job
            .build_dependencies
            .iter()
            .find(|dep| dep.name.as_deref() == Some("kernel-obs-build"))
            .context("frozen kernel-obs-build")?;
        assert_eq!(boot.vminstall, Some(true));
        assert_eq!(boot.notmeta, Some(true));
        assert_eq!(boot.project.as_ref().map(|p| p.as_str()), Some("Boot"));
        assert_eq!(
            boot.package.as_ref().map(|p| p.as_str()),
            Some("bootstrap-source")
        );
        assert_eq!(boot.arch.as_ref().map(Arch::as_str), Some(arch));
        assert_eq!(boot.binary.as_ref().map(|f| f.as_str()), Some(filename));
        assert_eq!(
            boot.annotation
                .as_deref()
                .and_then(|pin| pin.strip_prefix("obsr-bootstrap-sha256:")),
            Some(KERNEL_OBJECT)
        );
        fixture
            .update_selection("Boot", [(kernel(arch), Some(BASE_OBJECT.parse()?))], format)
            .await?;
        assert_eq!(fixture.check(project).await?.created, 1);
        let new = fixture
            .claim_assignment(project, "pending")
            .await?
            .context("claim new boot snapshot")?;
        let new: BuildInfo = xml::from_str(&new.buildinfo)?;
        let pin = format!("obsr-bootstrap-sha256:{BASE_OBJECT}");
        assert!(new.build_dependencies.iter().any(|dep| {
            dep.vminstall == Some(true) && dep.annotation.as_deref() == Some(pin.as_str())
        }));
        let mut conn = fixture.pool().acquire().await?;
        let old = PgBuildJobs
            .dispatch_inputs(&mut conn, assigned.lease.job.id)
            .await?
            .context("already claimed job retains its frozen inputs")?;
        assert_eq!(old.lease_id, Some(assigned.lease.lease_id));
        assert_eq!(old.buildinfo, assigned.buildinfo);
        drop(conn);
        fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn bootstrap_source_cannot_use_its_own_inherited_vminstall() -> Result<()> {
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Conf:
    config: "Type: spec\nVMinstall: kernel-obs-build\n"
  Bootstrap:
    paths: [Conf]
    packages:
      kernel-obs-build:
        files:
          kernel-obs-build.spec: "Name: kernel-obs-build\nVersion: 1\nRelease: 1\n"
"#,
    )
    .await?;
    fixture
        .update_solv(
            "Conf",
            [binary("kernel-obs-build", "kernel-obs-build", HDR)],
        )
        .await?;
    let checked = fixture.check("Bootstrap").await?;
    let bootstrap: MultibuildName = "kernel-obs-build".parse()?;
    let status = &checked.state.packstatus.packages[&bootstrap];
    assert_eq!(status.code, PackageCode::Unresolvable);
    assert!(
        status
            .details
            .as_deref()
            .is_some_and(|details| details.contains("own bootstrap build"))
    );
    fixture.close().await;
    Ok(())
}

const PROVIDER_SCENARIO: &str = r#"
projects:
  Inputs:
    config: "Type: spec"
    binaries:
      compiler: { source: compiler-source }
  Branch:
    paths: [Inputs]
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            BuildRequires: compiler
"#;

async fn only_scheduled_app(fixture: &Fixture) -> Result<JobId> {
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, srcmd5 FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND state = 'scheduled'",
    )
    .bind(fixture.target("Branch").target.repository_id)
    .bind(ARCH)
    .fetch_all(fixture.pool())
    .await?;
    let [(id, srcmd5)] = rows.as_slice() else {
        anyhow::bail!("expected one scheduled job for Branch, found {rows:?}");
    };
    assert_eq!(srcmd5, OLD_SOURCE, "the source revision must stay fixed");
    Ok(JobId::new(*id))
}

async fn assert_unclaimable(fixture: &Fixture, job: JobId) -> Result<()> {
    let arch = fixture.epoch.arch.clone();
    let claimed = PgBuildJobQueue::new(fixture.db.db())
        .claim_matching(
            &BuildJobSelector {
                worker_incarnation: None,
                arch: arch.clone(),
                host_arch: arch,
                session_id: "stale-job-session".into(),
            },
            1,
            Duration::from_secs(60),
            "stale-job-worker",
            &mut MatchCursor::default(),
            |candidate| candidate.id == job,
        )
        .await?;
    assert!(claimed.is_empty(), "old job {job} must be unclaimable");
    Ok(())
}

async fn assert_unchanged_check(fixture: &mut Fixture, expected: JobId) -> Result<()> {
    assert_eq!(fixture.check("Branch").await?.created, 0);
    assert_eq!(only_scheduled_app(fixture).await?, expected);
    Ok(())
}

async fn claim_replacement(fixture: &Fixture, expected: JobId) -> Result<BuildInfo> {
    let claimed = fixture
        .claim_assignment("Branch", "app")
        .await?
        .context("claim replacement")?;
    assert_eq!(claimed.lease.job.id, expected);
    assert!(fixture.try_claim("Branch", "app").await?.is_none());
    let info: BuildInfo = xml::from_str(&claimed.buildinfo)?;
    assert_eq!(info.srcmd5, Some(OLD_SOURCE.parse()?));
    Ok(info)
}

async fn commit_config(fixture: &Fixture, project: &str, content: &str) -> Result<()> {
    let mut tx = fixture.pool().begin().await?;
    PgProjectConfigs
        .commit(
            &mut tx,
            fixture.target(project).project_id,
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

#[tokio::test]
async fn scheduled_job_refreshes_for_each_config_edit_without_a_source_change() -> Result<()> {
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Inputs:
    config: |
      Type: spec
      Prefer: provider-a
      Substitute: legacy-tool replacement-a
    binaries:
      bootstrap: {}
      vm: {}
      provider-a: { provides: ["virtual-tool = 1-2"] }
      provider-b: { provides: ["virtual-tool = 1-2"] }
      replacement-a: {}
      replacement-b: {}
  Branch:
    paths: [Inputs]
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
            BuildRequires: virtual-tool, legacy-tool
"#,
    )
    .await?;
    let first = fixture.check("Branch").await?;
    assert_eq!(first.created, 1, "{:?}", first.state);
    let mut previous = only_scheduled_app(&fixture).await?;
    let mut config =
        "Type: spec\nPrefer: provider-a\nSubstitute: legacy-tool replacement-a\n".to_owned();
    for (edit, old, new) in [
        ("Preinstall", "", "Preinstall: bootstrap\n"),
        ("VMinstall", "", "VMinstall: bootstrap vm\n"),
        ("Prefer", "Prefer: provider-a\n", "Prefer: provider-b\n"),
        (
            "Substitute",
            "Substitute: legacy-tool replacement-a\n",
            "Substitute: legacy-tool replacement-b\n",
        ),
        ("inherited macro", "", "Macros:\n%fixture_macro enabled\n"),
    ] {
        if old.is_empty() {
            config.push_str(new);
        } else {
            config = config.replace(old, new);
        }
        commit_config(&fixture, "Inputs", &config).await?;
        let checked = fixture.check("Branch").await?;
        assert_eq!(checked.created, 1, "{edit}: {:?}", checked.state);
        let replacement = only_scheduled_app(&fixture).await?;
        assert_ne!(replacement, previous, "{edit}");
        assert_unclaimable(&fixture, previous).await?;
        assert_unchanged_check(&mut fixture, replacement).await?;
        previous = replacement;
    }
    assert_eq!(fixture.job_count("Branch").await?, 6);
    let info = claim_replacement(&fixture, previous).await?;
    let text = info.config.as_deref().context("claimed worker config")?;
    for directive in [
        "Preinstall: bootstrap",
        "VMinstall: bootstrap vm",
        "Prefer: provider-b",
        "Substitute: legacy-tool replacement-b",
        "%fixture_macro enabled",
    ] {
        assert!(text.lines().any(|line| line == directive), "{text}");
    }
    let mut deps: Vec<_> = info
        .build_dependencies
        .iter()
        .map(|dep| {
            (
                dep.name.as_deref(),
                dep.preinstall,
                dep.vminstall,
                dep.notmeta,
            )
        })
        .collect();
    deps.sort_unstable();
    assert_eq!(
        deps,
        [
            (Some("bootstrap"), Some(true), Some(true), Some(true)),
            (Some("provider-b"), None, None, None),
            (Some("replacement-b"), None, None, None),
            (Some("vm"), None, Some(true), Some(true)),
        ],
    );
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn invalid_bootstrap_config_withdraws_only_the_unclaimed_job() -> Result<()> {
    const CONFIG: &str = "Type: spec\nVMinstall: kernel-obs-build\n";
    let mut fixture = Fixture::start_inline(
        r#"
projects:
  Inputs: {}
  Branch:
    paths: [Inputs]
    packages:
      app:
        files:
          app.spec: "Name: app\nVersion: 1\nRelease: 1\n"
      running:
        files:
          running.spec: "Name: running\nVersion: 1\nRelease: 1\n"
"#,
    )
    .await?;
    let kernel = || binary("kernel-obs-build", "kernel-obs-build", HDR);
    fixture
        .update_rpm_selection("Inputs", [(kernel(), Some(BASE_OBJECT.parse()?))])
        .await?;
    commit_config(&fixture, "Inputs", CONFIG).await?;
    assert_eq!(fixture.check("Branch").await?.created, 2);
    let claimed = fixture
        .claim_assignment("Branch", "running")
        .await?
        .context("claim running job")?;
    let old = only_scheduled_app(&fixture).await?;

    // A rebuild of the same RPM can keep its coordinates and header digest.
    fixture
        .update_rpm_selection("Inputs", [(kernel(), Some(OTHER_OBJECT.parse()?))])
        .await?;
    let invalid = format!("{CONFIG}Preinstall: obsr-guest-agent\n");
    commit_config(&fixture, "Inputs", &invalid).await?;
    let checked = fixture.check("Branch").await?;
    assert_eq!(checked.created, 0);
    let status = &checked.state.packstatus.packages[&"app".parse::<MultibuildName>()?];
    assert_eq!(status.code, PackageCode::Unresolvable);
    assert_eq!(
        status.details.as_deref(),
        Some("missing pre/vminstalls: obsr-guest-agent"),
    );
    assert_unclaimable(&fixture, old).await?;
    assert!(fixture.try_claim("Branch", "app").await?.is_none());

    let mut conn = fixture.pool().acquire().await?;
    let frozen = PgBuildJobs
        .dispatch_inputs(&mut conn, claimed.lease.job.id)
        .await?
        .context("claimed snapshot must remain available")?;
    drop(conn);
    assert_eq!(frozen.state, BuildJobState::Building);
    assert_eq!(frozen.lease_id, Some(claimed.lease.lease_id));
    assert_eq!(frozen.buildinfo, claimed.buildinfo);
    let info: BuildInfo = xml::from_str(&frozen.buildinfo)?;
    assert_eq!(kernel_object(&info)?, Some(BASE_OBJECT));

    commit_config(&fixture, "Inputs", CONFIG).await?;
    assert_eq!(fixture.check("Branch").await?.created, 1);
    let replacement = only_scheduled_app(&fixture).await?;
    assert_ne!(replacement, old);
    let info = claim_replacement(&fixture, replacement).await?;
    assert_eq!(kernel_object(&info)?, Some(OTHER_OBJECT));
    fixture.close().await;
    Ok(())
}

fn kernel_object(info: &BuildInfo) -> Result<Option<&str>> {
    let [kernel] = info.build_dependencies.as_slice() else {
        anyhow::bail!(
            "expected only the kernel, got {:?}",
            info.build_dependencies
        );
    };
    assert_eq!(kernel.name.as_deref(), Some("kernel-obs-build"));
    assert_eq!(kernel.vminstall, Some(true));
    Ok(kernel
        .annotation
        .as_deref()
        .and_then(|pin| pin.strip_prefix("obsr-buildtime-rpm-sha256:")))
}

#[tokio::test]
async fn scheduled_job_refreshes_when_only_the_provider_binary_changes() -> Result<()> {
    let mut fixture = Fixture::start_inline(PROVIDER_SCENARIO).await?;
    assert_eq!(fixture.check("Branch").await?.created, 1);
    let old = only_scheduled_app(&fixture).await?;

    let changed = "fedcba9876543210fedcba9876543210";
    fixture
        .update_solv("Inputs", [binary("compiler", "compiler-source", changed)])
        .await?;
    assert_eq!(fixture.check("Branch").await?.created, 1);
    let replacement = only_scheduled_app(&fixture).await?;
    assert_ne!(replacement, old);
    assert_unclaimable(&fixture, old).await?;
    assert_unchanged_check(&mut fixture, replacement).await?;
    assert_eq!(fixture.job_count("Branch").await?, 2);

    let info = claim_replacement(&fixture, replacement).await?;
    let [compiler] = info.build_dependencies.as_slice() else {
        anyhow::bail!("expected only compiler: {:?}", info.build_dependencies);
    };
    assert_eq!(compiler.name.as_deref(), Some("compiler"));
    assert_eq!(
        compiler.hdrmd5.as_ref().map(|md5| md5.as_str()),
        Some(changed)
    );
    assert_eq!(compiler.notmeta, None);
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn scheduled_job_without_a_lastcheck_fingerprint_is_replaced_once() -> Result<()> {
    let mut fixture = Fixture::start_inline(PROVIDER_SCENARIO).await?;
    let mut initial = fixture.check("Branch").await?;
    assert_eq!(initial.created, 1);
    let old = only_scheduled_app(&fixture).await?;
    let checkpoint = initial
        .state
        .lastcheck
        .as_mut()
        .and_then(serde_json::Value::as_object_mut)
        .context("lastcheck object")?;
    checkpoint
        .remove("queued_inputs")
        .context("initial queued inputs")?;
    let target = &fixture.target("Branch").target;
    let repository_id = target.repository_id;
    let mut tx = fixture.pool().begin().await?;
    PgPrpaState
        .store_if_changed(&mut tx, &fixture.epoch, target, &initial.state)
        .await?;
    tx.commit().await?;
    fixture.states.insert(repository_id, initial.state);

    assert_eq!(fixture.check("Branch").await?.created, 1);
    let replacement = only_scheduled_app(&fixture).await?;
    assert_ne!(replacement, old);
    assert_unclaimable(&fixture, old).await?;
    assert_unchanged_check(&mut fixture, replacement).await?;
    assert_eq!(fixture.job_count("Branch").await?, 2);
    claim_replacement(&fixture, replacement).await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn broken_expansion_cancels_the_queued_job_until_the_provider_recovers() -> Result<()> {
    let mut fixture = Fixture::start_inline(PROVIDER_SCENARIO).await?;
    assert_eq!(fixture.check("Branch").await?.created, 1);
    let old = only_scheduled_app(&fixture).await?;
    fixture.update_solv("Inputs", []).await?;

    let app: MultibuildName = "app".parse()?;
    let broken = fixture.check("Branch").await?;
    assert_eq!(broken.created, 0);
    let status = &broken.state.packstatus.packages[&app];
    assert_eq!(status.code, PackageCode::Unresolvable);
    assert!(
        status
            .details
            .as_deref()
            .is_some_and(|details| details.contains("nothing provides compiler"))
    );
    assert_unclaimable(&fixture, old).await?;
    assert!(fixture.try_claim("Branch", "app").await?.is_none());
    assert_eq!(fixture.check("Branch").await?.created, 0);
    assert_eq!(fixture.job_count("Branch").await?, 1);

    fixture
        .update_solv("Inputs", [binary("compiler", "compiler-source", HDR)])
        .await?;
    let recovered = fixture.check("Branch").await?;
    assert_eq!(recovered.created, 1);
    assert_eq!(
        recovered.state.packstatus.packages[&app].code,
        PackageCode::Scheduled,
    );
    let replacement = only_scheduled_app(&fixture).await?;
    assert_ne!(replacement, old);
    assert_unchanged_check(&mut fixture, replacement).await?;
    assert_eq!(fixture.job_count("Branch").await?, 2);

    let info = claim_replacement(&fixture, replacement).await?;
    let [compiler] = info.build_dependencies.as_slice() else {
        anyhow::bail!("expected only compiler: {:?}", info.build_dependencies);
    };
    assert_eq!(compiler.name.as_deref(), Some("compiler"));
    assert_eq!(compiler.hdrmd5.as_ref().map(|md5| md5.as_str()), Some(HDR));
    fixture.close().await;
    Ok(())
}
