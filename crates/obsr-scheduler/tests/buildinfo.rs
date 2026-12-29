#[expect(
    dead_code,
    reason = "the scheduling scenarios use additional fixture helpers"
)]
mod common;

use std::{
    collections::BTreeSet,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use anyhow::{Context, Result};
use common::{ARCH, Fixture, NEW_SOURCE, OLD_SOURCE, REPO, newc};
use obsr_db::build::diagnostics::{DecisionInput, read_decision};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::{
    packages::{PackageRepository as _, PgPackages},
    revisions::{NewRevision, PgSources, SourceRepository as _},
    scm,
};
use obsr_model::{
    types::{MultibuildName, PackageCode, RepoStateCode, Rev, SrcMd5},
    xml::{self, BuildInfo, buildinfo::BuildDependency},
};
use obsr_scheduler::conflict::{CheckConflict, ConflictCause};
use obsr_storage_client::buildinfo::{
    MAX_UPLOAD_BYTES,
    proto::{GetBuildInfoRequest, get_build_info_request::Subject},
};
use serde_json::json;
use sqlx::PgTransaction;
use tonic::{Code, Status};
use wiremock::{
    Mock, ResponseTemplate,
    matchers::{body_json, path},
};

const ROOT: &str = "BuildRoot";
const APP: &str = "app";
const INPUTS: &str = "Inputs";
const DEP_HDR: &str = "fedcba9876543210fedcba9876543210";
const BOOTSTRAP_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const VM_SHA: &str = "2222222222222222222222222222222222222222222222222222222222222222";

const RPM_TARGET: &str = r#"
projects:
  Inputs:
    config: "Type: spec"
    binaries:
      bootstrap: { sha256: "1111111111111111111111111111111111111111111111111111111111111111" }
      vm: { sha256: "2222222222222222222222222222222222222222222222222222222222222222" }
      dep: { source: dep-source, hdrmd5: "fedcba9876543210fedcba9876543210" }
      extra: {}
      app-debug: {}
      z-last: { source: app }
      a-first: { source: app }
  BuildRoot:
    config: |
      Type: spec
      Preinstall: bootstrap
      VMinstall: bootstrap vm
      Runscripts: bootstrap
      Constraint: memory 2G
      BuildFlags: maxjobs:11
      %ifarch x86_64
      BuildFlags: maxjobs:3
      %endif
      Release: fixture.<CI_CNT>.<B_CNT>
    paths: [Inputs]
    packages:
      app:
        files:
          app.spec: |
            #!BuildConstraint: hardware:disk
            Name: app
            Version: 3
            Release: 1
            BuildRequires: dep
            %package -n z-current
            %package -n a-current
          _constraints: "not an XML constraint document"
"#;

const FAILURE_TARGETS: &str = r##"
projects:
  Failures:
    config: "Type: spec"
    packages:
      _pattern: {}
      unuploaded: { no_revision: true }
      service: { files: { _serviceerror: "service ran and failed" } }
      link:
        files: { _link: '<link package="does-not-exist"/>' }
      no-spec: { files: { README: "this is not a spec" } }
      nameless: { files: { nameless.spec: "Version: 1" } }
      foreign:
        files:
          foreign.spec: |
            Name: foreign
            Version: 1
            ExclusiveArch: aarch64
      excluded:
        files:
          excluded.spec: |
            Name: excluded
            Version: 1
            ExcludeArch: x86_64
      aggregate:
        files:
          _aggregate: "<aggregatelist><aggregate><package>nameless</package></aggregate></aggregatelist>"
      patch: { files: { _patchinfo: "<patchinfo/>" } }
      unresolved:
        files:
          unresolved.spec: |
            Name: unresolved
            Version: 1
            BuildRequires: missing-one missing-two
  Dsc:
    config: "Type: dsc"
    packages:
      app: {}
  NoConfig:
    packages:
      app: {}
  NoType:
    config: "# no recipe type"
    packages:
      app: {}
  Cross:
    hostsystem: Failures
  BrokenPath:
    config: "Type: spec"
    paths: [Failures]
  P:
    config: "Type: spec"
    packages:
      link:
        files: { _link: '<link package="missing"/>' }
  Selective:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
      unavailable: { unavailable_tree: true }
  MissingInstalls:
    config: |
      Type: spec
      Preinstall: project-tool
      VMinstall: kernel-obs-build obsr-guest-agent
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
  BadRecipe:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: |
            Name: app
            Version: 1
"##;

const MULTIFORMAT_TARGETS: &str = r#"
projects:
  DebianInputs:
    config: "Type: dsc"
    binaries:
      pre: { arch: all }
      vm: { arch: all }
      bootstrap-tool: { arch: all }
      libalpha:
        source: alpha-source
        arch: all
        epoch: "2"
        version: "1.0~rc1"
        hdrmd5: "fedcba9876543210fedcba9876543210"
        provides: ["libalpha = 2:1.0~rc1-2"]
  DebianRoot:
    config: |
      Type: deb
      Buildengine: debootstrap
      Substitute: system-packages:debootstrap bootstrap-tool
      Preinstall: pre
      VMinstall: pre vm
      Runscripts: pre
      Release: fallback dsc:old spec:rpm dsc:<CI_CNT>.deb.<B_CNT>
      Macros:
      %deb_build_profiles stage1
    paths: [DebianInputs]
    packages:
      app:
        files:
          _service: "<services/>"
          "_service:generated:debian.control": |
            Source: app
            Build-Depends: missing-first | libalpha:any (>= 2:1.0~beta-1),
              not-on-this-arch [arm64], hidden <!stage1>
      versioned:
        flags: { build: disable }
        files:
          versioned.dsc: |
            Format: 3.0 (quilt)
            Source: versioned
            Version: 2:4.0~pre-9
  ArchInputs:
    config: "Type: arch"
    binaries:
      helper: { source: helper-source, arch: any }
  ArchRoot:
    config: |
      Type: arch
      Release: fallback dsc:deb arch:<CI_CNT>.arch.<B_CNT>
    paths: [ArchInputs]
    packages:
      app:
        files:
          PKGBUILD: |
            pkgname=('app' 'app-tools')
            pkgver=8.0
            pkgrel=2
            arch=('any')
            depends=('helper')
            depends_x86_64=('helper')
      foreign:
        files:
          PKGBUILD: |
            pkgname=foreign
            pkgver=1
            arch=('aarch64')
    binaries:
      app-docs: { source: app, arch: any }
      app-tools: { source: app, arch: any }
"#;

// BSSched/BuildJob.pm emits the first occurrence in pre/vm/tracked/build/system
// order. BSRepServer/BuildInfo.pm leaves the flags and EVR in the public view.
const PUBLIC_DEBIAN_BDEPS: &str = r#"
  <bdep name="pre" preinstall="1" vminstall="1" runscripts="1" notmeta="1" version="1" release="2" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" project="DebianInputs" repository="standard"/>
  <bdep name="vm" vminstall="1" notmeta="1" version="1" release="2" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" project="DebianInputs" repository="standard"/>
  <bdep name="libalpha" noinstall="1" epoch="2" version="1.0~rc1" release="2" arch="all" hdrmd5="fedcba9876543210fedcba9876543210" project="DebianInputs" repository="standard"/>
  <bdep name="bootstrap-tool" notmeta="1" installonly="1" version="1" release="2" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" project="DebianInputs" repository="standard"/>
  <path project="DebianRoot" repository="standard"/>
  <path project="DebianInputs" repository="standard"/>
"#;

const PUBLIC_ARCH_BDEPS: &str = r#"
  <bdep name="helper" version="1" release="2" arch="any" hdrmd5="0123456789abcdef0123456789abcdef" project="ArchInputs" repository="standard"/>
  <path project="ArchRoot" repository="standard"/>
  <path project="ArchInputs" repository="standard"/>
"#;

fn get(project: &str, package: &str) -> GetBuildInfoRequest {
    GetBuildInfoRequest {
        project: project.to_owned(),
        repository: REPO.to_owned(),
        arch: ARCH.to_owned(),
        subject: Some(Subject::Package(package.to_owned())),
        ..Default::default()
    }
}

fn post(subject: Subject, bytes: Vec<u8>) -> GetBuildInfoRequest {
    GetBuildInfoRequest {
        subject: Some(subject),
        upload: Some(bytes),
        ..get(ROOT, APP)
    }
}

fn assert_status(result: Result<BuildInfo, Status>, code: Code, message: &str) {
    let status = result.expect_err("expected a request failure, not a buildinfo response");
    assert_eq!(status.code(), code, "{status}");
    assert_eq!(status.message(), message);
}

fn dep<'a>(info: &'a BuildInfo, name: &str) -> &'a BuildDependency {
    info.build_dependencies
        .iter()
        .find(|dep| dep.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("missing {name} in {:?}", info.build_dependencies))
}

type DependencyInput<'a> = (&'a str, Option<&'a str>, [Option<bool>; 3]);

fn dependency_inputs(info: &BuildInfo) -> BTreeSet<DependencyInput<'_>> {
    info.build_dependencies
        .iter()
        .map(|dep| {
            (
                dep.name.as_deref().expect("bdep name"),
                dep.hdrmd5.as_ref().map(|md5| md5.as_str()),
                [dep.preinstall, dep.vminstall, dep.runscripts],
            )
        })
        .collect()
}

#[tokio::test]
async fn get_uses_declared_flavor_recipe_and_rejects_excluded_base() -> Result<()> {
    let f = Fixture::start_inline(
        r#"
projects:
  BuildRoot:
    config: "Type: spec"
    packages:
      pkg:
        files:
          _multibuild: '<multibuild buildemptyflavor="false"><flavor>extra</flavor></multibuild>'
          pkg.spec: |
            Name: pkg
            Version: 1
            Release: 1
          extra.spec: |
            Name: pkg-extra
            Version: 1
            Release: 1
            BuildRequires: @OBS_PACKAGE@-@BUILD_FLAVOR@-dep
    binaries:
      pkg-extra-dep: {}
"#,
    )
    .await?;

    let info = f.checker.buildinfo(get(ROOT, "pkg:extra")).await?;
    assert_eq!(info.error, None);
    assert_eq!(
        info.package.as_ref().map(MultibuildName::as_str),
        Some("pkg:extra")
    );
    assert_eq!(info.specfile.as_deref(), Some("extra.spec"));
    assert_eq!(
        info.build_dependencies
            .iter()
            .map(|dep| dep.name.as_deref())
            .collect::<Vec<_>>(),
        [Some("pkg-extra-dep")],
        "the flavor recipe must expand both context markers in its dependency"
    );
    assert_status(
        f.checker.buildinfo(get(ROOT, "pkg:undeclared")).await,
        Code::InvalidArgument,
        "no such package",
    );
    assert_status(
        f.checker.buildinfo(get(ROOT, "pkg")).await,
        Code::InvalidArgument,
        "excluded",
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn get_matches_scheduled_inputs_without_scheduling() -> Result<()> {
    let mut f = Fixture::start_inline(RPM_TARGET).await?;
    let repository_id = f.target(ROOT).target.repository_id;
    sqlx::query(
        "INSERT INTO build_history
             (repository_id, arch, package_name, job_id, attempt, versrel, bcnt, srcmd5, finished_at)
         VALUES ($1, $2, 'app', 1, 1, '3-1', 6, $3, now()),
                ($1, $2, 'app', 2, 1, '2-1', 40, $3, now())",
    )
    .bind(repository_id)
    .bind(ARCH)
    .bind(OLD_SOURCE)
    .execute(f.pool())
    .await?;

    let info = f.checker.buildinfo(get(ROOT, APP)).await?;
    assert_eq!(info.error, None);
    assert_eq!(info.versrel.as_deref(), Some("3-1"));
    assert_eq!(info.bcnt, Some(7), "ignore counters from other versions");
    assert_eq!(info.release.as_deref(), Some("fixture.1.7"));
    assert_eq!(info.specfile.as_deref(), Some("app.spec"));
    assert_eq!(info.specfile, info.file);
    assert_eq!(info.subpackages, ["a-first", "z-last"]);
    assert_eq!(info.debuginfo, Some(false));

    let writes: (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM build_jobs), (SELECT count(*) FROM prpa_state),
                (SELECT count(*) FROM build_history)",
    )
    .fetch_one(f.pool())
    .await?;
    assert_eq!(writes, (0, 0, 2), "GET is not a scheduler check");

    assert_eq!(f.check(ROOT).await?.created, 1);
    let (recipe_type, max_jobs): (Option<String>, Option<i32>) = sqlx::query_as(
        "SELECT recipe_type, recipe_max_jobs FROM build_jobs WHERE repository_id = $1",
    )
    .bind(repository_id)
    .fetch_one(f.pool())
    .await?;
    assert_eq!(recipe_type.as_deref(), Some("spec"));
    assert_eq!(max_jobs, Some(3));
    let assignment = f
        .claim_assignment(ROOT, APP)
        .await?
        .context("claim RPM assignment")?;
    let job: BuildInfo = xml::from_str(&assignment.buildinfo)?;
    for (name, object) in [("bootstrap", BOOTSTRAP_SHA), ("vm", VM_SHA)] {
        assert_eq!(
            dep(&job, name)
                .annotation
                .as_deref()
                .and_then(|value| value.strip_prefix("obsr-buildtime-rpm-sha256:")),
            Some(object),
            "{name}",
        );
        assert!(dep(&info, name).annotation.is_none(), "{name}");
    }
    assert!(dep(&job, "dep").annotation.is_none());
    for undeclared in ["kernel-obs-build", "obsr-guest-agent", "project-tool"] {
        assert!(
            job.build_dependencies
                .iter()
                .all(|dep| dep.name.as_deref() != Some(undeclared)),
            "undeclared bootstrap package {undeclared} must not be injected",
        );
    }
    assert_eq!(dependency_inputs(&info), dependency_inputs(&job));
    assert_eq!(info.paths, job.paths);
    assert_eq!(info.versrel, job.versrel);
    assert_eq!(info.bcnt, job.bcnt);
    assert_eq!(info.release, job.release);
    let bootstrap = dep(&info, "bootstrap");
    assert_eq!(
        [
            bootstrap.preinstall,
            bootstrap.vminstall,
            bootstrap.runscripts
        ],
        [Some(true); 3]
    );
    assert_eq!(dep(&info, "vm").vminstall, Some(true));
    assert_eq!(info.srcmd5, job.srcmd5);
    assert_eq!(info.verifymd5, job.verifymd5);
    assert_eq!(info.rev, job.rev);

    let internal = f
        .checker
        .buildinfo(GetBuildInfoRequest {
            internal: true,
            ..get(ROOT, APP)
        })
        .await?;
    assert_eq!(internal.error, None);
    assert_eq!(internal.specfile, None);
    assert_eq!(internal.revtime, job.revtime);
    assert!(internal.revtime.is_some());
    for buildinfo in [&job, &internal, &info] {
        assert!(buildinfo.constraintsmd5.is_none());
        assert!(buildinfo.project_constraints.is_empty());
        assert_eq!(buildinfo.recipe_constraints, ["hardware:disk"]);
    }
    assert_eq!(internal.subpackages, job.subpackages);
    assert_eq!(internal.subpackages, info.subpackages);
    let pinned = dep(&internal, "dep");
    assert_eq!(
        pinned.package.as_ref().map(MultibuildName::as_str),
        Some("dep-source")
    );
    assert_eq!(
        pinned.repoarch.as_ref().map(|arch| arch.as_str()),
        Some(ARCH)
    );
    let public = dep(&info, "dep");
    assert!(public.package.is_none() && public.repoarch.is_none());
    assert_eq!(
        public.hdrmd5.as_ref().map(|md5| md5.as_str()),
        Some(DEP_HDR)
    );
    assert_eq!(
        public.project.as_ref().map(|project| project.as_str()),
        Some(INPUTS)
    );

    let public_xml = xml::to_string(&info)?;
    for field in [
        "job",
        "needed",
        "constraintsmd5",
        "prjconfconstraint",
        "nounchanged",
        "revtime",
        "reason",
        "nodbgpkgs",
        "nosrcpkgs",
        "config",
    ] {
        assert!(!public_xml.contains(&format!("<{field}")), "{public_xml}");
    }

    let with_add = f
        .checker
        .buildinfo(GetBuildInfoRequest {
            add: vec!["extra".into()],
            debug: true,
            ..get(ROOT, APP)
        })
        .await?;
    assert_eq!(with_add.error, None);
    assert_eq!(dep(&with_add, "extra").notmeta, Some(true));
    assert_ne!(dep(&with_add, "dep").notmeta, Some(true));
    assert!(
        with_add
            .expanddebug
            .as_deref()
            .is_some_and(|trace| !trace.trim().is_empty()),
        "debug requests must carry an expansion trace"
    );

    for (internal, specfile) in [(false, Some("app.spec")), (true, None)] {
        let unresolved = f
            .checker
            .buildinfo(GetBuildInfoRequest {
                internal,
                add: vec!["absent-extra".into()],
                ..get(ROOT, APP)
            })
            .await?;
        assert_eq!(
            unresolved.error.as_deref(),
            Some("unresolvable: nothing provides absent-extra"),
            "internal={internal}"
        );
        assert!(
            unresolved.subpackages.is_empty(),
            "internal={internal}: {:?}",
            unresolved.subpackages
        );
        assert_eq!(
            unresolved.file.as_deref(),
            Some("app.spec"),
            "internal={internal}"
        );
        assert_eq!(
            unresolved.specfile.as_deref(),
            specfile,
            "internal={internal}"
        );
    }

    assert_eq!(f.checker.buildinfo(get(ROOT, APP)).await?, info);
    assert_eq!(f.job_count(ROOT).await?, 1);
    let stored_xml: String =
        sqlx::query_scalar("SELECT buildinfo FROM build_jobs WHERE repository_id = $1")
            .bind(repository_id)
            .fetch_one(f.pool())
            .await?;
    assert_eq!(
        stored_xml, assignment.buildinfo,
        "requests do not change the queued job"
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn get_ignores_build_filters_linkedbuild_and_blocking() -> Result<()> {
    let mut f = Fixture::start("policies").await?;
    f.check("Flags").await?;
    f.assert_expected("Flags", "Flags").await?;
    f.check("LinkOff").await?;
    f.assert_expected("LinkOff", "LinkOff").await?;
    f.check("Upstream").await?;
    f.check("Blocked").await?;
    f.assert_expected("Blocked", "Blocked").await?;

    for (project, package) in [
        ("Flags", "disabled"),
        ("Flags", "locked"),
        ("Flags", "blacklisted"),
        ("LinkOff", "linkedconsumer"),
        ("Blocked", "remote"),
    ] {
        let info = f.checker.buildinfo(get(project, package)).await?;
        assert_eq!(info.error, None, "{project}/{package}");
        assert_eq!(
            info.package.as_ref().map(MultibuildName::as_str),
            Some(package),
            "{project}/{package}"
        );
        assert!(
            info.file.is_some(),
            "{project}/{package} must have a recipe"
        );
        if let Some((binary, origin)) = match project {
            "LinkOff" => Some(("feature", "LinkOff")),
            "Blocked" => Some(("upstream-lib", "Upstream")),
            _ => None,
        } {
            assert_eq!(
                dep(&info, binary).project.as_ref().map(|p| p.as_str()),
                Some(origin)
            );
        }
        assert_eq!(f.job_count(project).await?, 0, "{project}/{package}");
    }

    sqlx::query(
        "INSERT INTO project_config_revisions (project_id, rev, content, md5, user_login)
         VALUES ($1, 2, $2, md5($2::text), 'scenario')",
    )
    .bind(f.target("Flags").project_id)
    .bind("Type: spec\nBuildFlags: onlybuild:foreign\n")
    .execute(f.pool())
    .await?;
    let info = f.checker.buildinfo(get("Flags", "blacklisted")).await?;
    assert_eq!(info.error, None, "onlybuild must not filter GET");
    assert_eq!(info.file.as_deref(), Some("blacklisted.spec"));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn buildinfo_never_serves_an_old_cached_floating_link() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Links:
    config: "Type: spec"
    packages:
      app:
        files:
          _link: '<link package="upstream"/>'
          app.spec: "Name: app\nVersion: 1\nRelease: 1\n"
"#,
    )
    .await?;
    let route = "/v1/package/Links/app/expand";
    let expansion = |digest: &str, calls| {
        Mock::given(path(route))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"xsrcmd5": digest, "hops": []})),
            )
            .expect(calls)
    };
    let old = expansion(OLD_SOURCE, 1).mount_as_scoped(&f.server).await;
    let first = f.checker.buildinfo(get("Links", APP)).await?;
    assert_eq!(first.srcmd5, Some(OLD_SOURCE.parse()?));
    drop(old);

    // The link itself is unchanged. A scheduler check must still observe
    // the newer target rather than reusing an RPC's unindexed result.
    let new = expansion(NEW_SOURCE, 2).mount_as_scoped(&f.server).await;
    let checked = f.check("Links").await?;
    assert_eq!(checked.created, 1);
    assert_eq!(
        checked.state.packstatus.packages[&APP.parse::<MultibuildName>()?].code,
        PackageCode::Scheduled
    );
    let job: String = sqlx::query_scalar("SELECT buildinfo FROM build_jobs")
        .fetch_one(f.pool())
        .await?;
    assert_eq!(
        xml::from_str::<BuildInfo>(&job)?.srcmd5,
        Some(NEW_SOURCE.parse()?)
    );
    drop(new);

    let changed = expansion(OLD_SOURCE, 1).mount_as_scoped(&f.server).await;
    let current = f.checker.buildinfo(get("Links", APP)).await?;
    assert_eq!(current.srcmd5, Some(OLD_SOURCE.parse()?));
    drop(changed);
    Mock::given(path(route))
        .respond_with(ResponseTemplate::new(503).set_body_string("srcstore internal failure"))
        .expect(1)
        .mount(&f.server)
        .await;
    assert_status(
        f.checker.buildinfo(get("Links", APP)).await,
        Code::Unavailable,
        "build information is unavailable",
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn stale_scm_updates_preempt_source_resolution_but_fresh_polls_allow_builds() -> Result<()> {
    const PROJECT: &str = "ScmUpdates";
    let mut f = Fixture::start_inline(
        r#"
projects:
  ScmUpdates:
    config: "Type: spec"
    packages:
      initial: { no_revision: true }
      unavailable: { unavailable_tree: true }
      app:
        files:
          app.spec: "Name: app\nVersion: 1\nRelease: 1\n"
"#,
    )
    .await?;
    register_scm(&f, PROJECT, None).await?;
    let initial = register_scm(&f, PROJECT, Some("initial")).await?;
    let unavailable = register_scm(&f, PROJECT, Some("unavailable")).await?;
    let app = register_scm(&f, PROJECT, Some(APP)).await?;
    fail_scm(&f, unavailable, true).await?;
    sqlx::query("UPDATE scm_sources SET stale = false WHERE id = $1")
        .bind(app)
        .execute(f.pool())
        .await?;

    let checked = f.check(PROJECT).await?;
    assert_eq!(
        checked.created, 1,
        "a nonlocal rebuild does not wait on peers"
    );
    let statuses = &checked.state.packstatus.packages;
    for (name, code, details) in [
        (
            "initial",
            PackageCode::Blocked,
            Some("source update running"),
        ),
        (
            "unavailable",
            PackageCode::Broken,
            Some("source update failed"),
        ),
        (APP, PackageCode::Scheduled, None),
    ] {
        let status = &statuses[&name.parse::<MultibuildName>()?];
        assert_eq!(status.code, code, "{name}");
        assert_eq!(status.details.as_deref(), details, "{name}");
    }
    assert_status(
        f.checker.buildinfo(get(PROJECT, "initial")).await,
        Code::InvalidArgument,
        "source service in progress",
    );
    assert_status(
        f.checker.buildinfo(get(PROJECT, "unavailable")).await,
        Code::InvalidArgument,
        "source service failed",
    );

    fail_scm(&f, initial, true).await?;
    fail_scm(&f, app, false).await?;
    let checked = f.check(PROJECT).await?;
    let statuses = &checked.state.packstatus.packages;
    let initial = &statuses[&"initial".parse::<MultibuildName>()?];
    assert_eq!(initial.code, PackageCode::Broken);
    assert_eq!(initial.details.as_deref(), Some("source update failed"));
    assert_eq!(
        statuses[&APP.parse::<MultibuildName>()?].code,
        PackageCode::Scheduled
    );
    let info = f.checker.buildinfo(get(PROJECT, APP)).await?;
    assert_eq!(info.srcmd5, Some(OLD_SOURCE.parse()?));
    assert_eq!(f.job_count(PROJECT).await?, 1);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn local_scm_repository_preserves_packstatus_until_pending_updates_settle() -> Result<()> {
    const PROJECT: &str = "LocalScm";
    let mut f = Fixture::start_inline(
        r#"
projects:
  LocalScm:
    config: "Type: spec"
    rebuild: local
    packages:
      updating: { no_revision: true }
      app: { files: { README: "this is not a spec" } }
"#,
    )
    .await?;
    let updating = register_scm(&f, PROJECT, Some("updating")).await?;
    let mut before = f.check(PROJECT).await?.state;
    let mut previous = before.lastcheck.take().context("clean checkpoint")?;
    let diagnostics = previous
        .as_object_mut()
        .context("object checkpoint")?
        .remove("diagnostics_v1")
        .context("previous package evidence")?;
    let input = DecisionInput {
        rev: serde_json::from_value(diagnostics[APP]["rev"].clone())?,
        version: serde_json::from_value(diagnostics[APP]["version"].clone())?,
    };
    let target = f.target(PROJECT).target.clone();
    let app = APP.parse()?;
    let mut conn = f.pool().acquire().await?;
    assert!(
        read_decision(&mut conn, &target, &app, &input)
            .await?
            .is_some()
    );
    assert_eq!(
        before.packstatus.packages[&"updating".parse::<MultibuildName>()?].code,
        PackageCode::Blocked,
        "a package registration alone does not defer a local repository check"
    );
    assert_eq!(
        before.packstatus.packages[&APP.parse::<MultibuildName>()?].code,
        PackageCode::Broken
    );

    register_scm(&f, PROJECT, None).await?;
    f.replace_source(
        PROJECT,
        APP,
        2,
        NEW_SOURCE,
        &[("app.spec", "Name: app\nVersion: 1\nRelease: 1\n")],
    )
    .await?;
    let blocked = f.check(PROJECT).await?;
    assert_eq!(blocked.state.state, RepoStateCode::Blocked);
    assert_eq!(blocked.state.packstatus, before.packstatus);
    assert_eq!(blocked.state.lastcheck, Some(previous));
    assert!(
        read_decision(&mut conn, &target, &app, &input)
            .await?
            .is_none()
    );
    drop(conn);
    assert_eq!(
        f.job_count(PROJECT).await?,
        0,
        "the ready peer must not queue"
    );

    fail_scm(&f, updating, true).await?;
    let resumed = f.check(PROJECT).await?;
    assert_eq!(resumed.state.state, RepoStateCode::Building);
    let statuses = &resumed.state.packstatus.packages;
    assert_eq!(
        statuses[&"updating".parse::<MultibuildName>()?].code,
        PackageCode::Broken
    );
    assert_eq!(
        statuses[&APP.parse::<MultibuildName>()?].code,
        PackageCode::Scheduled
    );
    let source: String = sqlx::query_scalar("SELECT srcmd5 FROM build_jobs")
        .fetch_one(f.pool())
        .await?;
    assert_eq!(source, NEW_SOURCE);
    f.close().await;
    Ok(())
}

async fn register_scm(f: &Fixture, project: &str, package: Option<&str>) -> Result<i64> {
    let project = f.target(project).project_id;
    let mut tx = f.pool().begin().await?;
    let package = match package {
        Some(name) => Some(
            sqlx::query_scalar("SELECT id FROM packages WHERE project_id = $1 AND name = $2")
                .bind(project)
                .bind(name)
                .fetch_one(&mut *tx)
                .await?,
        ),
        None => None,
    };
    let url = "https://git.example/sources#main".parse()?;
    let id = scm::set_source(&mut tx, project, package, &url).await?;
    tx.commit().await?;
    Ok(id)
}

async fn fail_scm(f: &Fixture, source: i64, stale: bool) -> Result<()> {
    sqlx::query(
        "UPDATE scm_sources SET state = 'failed', stale = $2, run_at = NULL, checked_at = now(),
             last_error_code = 'fetch_failed', last_error_detail = 'private runner detail'
         WHERE id = $1",
    )
    .bind(source)
    .bind(stale)
    .execute(f.pool())
    .await?;
    Ok(())
}

#[tokio::test]
async fn service_run_blocks_old_flavors_and_builds_the_current_generated_tree() -> Result<()> {
    const PROJECT: &str = "Services";
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccc";
    const MARK_A: &str = "dddddddddddddddddddddddddddddddd";
    const MARK_B: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const MARK_C: &str = "ffffffffffffffffffffffffffffffff";
    const VERIFIED: &str = "44444444444444444444444444444444";
    const GENERATED: &str = "app:fresh";
    const RECIPE: &str = "_service:generate:fresh.spec";
    let mut f = Fixture::start_inline(
        r#"
projects:
  Services:
    config: "Type: spec"
    packages:
      app:
        files:
          app.spec: "Name: app\nVersion: 1\nRelease: 1\n"
          _multibuild: '<multibuild buildemptyflavor="false"><flavor>old</flavor></multibuild>'
"#,
    )
    .await?;
    let old: MultibuildName = "app:old".parse()?;
    let fresh: MultibuildName = GENERATED.parse()?;
    assert_eq!(f.check(PROJECT).await?.created, 1);
    let output = [
        (RECIPE, "Name: fresh\nVersion: 2\nRelease: 1\n"),
        (
            "_service:generate:_multibuild",
            "<multibuild buildemptyflavor=\"false\"><flavor>fresh</flavor></multibuild>",
        ),
    ];
    let serving = |source: &str, mark: &str, state: &str| {
        Mock::given(path("/v1/package/Services/app/expand"))
            .and(body_json(json!({"srcmd5": source})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": if state == "succeeded" { mark } else { source },
                "verifymd5": (state == "succeeded").then_some(VERIFIED),
                "hops": [],
                "service": { "project": PROJECT, "package": APP, "mark": mark, "state": state, "error": (state == "failed").then_some("private runner detail") }
            })))
    };
    f.commit_service_source(PROJECT, APP, 2, A, MARK_A, &output)
        .await?;
    let pending = serving(A, MARK_A, "pending")
        .mount_as_scoped(&f.server)
        .await;
    let checked = f.check(PROJECT).await?;
    assert_eq!(checked.created, 0);
    assert_eq!(
        checked.state.packstatus.packages[&old].code,
        PackageCode::Blocked
    );
    assert!(!checked.state.packstatus.packages.contains_key(&fresh));
    assert_status(
        f.checker.buildinfo(get(PROJECT, GENERATED)).await,
        Code::InvalidArgument,
        "source service in progress",
    );
    drop(pending);

    // The previous run completes after a new HEAD arrives. It stays
    // readable by checksum but can't schedule jobs for the current revision.
    f.commit_service_source(PROJECT, APP, 3, B, MARK_B, &[])
        .await?;
    serving(A, MARK_A, "succeeded")
        .expect(0)
        .mount(&f.server)
        .await;
    serving(B, MARK_B, "failed").mount(&f.server).await;
    let checked = f.check(PROJECT).await?;
    let status = &checked.state.packstatus.packages[&old];
    assert_eq!(checked.created, 0);
    assert_eq!(status.code, PackageCode::Broken);
    assert_eq!(status.details.as_deref(), Some("source update failed"));
    assert_status(
        f.checker.buildinfo(get(PROJECT, GENERATED)).await,
        Code::InvalidArgument,
        "source service failed",
    );

    f.commit_service_source(PROJECT, APP, 4, C, MARK_C, &output)
        .await?;
    let running = serving(C, MARK_C, "running")
        .mount_as_scoped(&f.server)
        .await;
    assert_eq!(
        f.check(PROJECT).await?.state.packstatus.packages[&old].code,
        PackageCode::Blocked
    );
    drop(running);
    // Periodic rescans work even when no service invalidation was consumed.
    serving(C, MARK_C, "succeeded").mount(&f.server).await;
    Mock::given(path("/v1/repo/Services/standard/x86_64/_wipe"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"generation": 0})))
        .mount(&f.server)
        .await;
    let checked = f.check(PROJECT).await?;
    assert_eq!(checked.created, 1);
    assert!(!checked.state.packstatus.packages.contains_key(&old));
    assert_eq!(
        checked.state.packstatus.packages[&fresh].code,
        PackageCode::Scheduled
    );
    let live = f.checker.buildinfo(get(PROJECT, GENERATED)).await?;
    let job: String =
        sqlx::query_scalar("SELECT buildinfo FROM build_jobs WHERE package_name = $1")
            .bind(GENERATED)
            .fetch_one(f.pool())
            .await?;
    let job: BuildInfo = xml::from_str(&job)?;
    assert_eq!(job.srcmd5, Some(MARK_C.parse()?));
    assert_eq!(job.srcmd5, live.srcmd5);
    assert_eq!(job.verifymd5, Some(VERIFIED.parse()?));
    assert_eq!(job.file.as_deref(), Some(RECIPE));
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn enqueue_rechecks_the_floating_target_head_not_only_the_expansion_response() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Links:
    config: "Type: spec"
    packages:
      app:
        files:
          _link: '<link project="Upstream" package="upstream"/>'
          app.spec: "Name: app\nVersion: 1\nRelease: 1\n"
  Upstream:
    config: "Type: spec"
    packages:
      upstream:
        files:
          README: "No upstream recipe"
"#,
    )
    .await?;
    let package_id: i64 = sqlx::query_scalar("SELECT id FROM packages WHERE name = 'upstream'")
        .fetch_one(f.pool())
        .await?;
    let serving = |rev, digest: &str| {
        Mock::given(path("/v1/package/Links/app/expand"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": digest,
                "hops": [{
                    "project": "Upstream", "package": "upstream", "package_id": package_id,
                    "srcmd5": digest, "rev": rev, "floating": true, "missingok": false
                }]
            })))
            .expect(2)
    };
    // The remote expansion can agree with itself and still race the actual
    // target revision. Commit the writer only once the scheduler is blocked.
    let mut writer = f.pool().begin().await?;
    let old = OLD_SOURCE.parse()?;
    let new = NEW_SOURCE.parse()?;
    let tree = PgSources
        .get_tree(&mut writer, package_id, &old)
        .await?
        .context("missing upstream source tree")?;
    PgSources
        .put_tree(&mut writer, package_id, &new, &tree)
        .await?;
    PgSources
        .insert_revision(
            &mut writer,
            package_id,
            NewRevision {
                rev: Rev::new(2),
                vrev: None,
                srcmd5: &new,
                version: None,
                user_login: &"scenario".parse()?,
                comment: None,
                request_id: None,
            },
            Some(Rev::new(1)),
        )
        .await?;
    let stale = serving(1, OLD_SOURCE).mount_as_scoped(&f.server).await;
    assert_enqueue_source_conflict(&mut f, writer).await?;
    drop(stale);

    let requests = AtomicUsize::new(0);
    let raced = Mock::given(path("/v1/package/Links/app/expand"))
        .respond_with(move |_: &wiremock::Request| {
            let first = requests.fetch_add(1, Ordering::Relaxed) == 0;
            ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": if first { OLD_SOURCE } else { NEW_SOURCE },
                "hops": [{
                    "project": "Upstream", "package": "upstream", "package_id": package_id,
                    "srcmd5": NEW_SOURCE, "rev": 2, "floating": true, "missingok": false
                }]
            }))
        })
        .expect(2)
        .mount_as_scoped(&f.server)
        .await;
    let error = f
        .check("Links")
        .await
        .err()
        .context("changed expansion must not queue")?;
    assert!(
        matches!(error.downcast_ref::<CheckConflict>(), Some(conflict) if conflict.cause == ConflictCause::Source)
    );
    assert_eq!(f.job_count("Links").await?, 0);
    drop(raced);

    serving(2, NEW_SOURCE).mount(&f.server).await;
    assert_eq!(f.check("Links").await?.created, 1);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn enqueue_waits_for_creation_of_a_missingok_target() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Links:
    config: "Type: spec"
    packages:
      app:
        files:
          _link: '<link package="upstream" missingok="true"/>'
          app.spec: "Name: app\nVersion: 1\nRelease: 1\n"
"#,
    )
    .await?;
    let serving = |package_id: Option<i64>| {
        Mock::given(path("/v1/package/Links/app/expand"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "xsrcmd5": OLD_SOURCE,
                "hops": [{
                    "project": "Links", "package": "upstream", "package_id": package_id,
                    "srcmd5": "d41d8cd98f00b204e9800998ecf8427e",
                    "floating": true, "missingok": true
                }]
            })))
            .expect(2)
    };
    let mut writer = f.pool().begin().await?;
    let created = PgPackages
        .create(
            &mut writer,
            f.target("Links").project_id,
            &"upstream".parse()?,
        )
        .await?;
    let missing = serving(None).mount_as_scoped(&f.server).await;
    assert_enqueue_source_conflict(&mut f, writer).await?;
    drop(missing);

    serving(Some(created.id)).mount(&f.server).await;
    assert_eq!(f.check("Links").await?.created, 1);
    f.close().await;
    Ok(())
}

async fn assert_enqueue_source_conflict(
    f: &mut Fixture,
    mut writer: PgTransaction<'_>,
) -> Result<()> {
    let commit = async move {
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_locks
                 WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid))
             )",
        )
        .fetch_one(&mut *writer)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        writer.commit().await
    };
    let (check, commit) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(f.check("Links"), commit)
    })
    .await
    .context("scheduler must wait for the source writer without deadlocking")?;
    commit?;
    let error = check.err().context("stale source must not queue")?;
    assert!(
        matches!(error.downcast_ref::<CheckConflict>(), Some(conflict) if conflict.cause == ConflictCause::Source),
        "expected source conflict, got {error:#}"
    );
    assert_eq!(f.job_count("Links").await?, 0);
    Ok(())
}

#[tokio::test]
async fn get_distinguishes_request_failures_broken_inputs_and_unavailable_repos() -> Result<()> {
    // Each expansion fits on its own; together they exceed the parser's document budget.
    let too_expensive = "            Summary: %{rep x 65536}\n".repeat(65);
    let mut f = Fixture::start_inline(&format!("{FAILURE_TARGETS}{too_expensive}")).await?;
    Mock::given(path("/v1/package/Failures/link/expand"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "xsrcmd5": OLD_SOURCE, "hops": [], "error": "source update failed"
        })))
        .mount(&f.server)
        .await;

    let missing_link_error = "P/missing: package 'missing' does not exist";
    Mock::given(path("/v1/package/P/link/expand"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "xsrcmd5": OLD_SOURCE, "hops": [], "error": missing_link_error
        })))
        .mount(&f.server)
        .await;
    let missing_link = f.check("P").await?;
    let link: MultibuildName = "link".parse()?;
    let status = &missing_link.state.packstatus.packages[&link];
    assert_eq!(status.code, PackageCode::Broken);
    assert_eq!(status.details.as_deref(), Some(missing_link_error));

    for (package, message) in [
        ("missing", "no such package"),
        ("_pattern", "excluded"),
        ("unuploaded", "no source uploaded"),
        ("service", "source service failed"),
        // A link can return the same wording as the scheduler's service error;
        // it must be passed through rather than translated by string comparison.
        ("link", "source update failed"),
    ] {
        assert_status(
            f.checker.buildinfo(get("Failures", package)).await,
            Code::InvalidArgument,
            message,
        );
    }

    assert_status(
        f.checker
            .buildinfo(GetBuildInfoRequest {
                subject: None,
                ..get("Failures", APP)
            })
            .await,
        Code::InvalidArgument,
        "missing package",
    );
    for request in [
        get("DoesNotExist", APP),
        GetBuildInfoRequest {
            repository: "absent".into(),
            ..get("Failures", APP)
        },
    ] {
        let result = f.checker.buildinfo(request).await;
        assert_eq!(result.expect_err("unknown target").code(), Code::NotFound);
    }

    let selected = f.checker.buildinfo(get("Selective", APP)).await?;
    assert_eq!(
        selected.error, None,
        "ignore failures in unrequested packages"
    );
    assert_eq!(selected.file.as_deref(), Some("app.spec"));
    let status = f
        .checker
        .buildinfo(get("Selective", "unavailable"))
        .await
        .expect_err("the requested source tree is unavailable");
    assert_eq!(status.code(), Code::Unavailable);

    let scheduled = f.check("Failures").await?;
    let service: MultibuildName = "service".parse()?;
    assert_eq!(
        scheduled.state.packstatus.packages[&service]
            .details
            .as_deref(),
        Some("source update failed"),
        "on-demand source-service wording must not change packstatus"
    );
    assert_eq!(
        scheduled.state.packstatus.packages[&service].code,
        PackageCode::Broken
    );

    let info = f.checker.buildinfo(get("Failures", "nameless")).await?;
    let error = "can not parse name from nameless.spec";
    assert_eq!(info.error.as_deref(), Some(error));
    assert_eq!(info.file.as_deref(), Some("nameless.spec"));
    let nameless: MultibuildName = "nameless".parse()?;
    let status = &scheduled.state.packstatus.packages[&nameless];
    assert_eq!(status.code, PackageCode::Broken);
    assert_eq!(status.details.as_deref(), Some(error));

    for package in ["no-spec", "foreign", "excluded"] {
        let info = f.checker.buildinfo(get("Failures", package)).await?;
        assert_eq!(info.error.as_deref(), Some("excluded"), "{package}");
    }
    let unresolved = f.checker.buildinfo(get("Failures", "unresolved")).await?;
    let reasons = unresolved.error.as_deref().context("unresolvable error")?;
    assert_eq!(
        reasons
            .strip_prefix("unresolvable: ")
            .context("wrong error category")?
            .split(", ")
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "nothing provides missing-one",
            "nothing provides missing-two"
        ])
    );
    assert_eq!(
        unresolved.project.as_ref().map(|p| p.as_str()),
        Some("Failures")
    );
    assert_eq!(
        unresolved.repository.as_ref().map(|r| r.as_str()),
        Some(REPO)
    );
    assert_eq!(
        unresolved.package.as_ref().map(MultibuildName::as_str),
        Some("unresolved")
    );
    assert_eq!(
        unresolved.arch.as_ref().map(|arch| arch.as_str()),
        Some(ARCH)
    );
    let source: SrcMd5 = OLD_SOURCE.parse()?;
    assert_eq!(unresolved.srcmd5.as_ref(), Some(&source));
    assert_eq!(unresolved.verifymd5.as_ref(), Some(&source));
    assert_eq!(
        unresolved.rev.as_ref().map(ToString::to_string).as_deref(),
        Some("1")
    );
    assert_eq!(unresolved.file.as_deref(), Some("unresolved.spec"));

    let aggregate: MultibuildName = "aggregate".parse()?;
    assert_eq!(
        f.checker
            .buildinfo(get("Failures", "aggregate"))
            .await?
            .error
            .as_deref(),
        Some("aggregate packages do not have a build job")
    );
    assert_eq!(
        scheduled.state.packstatus.packages[&aggregate].code,
        PackageCode::Blocked
    );
    let patch: MultibuildName = "patch".parse()?;
    let patchinfo_error = Some("package type patchinfo is not supported yet");
    assert_eq!(
        f.checker
            .buildinfo(get("Failures", "patch"))
            .await?
            .error
            .as_deref(),
        patchinfo_error
    );
    assert_eq!(
        scheduled.state.packstatus.packages[&patch]
            .details
            .as_deref(),
        patchinfo_error
    );

    for (project, error) in [
        ("BadRecipe", "spec parsing resource limit exceeded"),
        (
            "MissingInstalls",
            "missing pre/vminstalls: kernel-obs-build, obsr-guest-agent, project-tool",
        ),
    ] {
        let info = f.checker.buildinfo(get(project, APP)).await?;
        let checked = f.check(project).await?;
        let app: MultibuildName = APP.parse()?;
        let details = checked.state.packstatus.packages[&app].details.as_deref();
        assert_eq!(details, Some(error), "{project} scheduler error");
        let expected = if project == "MissingInstalls" {
            assert_eq!(checked.created, 0);
            assert_eq!(
                checked.state.packstatus.packages[&app].code,
                PackageCode::Unresolvable,
            );
            assert!(f.try_claim(project, APP).await?.is_none());
            format!("unresolvable: {error}")
        } else {
            error.to_owned()
        };
        assert_eq!(info.error.as_deref(), Some(expected.as_str()), "{project}");
    }

    for (project, error) in [
        ("NoConfig", "no config (NoConfig)"),
        ("NoType", "no build type (NoType)"),
        ("Cross", "cross builds are not supported yet"),
    ] {
        let info = f.checker.buildinfo(get(project, APP)).await?;
        assert_eq!(info.error.as_deref(), Some(error), "{project}");
        assert_eq!(
            info.error,
            f.check(project).await?.state.details,
            "{project}"
        );
    }

    assert_status(
        f.checker
            .buildinfo(GetBuildInfoRequest {
                project: "Dsc".into(),
                ..post(
                    Subject::RepositoryFlavor(String::new()),
                    b"Name: app\nVersion: 1\n".to_vec(),
                )
            })
            .await,
        Code::InvalidArgument,
        "could not parse name in build description (dsc)",
    );

    for bytes in [Some(b"not a solv snapshot".as_slice()), None] {
        f.override_solv("Failures", bytes);
        let status = f
            .checker
            .buildinfo(get("Failures", "unresolved"))
            .await
            .expect_err("repository cannot be read");
        assert_eq!(status.code(), Code::Unavailable, "{status}");
    }

    sqlx::query("DELETE FROM repository_architectures WHERE repository_id = $1 AND arch = $2")
        .bind(f.target("Failures").target.repository_id)
        .bind(ARCH)
        .execute(f.pool())
        .await?;
    assert_status(
        f.checker.buildinfo(get("BrokenPath", APP)).await,
        Code::InvalidArgument,
        "repository Failures/standard does not exist",
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn debian_buildinfo_golden_for_job_get_and_both_post_bodies() -> Result<()> {
    let mut f = Fixture::start_inline(MULTIFORMAT_TARGETS).await?;
    let project = "DebianRoot";
    let repository_id = f.target(project).target.repository_id;
    sqlx::query(
        "INSERT INTO build_history
             (repository_id, arch, package_name, job_id, attempt, versrel, bcnt, srcmd5, finished_at)
         VALUES ($1, $2, 'app', 1, 1, 'unknown-1', 4, $3, now()),
                ($1, $2, 'app', 2, 1, '1-1', 40, $3, now())",
    )
    .bind(repository_id)
    .bind(ARCH)
    .bind(OLD_SOURCE)
    .execute(f.pool())
    .await?;

    let info = f.checker.buildinfo(get(project, APP)).await?;
    assert_golden(
        &info,
        &format!(
            r#"<buildinfo project="DebianRoot" repository="standard" package="app">
  <arch>x86_64</arch>
  <srcmd5>{OLD_SOURCE}</srcmd5><verifymd5>{OLD_SOURCE}</verifymd5><rev>1</rev>
  <specfile>_service:generated:debian.control</specfile>
  <file>_service:generated:debian.control</file>
  <versrel>unknown-1</versrel><bcnt>5</bcnt><release>1.deb.5</release>
  <debuginfo>0</debuginfo><check>1</check>
  {PUBLIC_DEBIAN_BDEPS}
</buildinfo>"#,
        ),
    )?;

    let versioned = f.checker.buildinfo(get(project, "versioned")).await?;
    assert_eq!(versioned.error, None);
    assert_eq!(versioned.file.as_deref(), Some("versioned.dsc"));
    assert_eq!(versioned.versrel.as_deref(), Some("2:4.0~pre-1"));

    let control = b"Source: app\nBuild-Depends: libalpha:any (>= 2:1.0~beta-1)\n";
    let dsc = b"Format: 3.0 (quilt)\nSource: app\nVersion: 9.0-1\n\
                Build-Depends: libalpha:any (>= 2:1.0~beta-1)\n";
    let expected = format!(
        r#"<buildinfo project="DebianRoot" repository="standard" package="app">
  <arch>x86_64</arch><debuginfo>0</debuginfo><check>1</check>
  {PUBLIC_DEBIAN_BDEPS}
</buildinfo>"#,
    );
    for upload in [
        control.to_vec(),
        newc(&[("_service", b"<services/>"), ("app.dsc", dsc)]),
    ] {
        let info = f
            .checker
            .buildinfo(GetBuildInfoRequest {
                upload: Some(upload),
                ..get(project, APP)
            })
            .await?;
        assert_golden(&info, &expected)?;
    }
    let unresolved = f
        .checker
        .buildinfo(GetBuildInfoRequest {
            upload: Some(b"Source: app\nBuild-Depends: missing-foreign\n".to_vec()),
            ..get(project, APP)
        })
        .await?;
    assert_golden(
        &unresolved,
        r#"<buildinfo project="DebianRoot" repository="standard" package="app">
  <arch>x86_64</arch><error>unresolvable: nothing provides missing-foreign</error>
  <debuginfo>0</debuginfo><check>1</check>
</buildinfo>"#,
    )?;
    assert_eq!(f.job_count(project).await?, 0);

    let job = job_golden_input(&mut f, project, "dsc", false).await?;
    assert_golden(
        &job,
        &format!(
            r#"<buildinfo project="DebianRoot" repository="standard" package="app">
  <job>DebianRoot::standard::app-{OLD_SOURCE}</job><arch>x86_64</arch>
  <srcmd5>{OLD_SOURCE}</srcmd5><verifymd5>{OLD_SOURCE}</verifymd5><rev>1</rev>
  <reason>new build</reason><needed>0</needed>
  <file>_service:generated:debian.control</file>
  <versrel>unknown-1</versrel><bcnt>5</bcnt><release>1.deb.5</release><check>1</check>
  <bdep name="pre" preinstall="1" vminstall="1" runscripts="1" notmeta="1" version="1" release="2" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" project="DebianInputs" repository="standard" repoarch="x86_64" binary="pre_1-2_all.deb" package="pre"/>
  <bdep name="vm" vminstall="1" notmeta="1" version="1" release="2" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" project="DebianInputs" repository="standard" repoarch="x86_64" binary="vm_1-2_all.deb" package="vm"/>
  <bdep name="libalpha" noinstall="1" epoch="2" version="1.0~rc1" release="2" arch="all" hdrmd5="fedcba9876543210fedcba9876543210" project="DebianInputs" repository="standard" repoarch="x86_64" binary="libalpha_1.0~rc1-2_all.deb" package="alpha-source"/>
  <bdep name="bootstrap-tool" notmeta="1" installonly="1" version="1" release="2" arch="all" hdrmd5="0123456789abcdef0123456789abcdef" project="DebianInputs" repository="standard" repoarch="x86_64" binary="bootstrap-tool_1-2_all.deb" package="bootstrap-tool"/>
  <path project="DebianRoot" repository="standard"/>
  <path project="DebianInputs" repository="standard"/>
</buildinfo>"#,
        ),
    )?;
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn debian_repository_upload_reports_published_source_subpackages() -> Result<()> {
    let f = Fixture::start_inline(
        r#"
projects:
  BuildRoot:
    config: "Type: dsc"
    binaries:
      single: { source: single, arch: all }
      split-tools: { source: split, arch: all }
      split-core: { source: split, arch: all }
      unpublished: { source: repository, arch: all }
"#,
    )
    .await?;
    let cases = [
        (
            "single",
            "",
            r#"<buildinfo project="BuildRoot" repository="standard">
  <arch>x86_64</arch><debuginfo>0</debuginfo><check>1</check>
  <subpack>single</subpack>
  <path project="BuildRoot" repository="standard"/>
</buildinfo>"#,
        ),
        (
            "split",
            "",
            r#"<buildinfo project="BuildRoot" repository="standard">
  <arch>x86_64</arch><debuginfo>0</debuginfo><check>1</check>
  <subpack>split-core</subpack><subpack>split-tools</subpack>
  <path project="BuildRoot" repository="standard"/>
</buildinfo>"#,
        ),
        (
            "unpublished",
            "",
            r#"<buildinfo project="BuildRoot" repository="standard">
  <arch>x86_64</arch><debuginfo>0</debuginfo><check>1</check>
  <path project="BuildRoot" repository="standard"/>
</buildinfo>"#,
        ),
        (
            "split",
            "Build-Depends: missing-foreign\n",
            r#"<buildinfo project="BuildRoot" repository="standard">
  <arch>x86_64</arch><error>unresolvable: nothing provides missing-foreign</error>
  <debuginfo>0</debuginfo><check>1</check>
</buildinfo>"#,
        ),
    ];
    for (source, dependency_field, golden) in cases {
        let dsc =
            format!("Format: 3.0 (quilt)\nSource: {source}\nVersion: 1.0-1\n{dependency_field}");
        let archive = newc(&[("uploaded.dsc", dsc.as_bytes())]);
        for body in [dsc.into_bytes(), archive] {
            let info = f
                .checker
                .buildinfo(post(Subject::RepositoryFlavor(String::new()), body))
                .await?;
            assert_golden(&info, golden)?;
        }
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_repository_upload_has_no_split_package_owner() -> Result<()> {
    let f = Fixture::start_inline(
        r#"
projects:
  BuildRoot:
    config: |
      Type: arch
      Required: helper
    binaries:
      other: { source: repository, arch: any }
      helper: { source: repository, arch: any }
    packages:
      repository:
        files:
          PKGBUILD: |
            pkgname=helper
            pkgver=1
            arch=('any')
"#,
    )
    .await?;
    let pkgbuild = b"pkgname=helper\npkgver=2\narch=('any')\n";
    for body in [pkgbuild.to_vec(), newc(&[("PKGBUILD", pkgbuild)])] {
        let info = f
            .checker
            .buildinfo(post(Subject::RepositoryFlavor(String::new()), body.clone()))
            .await?;
        assert_eq!(info.error, None);
        assert_eq!(info.package, None);
        assert_post_recipe_fields(&info, &["helper"]);
        assert_eq!(dep(&info, "helper").notmeta, None);

        let named = f
            .checker
            .buildinfo(post(Subject::Package("repository".into()), body))
            .await?;
        assert_eq!(named.error, None);
        assert_post_recipe_fields(&named, &[]);
        assert!(
            named.build_dependencies.is_empty(),
            "a named producer cannot require its own split output"
        );
    }
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn arch_buildinfo_golden_for_job_get_and_both_post_bodies() -> Result<()> {
    let mut f = Fixture::start_inline(MULTIFORMAT_TARGETS).await?;
    let project = "ArchRoot";
    let mut tx = f.pool().begin().await?;
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(f.target(project).project_id),
            &NewSigningKey {
                fingerprint: "1111111111111111111111111111111111111111",
                algorithm: "RSA",
                key_size: 4096,
                user_id: "fixture",
                public_key: "fixture",
                ssl_certificate: None,
                expires_at: None,
            },
            &WrappedSecret::new("fixture".into(), vec![1]),
        )
        .await?;
    tx.commit().await?;

    let info = f.checker.buildinfo(get(project, APP)).await?;
    assert_golden(
        &info,
        &format!(
            r#"<buildinfo project="ArchRoot" repository="standard" package="app">
  <arch>x86_64</arch>
  <srcmd5>{OLD_SOURCE}</srcmd5><verifymd5>{OLD_SOURCE}</verifymd5><rev>1</rev>
  <specfile>PKGBUILD</specfile><file>PKGBUILD</file>
  <versrel>8.0-1</versrel><bcnt>1</bcnt><release>1.arch.1</release>
  <debuginfo>0</debuginfo><check>1</check><subpack>app-docs</subpack><subpack>app-tools</subpack>
  {PUBLIC_ARCH_BDEPS}
</buildinfo>"#,
        ),
    )?;
    let excluded = f.checker.buildinfo(get(project, "foreign")).await?;
    assert_eq!(excluded.error.as_deref(), Some("excluded"));

    let pkgbuild = b"pkgname=('app' 'app-tools')\npkgver=9.0\narch=('any')\ndepends=('helper')\n";
    let expected = format!(
        r#"<buildinfo project="ArchRoot" repository="standard">
  <arch>x86_64</arch><debuginfo>0</debuginfo><check>1</check>
  {PUBLIC_ARCH_BDEPS}
</buildinfo>"#,
    );
    for upload in [
        pkgbuild.to_vec(),
        newc(&[("PKGBUILD", pkgbuild), ("other.dsc", b"Source: other\n")]),
    ] {
        let info = f
            .checker
            .buildinfo(GetBuildInfoRequest {
                project: project.into(),
                ..post(Subject::RepositoryFlavor(String::new()), upload)
            })
            .await?;
        assert_golden(&info, &expected)?;
    }
    assert_eq!(f.job_count(project).await?, 0);

    let job = job_golden_input(&mut f, project, "arch", true).await?;
    assert_golden(
        &job,
        &format!(
            r#"<buildinfo project="ArchRoot" repository="standard" package="app">
  <job>ArchRoot::standard::app-{OLD_SOURCE}</job><arch>x86_64</arch>
  <srcmd5>{OLD_SOURCE}</srcmd5><verifymd5>{OLD_SOURCE}</verifymd5><rev>1</rev>
  <reason>new build</reason><needed>0</needed>
  <file>PKGBUILD</file><versrel>8.0-1</versrel><bcnt>1</bcnt><release>1.arch.1</release><check>1</check>
  <subpack>app-docs</subpack><subpack>app-tools</subpack>
  <bdep name="helper" version="1" release="2" arch="any" hdrmd5="0123456789abcdef0123456789abcdef" project="ArchInputs" repository="standard" repoarch="x86_64" binary="helper-1-2-any.pkg.tar.zst" package="helper-source"/>
  <path project="ArchRoot" repository="standard"/>
  <path project="ArchInputs" repository="standard"/>
</buildinfo>"#,
        ),
    )?;

    let pkgbuild = b"pkgname=app-tools\npkgver=9.0\narch=('any')\ndepends=('helper')\n";
    let expected = format!(
        r#"<buildinfo project="ArchRoot" repository="standard">
  <arch>x86_64</arch><debuginfo>0</debuginfo><check>1</check><subpack>app-tools</subpack>
  {PUBLIC_ARCH_BDEPS}
</buildinfo>"#,
    );
    for (present, golden) in [
        (true, expected.clone()),
        (false, expected.replace("<subpack>app-tools</subpack>", "")),
    ] {
        if !present {
            f.update_solv(project, []).await?;
        }
        for upload in [pkgbuild.to_vec(), newc(&[("PKGBUILD", pkgbuild)])] {
            let info = f
                .checker
                .buildinfo(GetBuildInfoRequest {
                    project: project.into(),
                    ..post(Subject::RepositoryFlavor(String::new()), upload)
                })
                .await?;
            assert_golden(&info, &golden)?;
        }
    }
    assert_eq!(f.job_count(project).await?, 1);
    f.close().await;
    Ok(())
}

fn assert_golden(info: &BuildInfo, golden: &str) -> Result<()> {
    let expected: BuildInfo = xml::from_str(golden)?;
    assert_eq!(xml::to_string(info)?, xml::to_string(&expected)?);
    Ok(())
}

async fn job_golden_input(
    f: &mut Fixture,
    project: &str,
    recipe_type: &str,
    mandatory_signing: bool,
) -> Result<BuildInfo> {
    assert_eq!(f.check(project).await?.created, 1);
    let (job_xml, signing): (String, bool) =
        sqlx::query_as("SELECT buildinfo, sign FROM build_jobs WHERE repository_id = $1")
            .bind(f.target(project).target.repository_id)
            .fetch_one(f.pool())
            .await?;
    assert_eq!(signing, mandatory_signing, "{project} signing");
    let mut job: BuildInfo = xml::from_str(&job_xml)?;
    assert!(job.readytime.take().is_some(), "scheduled ready time");
    assert!(job.revtime.take().is_some(), "source revision time");
    let config = job.config.take().context("job build config")?;
    let type_directive = format!("Type: {recipe_type}");
    assert!(config.lines().any(|line| line == type_directive));
    Ok(job)
}

#[tokio::test]
async fn post_uses_uploaded_recipe_and_prefers_unpinned_local_deps() -> Result<()> {
    let f = Fixture::start_inline(RPM_TARGET).await?;
    let flavored = b"Name: uploaded\nVersion: 99\nRelease: 1\n\
                     BuildRequires: @OBS_PACKAGE@-@BUILD_FLAVOR@\n";
    let info = f
        .checker
        .buildinfo(post(
            Subject::Package("app:debug".into()),
            flavored.to_vec(),
        ))
        .await?;
    assert_eq!(info.error, None);
    assert_eq!(
        info.package.as_ref().map(MultibuildName::as_str),
        Some("app:debug")
    );
    assert_eq!(
        dep(&info, "app-debug").project.as_ref().map(|p| p.as_str()),
        Some(INPUTS)
    );
    assert_post_recipe_fields(&info, &["uploaded"]);

    let flavored = b"Name: repository-upload\nVersion: 99\nBuildRequires: @BUILD_FLAVOR@\n\
                     %description\nrepository recipe\n%package -n @OBS_PACKAGE@\n";
    let info = f
        .checker
        .buildinfo(post(
            Subject::RepositoryFlavor("dep".into()),
            flavored.to_vec(),
        ))
        .await?;
    assert_eq!(info.error, None);
    assert_eq!(info.package, None, "repository POST has no OBS package");
    assert_post_recipe_fields(&info, &["@OBS_PACKAGE@", "repository-upload"]);
    let public_xml = xml::to_string(&info)?;
    assert!(!public_xml.contains(" package="), "{public_xml}");
    assert_eq!(
        dep(&info, "dep").hdrmd5.as_ref().map(|v| v.as_str()),
        Some(DEP_HDR)
    );

    let spec = b"Name: app\nVersion: 99\nRelease: 1\nBuildRequires: dep\n";
    let intrepo = b"P:dep.x86_64-0/1/2: dep = 12-4\n";
    let mut request = post(
        Subject::RepositoryFlavor(String::new()),
        newc(&[
            ("deps", intrepo),
            ("_service", b"<services/>"),
            ("uploaded.spec", spec),
            ("ignored.dsc", b""),
        ]),
    );
    request.add = vec!["extra".into()];
    let info = f.checker.buildinfo(request.clone()).await?;
    assert_eq!(info.error, None);
    assert_post_recipe_fields(&info, &["app"]);
    assert_eq!(info.package, None);
    let local = dep(&info, "dep");
    assert_eq!(
        local.version.as_deref(),
        Some("12"),
        "local deps outrank repostore"
    );
    assert_eq!(local.release.as_deref(), Some("4"));
    assert!(local.project.is_none() && local.repository.is_none() && local.hdrmd5.is_none());
    assert_ne!(local.notmeta, Some(true));
    let remote = dep(&info, "extra");
    assert_eq!(remote.project.as_ref().map(|p| p.as_str()), Some(INPUTS));
    assert!(remote.hdrmd5.is_some());
    assert_eq!(remote.notmeta, Some(true));

    let internal = f
        .checker
        .buildinfo(GetBuildInfoRequest {
            internal: true,
            ..request
        })
        .await?;
    assert_eq!(internal.error, None);
    assert_post_recipe_fields(&internal, &["a-first", "z-last"]);

    let mut request = post(Subject::RepositoryFlavor(String::new()), spec.to_vec());
    request.add = vec!["absent-extra".into()];
    let info = f.checker.buildinfo(request).await?;
    assert_eq!(
        info.error.as_deref(),
        Some("unresolvable: nothing provides absent-extra"),
        "the build-only expansion failure belongs in XML"
    );
    assert_post_recipe_fields(&info, &["app"]);
    assert_eq!(f.job_count(ROOT).await?, 0);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn post_rejects_archives_without_a_supported_recipe_or_with_unsupported_members() -> Result<()>
{
    let f = Fixture::start_inline(RPM_TARGET).await?;
    let spec = b"Name: uploaded\nVersion: 99\nRelease: 1\n";
    assert_status(
        f.checker
            .buildinfo(post(
                Subject::RepositoryFlavor(String::new()),
                vec![0; MAX_UPLOAD_BYTES + 1],
            ))
            .await,
        Code::ResourceExhausted,
        "build recipe too large",
    );
    for (upload, message) in [
        (newc(&[("deps", b"")]), "no build recipe file found"),
        (
            newc(&[("debian.dsc", b"Format: 3.0 (native)\n")]),
            "could not parse name in build description (dsc)",
        ),
        (
            newc(&[("README", b"not a recipe"), ("app.spec", spec)]),
            "unsupported build recipe type",
        ),
        (
            newc(&[("debian/control", b"Source: app\n")]),
            "invalid cpio archive: invalid member filename",
        ),
        (
            newc(&[("app.spec", spec), ("buildenv", b"<buildenv/>")]),
            "buildenv is not supported yet",
        ),
        (
            newc(&[
                ("app.spec", spec),
                (
                    "_service",
                    b"<services><service name='test' mode='buildtime'/></services>",
                ),
            ]),
            "buildtime source services are not supported yet",
        ),
    ] {
        assert_status(
            f.checker
                .buildinfo(post(Subject::RepositoryFlavor(String::new()), upload))
                .await,
            Code::InvalidArgument,
            message,
        );
    }
    f.close().await;
    Ok(())
}

fn assert_post_recipe_fields(info: &BuildInfo, subpackages: &[&str]) {
    assert_eq!(info.file, None);
    assert_eq!(info.specfile, None);
    assert_eq!(info.subpackages.as_slice(), subpackages);
    assert_eq!(info.versrel, None);
    assert_eq!(info.bcnt, None);
    assert_eq!(info.release, None);
}
