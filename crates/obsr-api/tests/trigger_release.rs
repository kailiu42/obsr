//! Release trigger preflight and admission against real source storage and PostgreSQL.

#[path = "support/real_builds.rs"]
pub mod real_builds;
#[path = "support/source.rs"]
pub mod support;

use std::{fmt::Write as _, future::Future, pin::pin, sync::Arc, time::Duration};

use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use md5::{Digest as _, Md5};
use obsr_backend::{Backend, testing::TestRepoShard};
use obsr_db::{
    advisory,
    build::{
        SchedulerEpoch, Target,
        binaries::{BinaryFile, BinaryKind, BinaryOrigin, BinaryRepository, PgBinaries},
        jobs::{
            BuildJobRepository, BuildJobSelector, CommitStatus, NewBuildJob, PgBuildJobQueue,
            PgBuildJobs, ResultFile,
        },
        meta::meta_md5,
        resolve_target,
    },
    dispatch::DispatchQueue,
    leader::{LeaderElector, Leadership},
    source::{
        packages::{PackageRepository, PgPackages},
        projects::{PgProjects, ProjectRepository},
        revisions::{PgSources, RevisionSelector, SourceRepository},
    },
};
use obsr_model::{
    types::{BuildOutcome, MultibuildName, Producer, Prp, Prpa, RevSpec},
    xml::{self, Directory, directory::DirectorySource},
};
use sha2::Sha256;
use sqlx::{PgPool, PgTransaction};
use support::{ADMIN, ALICE, SourceApi, TestResponse, TriggerRing};
use time::OffsetDateTime;
use tokio::time::timeout;

const RING: TriggerRing<'static> = TriggerRing {
    active: "release",
    keys: &[("release", [0x52; 32])],
};

fn digest_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        write!(&mut hex, "{byte:02x}").expect("format hex into a string");
    }
    hex
}

const MAINTAINER: &str = r#"<person userid="alice" role="maintainer"/>"#;
const SOURCE: &str = "/source/Release/pkg";
const ALICE_TOKENS: &str = "/person/alice/token";
const BUILD_FLAVOR: &str = "pkg:debug";
const RELEASED_FLAVOR: &str = "released:debug";
const SOURCE_BYTES: &str = "release source payload\n";
const BINARY_BYTES: &[u8] = b"release build artifact\n";
const REVISION: &str = "1";
const RELEASE_ALL: &str = "/trigger/release?package=pkg:debug&repository=standard";
const RELEASE_STABLE: &str = "/trigger?package=pkg:debug&repository=standard&arch=x86_64&targetproject=Stable&targetrepository=output&rev=1";
const DEADLINE: Duration = Duration::from_secs(5);

struct Fixture {
    api: SourceApi,
    router: Router,
    repo: TestRepoShard,
    leader: Leadership,
    stable: Target,
    updates: Target,
}

struct Token {
    id: i64,
    value: String,
}

impl Fixture {
    async fn start() -> Result<Self> {
        let api = SourceApi::start().await;
        let repo = TestRepoShard::start(api.db()).await;
        let router = api
            .replica(&api.trigger_config(Some(RING)))
            .with_build_reads(Arc::new(Backend::connect(
                api.db().clone(),
                repo.token_path(),
            )?))
            .router();
        SourceApi::call_on(&router, Method::GET, "/source", Some(ALICE), "")
            .await
            .assert_status(StatusCode::OK);
        for (path, body) in [
            (
                "/source/Release/_meta",
                format!(
                    "<project>{MAINTAINER}\
                     <repository name=\"standard\"><arch>x86_64</arch></repository>\
                     <repository name=\"alternate\"><arch>x86_64</arch></repository></project>"
                ),
            ),
            (
                "/source/Stable/_meta",
                destination_meta("output", MAINTAINER),
            ),
            (
                "/source/Updates/_meta",
                destination_meta("updates", MAINTAINER),
            ),
            (
                "/source/Release/pkg/_meta",
                "<package><releasename>released</releasename></package>".into(),
            ),
            ("/source/Release/base/_meta", "<package/>".into()),
        ] {
            SourceApi::call_on(&router, Method::PUT, path, Some(ADMIN), body)
                .await
                .assert_ok();
        }
        for (path, body) in [
            ("/source/Release/base/payload", SOURCE_BYTES),
            (
                "/source/Release/base/_multibuild",
                r#"<multibuild buildemptyflavor="false"><flavor>debug</flavor></multibuild>"#,
            ),
            ("/source/Release/pkg/_link", r#"<link package="base"/>"#),
        ] {
            SourceApi::call_on(&router, Method::PUT, path, Some(ADMIN), body)
                .await
                .assert_status(StatusCode::OK);
        }
        let mut tx = api.db().pool().begin().await?;
        let stable: Prpa = "Stable/output/x86_64".parse()?;
        let updates: Prpa = "Updates/updates/x86_64".parse()?;
        Self::set_release_targets(
            &mut tx,
            vec![stable.prp().clone(), updates.prp().clone()],
            vec![stable.prp().clone()],
        )
        .await?;
        let stable = resolve_target(&mut tx, &stable)
            .await?
            .context("stable destination")?;
        let updates = resolve_target(&mut tx, &updates)
            .await?
            .context("updates destination")?;
        tx.commit().await?;
        let leader = LeaderElector::new(api.db())
            .acquire(&SchedulerEpoch::election_name(&stable.arch), "release-test")
            .await?
            .context("acquire release test scheduling leadership")?;
        Ok(Self {
            api,
            router,
            repo,
            leader,
            stable,
            updates,
        })
    }

    async fn set_release_targets(
        tx: &mut PgTransaction<'_>,
        standard: Vec<Prp>,
        alternate: Vec<Prp>,
    ) -> Result<()> {
        let project = PgProjects
            .get_by_name(tx, &"Release".parse()?)
            .await?
            .context("source project")?;
        let mut meta = PgProjects.load_meta(tx, project.id).await?;
        meta.children.release_targets = [
            ("standard".parse()?, standard),
            ("alternate".parse()?, alternate),
        ]
        .into();
        PgProjects.replace_meta(tx, project.id, &meta).await?;
        Ok(())
    }

    fn pool(&self) -> &PgPool {
        self.api.db().pool()
    }

    async fn admin(&self, method: Method, uri: &str, body: impl Into<Body>) -> TestResponse {
        SourceApi::call_on(&self.router, method, uri, Some(ADMIN), body).await
    }

    async fn updates_roles(&self, roles: &str) {
        self.admin(
            Method::PUT,
            "/source/Updates/_meta",
            destination_meta("updates", roles),
        )
        .await
        .assert_ok();
    }

    async fn issue(&self, binding: &str) -> Token {
        let (id, value) = SourceApi::call_on(
            &self.router,
            Method::POST,
            &format!("{ALICE_TOKENS}?operation=release{binding}"),
            Some(ALICE),
            "",
        )
        .await
        .issued_trigger_token();
        Token { id, value }
    }

    async fn invoke(&self, token: &Token, uri: &str) -> TestResponse {
        SourceApi::send_to(
            &self.router,
            Request::post(uri)
                .header(header::AUTHORIZATION, format!("Token {}", token.value))
                .body(Body::empty())
                .expect("release trigger request"),
        )
        .await
    }

    async fn build(&self, repository: &str, binary: &'static [u8]) -> Result<()> {
        let expanded = SourceApi::call_on(
            &self.router,
            Method::GET,
            &format!("{SOURCE}?expand=1"),
            Some(ALICE),
            "",
        )
        .await;
        expanded.assert_status(StatusCode::OK);
        let expanded: Directory = xml::from_str(expanded.text())?;
        let Some(DirectorySource::Digest(srcmd5)) = expanded.srcmd5 else {
            anyhow::bail!("expected the effective source checksum");
        };
        let db = self.api.db();
        let prpa: Prpa = format!("Release/{repository}/x86_64").parse()?;
        let producer: MultibuildName = BUILD_FLAVOR.parse()?;
        let mut tx = self.pool().begin().await?;
        let package = PgProjects
            .get_by_name(&mut tx, prpa.project())
            .await?
            .context("build project")?;
        let package = PgPackages
            .get_by_name(&mut tx, package.id, &"pkg".parse()?)
            .await?
            .context("build package")?;
        let head = PgSources
            .get_revision(&mut tx, package.id, RevisionSelector::Latest)
            .await?
            .context("committed source")?;
        assert_eq!(head.rev.to_string(), REVISION);
        assert_ne!(head.srcmd5, srcmd5, "build must use the expanded source");
        let target = resolve_target(&mut tx, &prpa)
            .await?
            .context("build target")?;
        let rev: RevSpec = head.rev.to_string().parse()?;
        let job = PgBuildJobs
            .create_with_producer(
                &mut tx,
                &SchedulerEpoch {
                    arch: prpa.arch().clone(),
                    epoch: self.leader.epoch(),
                },
                NewBuildJob {
                    recipe_type: None,
                    recipe_max_jobs: None,
                    target: &target,
                    package_name: &producer,
                    job_name: BUILD_FLAVOR,
                    srcmd5: &srcmd5,
                    meta: "",
                    meta_md5: &meta_md5(""),
                    verifymd5: None,
                    rev: Some(&rev),
                    versrel: "1-1",
                    bcnt: 1,
                    reason: None,
                    buildinfo: "<buildinfo/>",
                    sign: false,
                    dispatch_score: 0.0,
                },
                package.id,
            )
            .await?;
        tx.commit().await?;
        let lease = PgBuildJobQueue::new(db)
            .claim(
                &BuildJobSelector {
                    worker_incarnation: None,
                    arch: prpa.arch().clone(),
                    host_arch: prpa.arch().clone(),
                    session_id: "release-test".into(),
                },
                1,
                Duration::from_secs(60),
                "worker",
            )
            .await?
            .pop()
            .context("claim release test build")?
            .item
            .lease;
        assert_eq!(lease.job.id, job);
        let file = BinaryFile {
            filename: "rpmlint.log".parse()?,
            kind: BinaryKind::Other,
            sha256: digest_hex(&Sha256::digest(binary)).parse()?,
            size: binary.len().try_into()?,
            mtime: OffsetDateTime::UNIX_EPOCH,
            origin: BinaryOrigin::Job {
                id: job,
                attempt: lease.job.attempt,
            },
        };
        self.repo
            .put_binary(&prpa, &producer, &file.filename, binary);
        let result = ResultFile {
            name: file.filename.to_string(),
            size: file.size,
            md5: digest_hex(&Md5::digest(binary)).parse()?,
            sha256: file.sha256.clone(),
        };
        let mut tx = self.pool().begin().await?;
        PgBuildJobs.mark_started(&mut tx, lease).await?;
        assert_eq!(
            PgBuildJobs
                .commit_result(&mut tx, lease, &BuildOutcome::Succeeded, &[result])
                .await?,
            CommitStatus::Accepted
        );
        tx.commit().await?;
        let mut tx = self.pool().begin().await?;
        let import = PgBuildJobs
            .claim_imports(&mut tx, self.repo.shard_id(), 1)
            .await?
            .pop()
            .context("claim committed release test build for import")?;
        assert_eq!(import.job, lease.job);
        let files = std::slice::from_ref(&file);
        PgBinaries
            .replace_package_results(
                &mut tx,
                &import.target,
                &Producer::Package(producer),
                files,
                None,
            )
            .await?;
        PgBuildJobs
            .mark_imported_with_files(&mut tx, import.job, files)
            .await?;
        tx.commit().await?;
        self.assert_source_binary(repository, binary).await
    }

    async fn assert_source_binary(&self, repository: &str, expected: &[u8]) -> Result<()> {
        let bytes = real_builds::bytes(
            &self.router,
            Request::get(format!(
                "/build/Release/{repository}/x86_64/{BUILD_FLAVOR}/rpmlint.log"
            ))
            .header(header::AUTHORIZATION, format!("Bearer {ALICE}")),
        )
        .await?;
        assert_eq!(bytes.as_ref(), expected, "{repository} build artifact");
        Ok(())
    }

    async fn after_preview(
        &self,
        token: &Token,
        uri: &str,
        mutate: impl Future<Output = Result<()>>,
    ) -> Result<TestResponse> {
        let mut gate = self.pool().begin().await?;
        advisory::xact_lock(&mut gate, "source-meta", "Release").await?;
        let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *gate)
            .await?;
        timeout(DEADLINE, async {
            let mut request = pin!(self.invoke(token, uri));
            tokio::select! {
                response = request.as_mut() => {
                    anyhow::bail!("release returned before admission: {}", response.text());
                }
                result = async {
                    while !sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted
                                        AND $1 = ANY(pg_blocking_pids(pid)))",
                    )
                    .bind(gate_pid)
                    .fetch_one(&mut *gate)
                    .await?
                    {
                        // Inspect PostgreSQL's wait graph, not a timing-based sleep.
                    }
                    Ok::<(), sqlx::Error>(())
                } => result?,
            }
            mutate.await?;
            gate.commit().await?;
            Ok(request.await)
        })
        .await
        .context("reach the release's preflight/admission boundary")?
    }

    async fn audit(&self, token: &Token) -> Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT result FROM trigger_invocations WHERE token_id = $1 ORDER BY id",
        )
        .bind(token.id)
        .fetch_all(self.pool())
        .await?)
    }

    async fn change_generation(&self, target: &Target) -> Result<()> {
        let mut tx = self.pool().begin().await?;
        let before = PgBinaries.full_generation(&mut tx, target).await?;
        let after = PgBinaries
            .update_full_entries(&mut tx, target, &[], before)
            .await?;
        assert!(after > before);
        tx.commit().await?;
        Ok(())
    }

    async fn assert_no_release(&self) -> Result<()> {
        let mut conn = self.pool().acquire().await?;
        for (project, target) in [("Stable", &self.stable), ("Updates", &self.updates)] {
            let owner = PgProjects
                .get_by_name(&mut conn, &project.parse()?)
                .await?
                .with_context(|| format!("destination {project}"))?;
            assert!(
                PgPackages
                    .get_by_name(&mut conn, owner.id, &"released".parse()?)
                    .await?
                    .is_none(),
                "{project} got a partial source release"
            );
            assert!(
                PgBinaries
                    .list_package(
                        &mut conn,
                        target,
                        &Producer::Package(RELEASED_FLAVOR.parse()?),
                    )
                    .await?
                    .is_empty(),
                "{project} got a partial binary release"
            );
        }
        let (transfers, handoffs): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM artifact_transfers WHERE kind = 'release'),
                    (SELECT count(*) FROM events WHERE kind = 'repo.finished'
                     AND payload->>'project' IN ('Stable', 'Updates'))",
        )
        .fetch_one(&mut *conn)
        .await?;
        assert_eq!((transfers, handoffs), (0, 0), "unexpected durable release");
        Ok(())
    }

    async fn close(self) {
        drop((self.router, self.repo, self.leader));
        self.api.close().await;
    }
}

fn destination_meta(repository: &str, roles: &str) -> String {
    format!(
        "<project>{roles}<repository name=\"{repository}\"><arch>x86_64</arch></repository></project>"
    )
}

#[tokio::test]
async fn release_rejects_unmatched_selectors_and_missing_or_stale_builds() -> Result<()> {
    let fixture = Fixture::start().await?;
    let token = fixture.issue("").await;
    for (uri, status, code) in [
        (
            "/trigger?project=Release",
            StatusCode::BAD_REQUEST,
            "missing_parameter",
        ),
        (
            "/trigger/release?project=Release&package=missing",
            StatusCode::NOT_FOUND,
            "unknown_package",
        ),
        (
            "/trigger?project=Release&package=pkg&setrelease=17",
            StatusCode::BAD_REQUEST,
            "unsupported",
        ),
        (
            "/trigger/release?project=Release&package=pkg&repository=missing",
            StatusCode::NOT_FOUND,
            "no_release_target_found",
        ),
        (
            "/trigger?project=Release&package=pkg&repository=standard&targetproject=Stable&targetrepository=missing",
            StatusCode::NOT_FOUND,
            "no_release_target_found",
        ),
        (
            "/trigger/release?project=Release&package=pkg:missing&repository=standard",
            StatusCode::BAD_REQUEST,
            "unknown_release_flavor",
        ),
        (
            "/trigger?project=Release&package=pkg:&repository=standard",
            StatusCode::BAD_REQUEST,
            "unknown_release_flavor",
        ),
        (
            "/trigger?project=Release&package=pkg:debug&repository=standard&arch=aarch64",
            StatusCode::BAD_REQUEST,
            "release_arch_mismatch",
        ),
        (
            "/trigger/release?project=Release&package=pkg:debug&repository=standard&rev=2",
            StatusCode::NOT_FOUND,
            "unknown_revision",
        ),
        (
            "/trigger?project=Release&package=pkg:debug&repository=standard",
            StatusCode::CONFLICT,
            "release_source_not_built",
        ),
    ] {
        fixture.invoke(&token, uri).await.assert_error(status, code);
    }
    fixture.build("standard", BINARY_BYTES).await?;
    fixture
        .invoke(
            &token,
            "/trigger?project=Release&package=pkg:debug&repository=alternate",
        )
        .await
        .assert_error(StatusCode::CONFLICT, "release_source_not_built");
    fixture
        .admin(
            Method::PUT,
            "/source/Release/base/payload",
            "new linked source without a corresponding build\n",
        )
        .await
        .assert_status(StatusCode::OK);
    fixture
        .invoke(
            &token,
            "/trigger/release?project=Release&package=pkg:debug&repository=standard",
        )
        .await
        .assert_error(StatusCode::CONFLICT, "release_source_not_built");
    assert!(fixture.audit(&token).await?.is_empty());
    fixture.assert_no_release().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn release_checks_every_destination_and_rechecks_revocation_at_admission() -> Result<()> {
    const LINKED_META: &str = "/source/Release/base/_meta";
    const LINKED_FILE: &str = "/source/Release/base/payload";
    const LIMIT: &str = "/source/Updates/_attribute/OBS:LimitReleaseSourceProject";

    let fixture = Fixture::start().await?;
    fixture.build("standard", BINARY_BYTES).await?;
    let token = fixture.issue("&project=Release&package=pkg").await;

    fixture
        .admin(
            Method::PUT,
            LINKED_META,
            "<package><sourceaccess><disable/></sourceaccess></package>",
        )
        .await
        .assert_ok();
    let protected = fixture.admin(Method::GET, LINKED_META, "").await;
    protected.assert_status(StatusCode::OK);
    fixture
        .invoke(&token, RELEASE_ALL)
        .await
        .assert_error(StatusCode::FORBIDDEN, "source_access_no_permission");
    fixture.assert_no_release().await?;
    let after = fixture.admin(Method::GET, LINKED_META, "").await;
    after.assert_status(StatusCode::OK);
    assert_eq!(
        after.body, protected.body,
        "release changed source protection"
    );
    let source = fixture.admin(Method::GET, LINKED_FILE, "").await;
    source.assert_status(StatusCode::OK);
    assert_eq!(source.text(), SOURCE_BYTES);
    fixture
        .admin(Method::PUT, LINKED_META, "<package/>")
        .await
        .assert_ok();

    fixture.updates_roles("").await;
    fixture
        .invoke(&token, RELEASE_ALL)
        .await
        .assert_error(StatusCode::FORBIDDEN, "permission_denied");
    fixture.assert_no_release().await?;
    fixture.updates_roles(MAINTAINER).await;

    fixture
        .admin(Method::POST, "/source/Updates?cmd=lock&comment=release", "")
        .await
        .assert_ok();
    fixture
        .invoke(&token, RELEASE_ALL)
        .await
        .assert_error(StatusCode::FORBIDDEN, "locked");
    fixture.assert_no_release().await?;
    fixture
        .admin(
            Method::POST,
            "/source/Updates?cmd=unlock&comment=release",
            "",
        )
        .await
        .assert_ok();

    for (uri, body) in [
        ("/attribute/OBS/_meta", r#"<namespace name="OBS"/>"#),
        (
            "/attribute/OBS/LimitReleaseSourceProject/_meta",
            r#"<definition namespace="OBS" name="LimitReleaseSourceProject"/>"#,
        ),
    ] {
        fixture.admin(Method::PUT, uri, body).await.assert_ok();
    }
    fixture
        .admin(
            Method::POST,
            LIMIT,
            r#"<attributes><attribute namespace="OBS" name="LimitReleaseSourceProject"><value>Other</value></attribute></attributes>"#,
        )
        .await
        .assert_ok();
    fixture
        .invoke(&token, RELEASE_ALL)
        .await
        .assert_error(StatusCode::FORBIDDEN, "release_source_project_not_allowed");
    fixture.assert_no_release().await?;
    fixture.admin(Method::DELETE, LIMIT, "").await.assert_ok();

    fixture
        .after_preview(&token, RELEASE_ALL, async {
            fixture.updates_roles("").await;
            Ok(())
        })
        .await?
        .assert_error(StatusCode::FORBIDDEN, "permission_denied");
    fixture.assert_no_release().await?;
    fixture.updates_roles(MAINTAINER).await;

    fixture
        .after_preview(&token, RELEASE_ALL, async {
            SourceApi::call_on(
                &fixture.router,
                Method::DELETE,
                &format!("{ALICE_TOKENS}/{}", token.id),
                Some(ALICE),
                "",
            )
            .await
            .assert_ok();
            Ok(())
        })
        .await?
        .assert_error(StatusCode::FORBIDDEN, "invalid_token");
    assert!(fixture.audit(&token).await?.is_empty());
    fixture.assert_no_release().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn release_selects_the_requested_repository_and_fences_a_changed_generation() -> Result<()> {
    let fixture = Fixture::start().await?;
    fixture.build("standard", BINARY_BYTES).await?;
    let token = fixture.issue("&project=Release&package=pkg").await;
    fixture.updates_roles("").await;

    // Only this source repository was built, and only this destination is
    // writable. Reaching dispatch proves both selectors narrowed preflight.
    fixture
        .after_preview(
            &token,
            RELEASE_STABLE,
            fixture.change_generation(&fixture.stable),
        )
        .await?
        .assert_error(StatusCode::CONFLICT, "release_stale");
    fixture.assert_no_release().await?;

    fixture.updates_roles(MAINTAINER).await;
    fixture
        .after_preview(
            &token,
            RELEASE_ALL,
            fixture.change_generation(&fixture.updates),
        )
        .await?
        .assert_error(StatusCode::CONFLICT, "release_stale");
    assert_eq!(fixture.audit(&token).await?, ["failed", "failed"]);
    fixture.assert_no_release().await?;
    fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn release_fences_swapped_source_destinations_at_admission() -> Result<()> {
    const ALTERNATE_BINARY_BYTES: &[u8] = b"alternate build artifact\n";
    const RELEASE_BOTH: &str = "/trigger/release?package=pkg:debug";

    let fixture = Fixture::start().await?;
    let stable: Prp = "Stable/output".parse()?;
    let updates: Prp = "Updates/updates".parse()?;
    let mut tx = fixture.pool().begin().await?;
    Fixture::set_release_targets(&mut tx, vec![stable.clone()], vec![updates.clone()]).await?;
    tx.commit().await?;
    for (repository, binary) in [
        ("standard", BINARY_BYTES),
        ("alternate", ALTERNATE_BINARY_BYTES),
    ] {
        fixture.build(repository, binary).await?;
    }
    let token = fixture.issue("&project=Release&package=pkg").await;
    fixture
        .after_preview(&token, RELEASE_BOTH, async {
            // Only the edges change: both source and destination sets stay the same.
            // Use the metadata repository directly because the gate holds the API lock.
            let mut tx = fixture.pool().begin().await?;
            Fixture::set_release_targets(&mut tx, vec![updates], vec![stable]).await?;
            tx.commit().await?;
            Ok(())
        })
        .await?
        .assert_error(StatusCode::CONFLICT, "release_stale");
    assert!(
        fixture.audit(&token).await?.is_empty(),
        "a stale release was admitted"
    );
    fixture.assert_no_release().await?;
    fixture
        .assert_source_binary("standard", BINARY_BYTES)
        .await?;
    fixture
        .assert_source_binary("alternate", ALTERNATE_BINARY_BYTES)
        .await?;
    fixture.close().await;
    Ok(())
}
