#![cfg(feature = "testing")]

use std::collections::BTreeMap;
use std::time::Duration;

use obsr_db::build::Target;
use obsr_db::build::jobs::{BuildJobState, CancelMode, JobAttempt};
use obsr_db::build::scheduling::{
    SourceUpdateState, database_time, list_scheduled_for_scoring, list_scheduling_targets,
    list_target_jobs, load_package_publication_flags, load_project_build_inputs, recent_builds,
};
use obsr_db::source::meta::{FlagSpec, RepositoryPathKind};
use obsr_db::source::projects::LinkRevisionMode;
use obsr_db::testing::TestDb;
use obsr_db::yocto::projects::install_role;
use obsr_model::types::{
    Arch, Attempt, BlockMode, BuildOutcome, FlagKind, FlagState, JobId, LinkedBuildMode,
    PackageName, ProjectKind, RebuildMode, RepoName, Rev, VRev,
};
use obsr_model::yocto::YoctoRole;
use sqlx::{Connection, PgConnection};
use time::OffsetDateTime;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, Lines};
use tokio::time::timeout;

const SOURCE: &str = "0123456789abcdef0123456789abcdef";
const OLD_SOURCE: &str = "fedcba9876543210fedcba9876543210";
const EMPTY_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
const PUBLICATION_LOG_BEGIN: &str = "SELECT 'obsr275 publication begin'";
const PUBLICATION_LOG_END: &str = "SELECT 'obsr275 publication end'";
const PUBLICATION_LOG_TIMEOUT: Duration = Duration::from_secs(10);

struct Fixture {
    project: i64,
    archived: i64,
    src_shard: i64,
    repo_shard: i64,
    standard: i64,
    ports: i64,
    host: i64,
    archived_repo: i64,
}

#[tokio::test]
async fn database_time_reads_the_wall_clock_inside_a_transaction() {
    let db = TestDb::start().await;
    let mut tx = db.db().pool().begin().await.expect("begin transaction");
    let before: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .expect("read lower bound");
    let now = database_time(&mut tx).await.expect("read scheduler time");
    let after: OffsetDateTime = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut *tx)
        .await
        .expect("read upper bound");
    assert!(
        (before..=after).contains(&now),
        "{now} outside {before}..={after}"
    );
    tx.rollback().await.expect("close transaction");
    db.close().await;
}

#[tokio::test]
async fn bulk_reads_preserve_scheduler_inputs_and_filter_each_scope() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut conn = pool.acquire().await.expect("acquire fixture connection");
    let fixture = seed_targets(&mut conn).await;
    let packages = seed_project_inputs(&mut conn, &fixture).await;
    let jobs = seed_jobs(&mut conn, &fixture).await;
    seed_history(&mut conn).await;
    drop(conn);

    let mut tx = pool.begin().await.expect("begin scheduler snapshot");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await
        .expect("configure a consistent read snapshot");
    let arch = Arch::try_from("x86_64").expect("valid target architecture");
    check_targets(&mut tx, &fixture, &arch).await;
    check_project_inputs(&mut tx, &fixture, &packages).await;
    check_jobs(&mut tx, &fixture, &arch, &jobs).await;
    check_history(&mut tx, &arch).await;
    tx.rollback().await.expect("close read snapshot");
    db.close().await;
}

#[tokio::test]
async fn scheduling_targets_read_yocto_roles_from_the_callers_snapshot() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut conn = pool.acquire().await.expect("acquire fixture connection");
    let fixture = seed_targets(&mut conn).await;
    drop(conn);
    let arch = Arch::try_from("x86_64").expect("valid target architecture");
    let mut reader = pool.begin().await.expect("begin scheduler snapshot");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *reader)
        .await
        .expect("configure a consistent read snapshot");
    let original = list_scheduling_targets(&mut reader, &arch)
        .await
        .expect("read role-free targets");
    assert_eq!(original.len(), 2);
    assert!(original.iter().all(|target| target.yocto_role.is_none()));

    let mut writer = pool.begin().await.expect("begin role installation");
    install_role(&mut writer, fixture.project, YoctoRole::Composition)
        .await
        .expect("install composition role");
    writer.commit().await.expect("commit role installation");

    assert_eq!(
        list_scheduling_targets(&mut reader, &arch)
            .await
            .expect("read pinned scheduling targets"),
        original
    );
    reader.rollback().await.expect("close scheduler snapshot");

    let mut conn = pool.acquire().await.expect("acquire fresh reader");
    let targets = list_scheduling_targets(&mut conn, &arch)
        .await
        .expect("read current scheduling targets");
    let mut expected = original;
    for target in &mut expected {
        target.yocto_role = Some(YoctoRole::Composition);
    }
    assert_eq!(targets, expected);
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn package_source_updates_require_a_stale_registration_in_an_active_or_failed_state() {
    let db = TestDb::start().await;
    let mut conn = db.db().pool().acquire().await.expect("acquire connection");
    let fixture = seed_targets(&mut conn).await;
    sqlx::query(
        "WITH specs AS (
             SELECT state, stale, state || CASE WHEN stale THEN '-stale' ELSE '-fresh' END AS name
             FROM (VALUES ('pending'), ('running'), ('idle'), ('failed')) states(state)
             CROSS JOIN (VALUES (true), (false)) freshness(stale)
         ), new_packages AS (
             INSERT INTO packages (project_id, name)
             SELECT $1::bigint, name FROM specs
             UNION ALL SELECT $1, 'no-source'
             RETURNING id, name
         )
         INSERT INTO scm_sources (
             project_id, package_id, url, repository_url, fixed_ref, state, stale, run_at,
             attempt, lease_owner, lease_expires_at, checked_at, last_error_code, last_error_detail
         )
         SELECT $1, package.id, 'https://git.example/repo', 'https://git.example/repo',
                false, specs.state, specs.stale,
                CASE WHEN specs.state = 'pending' THEN now() END,
                CASE WHEN specs.state = 'running' THEN 1 ELSE 0 END,
                CASE WHEN specs.state = 'running' THEN 'worker' END,
                CASE WHEN specs.state = 'running' THEN now() + interval '1 hour' END,
                CASE WHEN specs.state IN ('failed', 'idle') THEN now() END,
                CASE WHEN specs.state = 'failed' THEN 'fetch_failed' END,
                CASE WHEN specs.state = 'failed' THEN 'fetch failed' END
         FROM new_packages package JOIN specs USING (name)",
    )
    .bind(fixture.project)
    .execute(&mut *conn)
    .await
    .expect("seed each SCM state and freshness combination");

    let inputs = load_project_build_inputs(&mut conn, fixture.project)
        .await
        .expect("load scheduler inputs")
        .expect("live project");
    assert!(
        !inputs.project_scmsync,
        "package registrations don't configure project-level scmsync"
    );
    let updates: BTreeMap<_, _> = inputs
        .packages
        .iter()
        .map(|input| (input.package.as_str(), input.source_update))
        .collect();
    use SourceUpdateState::{Failed, Pending};
    assert_eq!(
        updates,
        BTreeMap::from([
            ("pending-stale", Some(Pending)),
            ("pending-fresh", None),
            ("running-stale", Some(Pending)),
            ("running-fresh", None),
            ("idle-stale", None),
            ("idle-fresh", None),
            ("failed-stale", Some(Failed)),
            ("failed-fresh", None),
            ("no-source", None),
        ])
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn scm_update_inputs_use_the_callers_repeatable_read_snapshot() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut writer = pool.acquire().await.expect("acquire fixture connection");
    let fixture = seed_targets(&mut writer).await;
    let packages = seed_project_inputs(&mut writer, &fixture).await;
    let package_id = fixture_id(&packages, "linked");
    sqlx::query(
        "INSERT INTO scm_sources (project_id, package_id, url, repository_url, fixed_ref)
         VALUES ($1, $2, 'https://git.example/package', 'https://git.example/package', false)",
    )
    .bind(fixture.project)
    .bind(package_id)
    .execute(&mut *writer)
    .await
    .expect("register a package source");

    let mut snapshot = pool.begin().await.expect("begin scheduler snapshot");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *snapshot)
        .await
        .expect("configure a consistent read snapshot");
    let before = load_project_build_inputs(&mut snapshot, fixture.project)
        .await
        .expect("load scheduler inputs before the update")
        .expect("live project");
    assert!(!before.project_scmsync);
    let linked = before
        .packages
        .iter()
        .find(|input| input.package_id == package_id)
        .expect("linked package");
    assert_eq!(linked.source_update, Some(SourceUpdateState::Pending));
    let revision = linked.revision.as_ref().expect("package has a revision");

    let mut update = writer.begin().await.expect("begin concurrent update");
    sqlx::query(
        "UPDATE scm_sources SET state = 'idle', stale = false, run_at = NULL, checked_at = now()
         WHERE project_id = $1 AND package_id = $2",
    )
    .bind(fixture.project)
    .bind(package_id)
    .execute(&mut *update)
    .await
    .expect("finish package source update");
    sqlx::query(
        "INSERT INTO scm_sources (project_id, url, repository_url, fixed_ref)
         VALUES ($1, 'https://git.example/project', 'https://git.example/project', false)",
    )
    .bind(fixture.project)
    .execute(&mut *update)
    .await
    .expect("register a project source");
    update.commit().await.expect("commit concurrent update");

    let unchanged = load_project_build_inputs(&mut snapshot, fixture.project)
        .await
        .expect("load scheduler inputs within the established snapshot")
        .expect("live project");
    assert_eq!(unchanged, before);
    snapshot.rollback().await.expect("close the read snapshot");

    let after = load_project_build_inputs(&mut writer, fixture.project)
        .await
        .expect("load scheduler inputs after the update")
        .expect("live project");
    assert!(after.project_scmsync);
    assert!(
        after
            .packages
            .iter()
            .all(|input| input.source_update.is_none()),
        "the project registration doesn't set any package's update state"
    );
    let linked = after
        .packages
        .iter()
        .find(|input| input.package_id == package_id)
        .expect("linked package");
    assert_eq!(linked.revision.as_ref(), Some(revision));
    drop(writer);
    db.close().await;
}

#[tokio::test]
async fn package_publication_flags_filter_and_read_the_callers_transaction() {
    let db = TestDb::start().await;
    let pool = db.db().pool();
    let mut conn = pool.acquire().await.expect("acquire fixture connection");
    let fixture = seed_targets(&mut conn).await;

    assert_eq!(
        load_package_publication_flags(&mut conn, -1)
            .await
            .expect("look up missing project"),
        None,
        "a missing project is not an empty live project"
    );
    assert!(
        publication_flags(&mut conn, fixture.project)
            .await
            .is_empty(),
        "a live project with no packages has no package rules"
    );

    sqlx::query(
        "WITH irrelevant AS (
             INSERT INTO packages (project_id, name) VALUES ($1, 'irrelevant') RETURNING id
         )
         INSERT INTO flags (project_id, package_id, kind, state, position)
         SELECT $1, id, 'build', 'enable', 0 FROM irrelevant
         UNION ALL
         SELECT $1, NULL, kind, 'disable', position
         FROM (VALUES ('publish', 0), ('sourceaccess', 1)) AS project_rules(kind, position)",
    )
    .bind(fixture.project)
    .execute(&mut *conn)
    .await
    .expect("seed irrelevant package rules and project-level publication rules");
    assert!(
        publication_flags(&mut conn, fixture.project)
            .await
            .is_empty(),
        "irrelevant package rules and project rules do not match"
    );

    sqlx::query(
        "WITH other AS (
             INSERT INTO projects (name, src_shard_id, repo_shard_id)
             VALUES ('Other', $3, $4) RETURNING id
         ), pkgs AS (
             INSERT INTO packages (project_id, name, deleted_at)
             VALUES ($1, 'shared', NULL), ($1, 'flagless', NULL), ($1, 'retired', $5),
                    ($2, 'shared', NULL), ((SELECT id FROM other), 'shared', NULL)
             RETURNING id, project_id, name
         )
         INSERT INTO flags (project_id, package_id, kind, state, repository, arch, position)
         SELECT p.project_id, p.id, rule.kind, rule.state, rule.repository, rule.arch, rule.position
         FROM pkgs p JOIN (
             VALUES ('shared', 'publish', 'enable', NULL, NULL, 0),
                    ('shared', 'build', 'disable', 'standard', NULL, 10),
                    ('shared', 'sourceaccess', 'disable', NULL, 'x86_64', 20),
                    ('shared', 'access', 'enable', NULL, NULL, 40),
                    ('shared', 'publish', 'disable', 'standard', 'aarch64', 60),
                    ('shared', 'sourceaccess', 'enable', 'ports', NULL, 80),
                    ('retired', 'publish', 'enable', NULL, NULL, 0)
         ) AS rule(package, kind, state, repository, arch, position) ON rule.package = p.name
         WHERE p.project_id = $1
         UNION ALL
         SELECT project_id, id, 'publish', 'disable', NULL, NULL, 0 FROM pkgs WHERE project_id <> $1
         ORDER BY position DESC",
    )
    .bind(fixture.project)
    .bind(fixture.archived)
    .bind(fixture.src_shard)
    .bind(fixture.repo_shard)
    .bind(stamp(0))
    .execute(&mut *conn)
    .await
    .expect("seed publication rules in descending position across projects");
    assert_eq!(
        load_package_publication_flags(&mut conn, fixture.archived)
            .await
            .expect("look up deleted project"),
        None,
        "a deleted project is absent even with live packages and matching rules"
    );

    let expected = |first_state| {
        BTreeMap::from([(
            PackageName::try_from("shared").expect("valid fixture package"),
            vec![
                FlagSpec {
                    kind: FlagKind::Publish,
                    state: first_state,
                    repository: None,
                    arch: None,
                },
                FlagSpec {
                    kind: FlagKind::SourceAccess,
                    state: FlagState::Disable,
                    repository: None,
                    arch: Some(Arch::try_from("x86_64").expect("valid architecture")),
                },
                FlagSpec {
                    kind: FlagKind::Publish,
                    state: FlagState::Disable,
                    repository: Some(RepoName::try_from("standard").expect("valid repository")),
                    arch: Some(Arch::try_from("aarch64").expect("valid architecture")),
                },
                FlagSpec {
                    kind: FlagKind::SourceAccess,
                    state: FlagState::Enable,
                    repository: Some(RepoName::try_from("ports").expect("valid repository")),
                    arch: None,
                },
            ],
        )])
    };
    let committed = expected(FlagState::Enable);
    assert_eq!(
        publication_flags(&mut conn, fixture.project).await,
        committed,
        "only the requested project's live matching package rules, ordered by position"
    );

    let mut other = pool.acquire().await.expect("acquire independent session");
    let mut tx = conn.begin().await.expect("begin caller transaction");
    sqlx::query(
        "UPDATE flags SET state = 'disable'
         WHERE package_id = (SELECT id FROM packages WHERE project_id = $1 AND name = 'shared')
           AND kind = 'publish' AND position = 0",
    )
    .bind(fixture.project)
    .execute(&mut *tx)
    .await
    .expect("update a publication rule without committing");
    assert_eq!(
        publication_flags(&mut tx, fixture.project).await,
        expected(FlagState::Disable),
        "the caller's transaction sees its rule update"
    );
    assert_eq!(
        publication_flags(&mut other, fixture.project).await,
        committed,
        "an independent session sees only the committed rules"
    );
    tx.rollback()
        .await
        .expect("roll back publication rule update");
    assert_eq!(
        publication_flags(&mut conn, fixture.project).await,
        committed,
        "the original session sees the old rules again after rollback"
    );
    drop(other);
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn package_publication_flags_use_one_statement_at_each_scale() {
    // The external server's role and logs aren't controlled by the fixture.
    if std::env::var_os("OBSR_TEST_DATABASE_URL").is_some() {
        return;
    }
    let db = TestDb::start().await;
    let mut stderr = db
        .follow_docker_stderr()
        .expect("Docker stderr reader")
        .lines();
    let mut tx = db
        .db()
        .pool()
        .begin()
        .await
        .expect("begin measured transaction");
    let fixture = seed_targets(&mut tx).await;
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx)
        .await
        .expect("read measured transaction's backend PID");
    sqlx::query("SET LOCAL log_statement = 'all'")
        .execute(&mut *tx)
        .await
        .expect("log all statements in the measured transaction");
    let expected = [
        FlagSpec {
            kind: FlagKind::Publish,
            state: FlagState::Enable,
            repository: Some(RepoName::try_from("standard").expect("valid repository")),
            arch: None,
        },
        FlagSpec {
            kind: FlagKind::SourceAccess,
            state: FlagState::Disable,
            repository: None,
            arch: Some(Arch::try_from("aarch64").expect("valid architecture")),
        },
    ];
    let mut next_package = 1;
    for package_count in [1_i32, 1_000] {
        sqlx::query(
            "WITH pkgs AS (
                 INSERT INTO packages (project_id, name)
                 SELECT $1, 'package-' || number
                 FROM generate_series($2::integer, $3::integer) AS series(number)
                 RETURNING id
             )
             INSERT INTO flags (project_id, package_id, kind, state, repository, arch, position)
             SELECT $1, id, kind, state, repository, arch, position
             FROM pkgs CROSS JOIN (
                 VALUES ('sourceaccess', 'disable', NULL, 'aarch64', 1),
                        ('publish', 'enable', 'standard', NULL, 0)
             ) AS rules(kind, state, repository, arch, position)",
        )
        .bind(fixture.project)
        .bind(next_package)
        .bind(package_count)
        .execute(&mut *tx)
        .await
        .expect("seed the publication workload in one insert");
        next_package = package_count + 1;

        sqlx::query(PUBLICATION_LOG_BEGIN)
            .execute(&mut *tx)
            .await
            .expect("write the begin marker");
        let flags = publication_flags(&mut tx, fixture.project).await;
        sqlx::query(PUBLICATION_LOG_END)
            .execute(&mut *tx)
            .await
            .expect("write the end marker");
        let statements = publication_statement_logs(&mut stderr, pid).await;
        println!(
            "publication flags for {package_count} fixture packages: {} returned, {} statements",
            flags.len(),
            statements.len()
        );
        assert_eq!(
            statements.len(),
            1,
            "statements for {package_count} packages: {statements:?}"
        );
        assert_eq!(
            flags.len(),
            usize::try_from(package_count).expect("nonnegative fixture size")
        );
        for number in 1..=package_count {
            let name = format!("package-{number}");
            assert_eq!(
                flags.get(name.as_str()).map(Vec::as_slice),
                Some(expected.as_slice()),
                "ordered publication rules for {name}"
            );
        }
    }
    tx.rollback().await.expect("close measured transaction");
    db.close().await;
}

async fn publication_flags(
    conn: &mut PgConnection,
    project: i64,
) -> BTreeMap<PackageName, Vec<FlagSpec>> {
    load_package_publication_flags(conn, project)
        .await
        .expect("load package publication flags")
        .expect("project is live")
}

async fn publication_statement_logs(
    stderr: &mut Lines<impl AsyncBufRead + Unpin>,
    pid: i32,
) -> Vec<String> {
    let backend = format!(" [{pid}]");
    timeout(PUBLICATION_LOG_TIMEOUT, async {
        let mut between_markers = false;
        let mut statements = Vec::new();
        while let Some(line) = stderr.next_line().await.expect("read Docker stderr") {
            // The standard PostgreSQL stderr prefix ends in the backend PID.
            let Some((prefix, log)) = line.split_once(" LOG:") else {
                continue;
            };
            if !prefix.ends_with(backend.as_str()) {
                continue;
            }
            let Some((entry, statement)) = log.trim_start().split_once(": ") else {
                continue;
            };
            if entry != "statement" && !entry.starts_with("execute ") {
                continue;
            }
            match statement {
                PUBLICATION_LOG_BEGIN => between_markers = true,
                PUBLICATION_LOG_END if between_markers => return statements,
                _ if between_markers => statements.push(line),
                _ => {}
            }
        }
        panic!("Docker stderr ended before the publication end marker for PID {pid}");
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for the publication end marker for PID {pid}"))
}

async fn check_targets(conn: &mut PgConnection, fixture: &Fixture, arch: &Arch) {
    let targets = list_scheduling_targets(conn, arch)
        .await
        .expect("list x86_64 targets");
    assert_eq!(
        targets.len(),
        2,
        "only live repositories configured for x86_64"
    );
    let standard = targets
        .iter()
        .find(|entry| entry.target.repository_id == fixture.standard)
        .expect("standard target");
    assert_eq!(&standard.target.arch, arch);
    assert_eq!(standard.project_id, fixture.project);
    assert_eq!(standard.project.as_str(), "Build");
    assert_eq!(standard.project_kind, ProjectKind::Maintenance);
    assert_eq!(standard.repo_shard_id, fixture.repo_shard);
    assert_eq!(standard.repository.as_str(), "standard");
    assert_eq!(standard.rebuild, Some(RebuildMode::Direct));
    assert_eq!(standard.block, Some(BlockMode::Never));
    assert_eq!(
        standard.linked_build,
        Some(LinkedBuildMode::AllDirectOrLocalDep)
    );
    assert_eq!(
        standard
            .architectures
            .iter()
            .map(Arch::as_str)
            .collect::<Vec<_>>(),
        ["x86_64", "aarch64"],
        "retain every configured architecture in declaration order"
    );
    let paths: Vec<_> = standard
        .paths
        .iter()
        .map(|path| {
            (
                path.kind,
                path.repository_id,
                path.target.project().as_str(),
                path.target.repository().as_str(),
            )
        })
        .collect();
    assert_eq!(
        paths,
        [
            (RepositoryPathKind::Path, fixture.ports, "Build", "ports"),
            (
                RepositoryPathKind::Path,
                fixture.archived_repo,
                "Archived",
                "base"
            ),
            (
                RepositoryPathKind::HostSystem,
                fixture.host,
                "Build",
                "host"
            ),
        ],
        "keep ordered paths even when an endpoint is not an active target"
    );

    let host = targets
        .iter()
        .find(|entry| entry.target.repository_id == fixture.host)
        .expect("host target");
    assert_eq!(&host.target.arch, arch);
    assert_eq!(host.repository.as_str(), "host");
    assert_eq!(host.rebuild, None);
    assert_eq!(host.block, None);
    assert_eq!(host.linked_build, None);
    assert!(host.paths.is_empty());
    assert_eq!(host.architectures.as_slice(), std::slice::from_ref(arch));
}

async fn check_project_inputs(
    conn: &mut PgConnection,
    fixture: &Fixture,
    packages: &[(i64, String)],
) {
    let inputs = load_project_build_inputs(conn, fixture.project)
        .await
        .expect("load scheduler inputs")
        .expect("live project");
    assert_eq!(inputs.project_id, fixture.project);
    assert_eq!(inputs.project.as_str(), "Build");
    assert_eq!(inputs.project_kind, ProjectKind::Maintenance);
    assert_eq!(inputs.src_shard_id, fixture.src_shard);
    let links: Vec<_> = inputs
        .links
        .iter()
        .map(|link| (link.project_id, link.project.as_str(), link.vrevmode))
        .collect();
    assert_eq!(
        links,
        [
            (fixture.project, "Build", LinkRevisionMode::Unextend),
            (fixture.archived, "Archived", LinkRevisionMode::Extend),
        ],
        "preserve link order, identity, and revision modes"
    );
    let config = inputs.prjconf.expect("latest project config revision");
    assert_eq!(config.project_id, fixture.project);
    assert_eq!(config.rev, Rev::new(2));
    assert_eq!(
        config.content, "",
        "an empty latest config records deletion"
    );
    assert_eq!(config.md5.as_str(), EMPTY_MD5);
    assert_eq!(config.time, stamp(2));
    assert_eq!(config.user_login.as_str(), "cleaner");
    assert_eq!(config.comment.as_deref(), Some("drop local configuration"));
    assert_eq!(config.request_id, Some(42));

    let repo = RepoName::try_from("standard").expect("valid repository name");
    let arm = Arch::try_from("aarch64").expect("valid architecture");
    assert_eq!(
        inputs.flags,
        [
            FlagSpec {
                kind: FlagKind::Build,
                state: FlagState::Disable,
                repository: None,
                arch: None,
            },
            FlagSpec {
                kind: FlagKind::Publish,
                state: FlagState::Enable,
                repository: Some(repo.clone()),
                arch: None,
            },
            FlagSpec {
                kind: FlagKind::Lock,
                state: FlagState::Disable,
                repository: None,
                arch: Some(arm.clone()),
            },
        ],
        "return only project-scoped scheduling flags in position order"
    );

    assert_eq!(inputs.packages.len(), 3, "exclude the deleted package");
    let linked = inputs
        .packages
        .iter()
        .find(|package| package.package.as_str() == "linked")
        .expect("linked package");
    assert_eq!(linked.package_id, fixture_id(packages, "linked"));
    let revision = linked.revision.as_ref().expect("latest source revision");
    assert_eq!(revision.rev, Rev::new(2));
    assert_eq!(revision.srcmd5.as_str(), SOURCE);
    assert_eq!(revision.vrev.as_ref().map(VRev::as_str), Some("3.1"));
    assert_eq!(revision.version.as_deref(), Some("2.0"));
    assert_eq!(revision.time, stamp(2));
    assert!(revision.has_link, "latest source tree contains _link");
    assert_eq!(
        linked.flags,
        [
            FlagSpec {
                kind: FlagKind::UseForBuild,
                state: FlagState::Enable,
                repository: None,
                arch: Some(arm),
            },
            FlagSpec {
                kind: FlagKind::Debuginfo,
                state: FlagState::Disable,
                repository: Some(repo),
                arch: None,
            },
        ],
        "return only this package's scheduling flags in position order"
    );

    let plain = inputs
        .packages
        .iter()
        .find(|package| package.package.as_str() == "plain")
        .expect("plain package");
    assert_eq!(plain.package_id, fixture_id(packages, "plain"));
    assert!(plain.flags.is_empty());
    let revision = plain.revision.as_ref().expect("plain source revision");
    assert_eq!(revision.srcmd5.as_str(), SOURCE);
    assert!(
        !revision.has_link,
        "a pseudo-only /LINK tree is not a raw _link, even with a shared srcmd5"
    );

    let empty = inputs
        .packages
        .iter()
        .find(|package| package.package.as_str() == "empty")
        .expect("package without revisions");
    assert_eq!(empty.package_id, fixture_id(packages, "empty"));
    assert!(empty.revision.is_none());
    assert!(empty.flags.is_empty());

    assert!(
        load_project_build_inputs(conn, fixture.archived)
            .await
            .expect("look up archived project")
            .is_none()
    );
}

async fn check_jobs(
    conn: &mut PgConnection,
    fixture: &Fixture,
    arch: &Arch,
    jobs: &[(i64, String)],
) {
    let target = Target {
        repository_id: fixture.standard,
        arch: arch.clone(),
    };
    let target_jobs = list_target_jobs(conn, &target)
        .await
        .expect("list target jobs");
    use BuildJobState::{Building, Dispatched, Finished, Scheduled, Signing};
    let expected = [
        ("pkg:flavor", Scheduled, 0, None, None, None),
        (
            "assigned",
            Dispatched,
            1,
            None,
            Some("dispatch-worker"),
            None,
        ),
        (
            "running",
            Building,
            2,
            Some(CancelMode::Kill),
            Some("build-worker"),
            None,
        ),
        (
            "signed",
            Signing,
            3,
            None,
            Some("sign-worker"),
            Some(BuildOutcome::Succeeded),
        ),
        (
            "complete",
            Finished,
            4,
            None,
            None,
            Some(BuildOutcome::Unchanged),
        ),
    ];
    assert_eq!(
        target_jobs.len(),
        expected.len(),
        "exclude done, failed, and cancelled jobs, other repositories, and other architectures"
    );
    for (name, state, attempt, cancel_mode, worker_id, result) in expected {
        let job = target_jobs
            .iter()
            .find(|job| job.package_name.as_str() == name)
            .unwrap_or_else(|| panic!("missing live job {name}"));
        assert_eq!(
            job.job,
            JobAttempt {
                id: JobId::new(fixture_id(jobs, name)),
                attempt: Attempt::new(attempt),
            },
            "{name}"
        );
        assert_eq!(job.state, state, "{name}");
        assert_eq!(job.srcmd5.as_str(), SOURCE, "{name}");
        assert_eq!(job.job_name, format!("{name}.job"));
        assert_eq!(job.cancel_mode, cancel_mode, "{name}");
        assert_eq!(job.worker_id.as_deref(), worker_id, "{name}");
        assert_eq!(job.ready_at, stamp(attempt.into()), "{name}");
        assert_eq!(job.result, result, "{name}");
    }

    let scoring = list_scheduled_for_scoring(conn, arch)
        .await
        .expect("list scoring candidates");
    let expected = [
        (
            "pkg:flavor",
            fixture.standard,
            0,
            Some("source changed"),
            2.5,
        ),
        ("other-repository", fixture.host, 1, None, -0.5),
    ];
    assert_eq!(
        scoring.len(),
        expected.len(),
        "include scheduled jobs from every repository but only the requested architecture"
    );
    for (name, repository_id, ready_offset, reason, score) in expected {
        let id = JobId::new(fixture_id(jobs, name));
        let candidate = scoring
            .iter()
            .find(|job| job.id == id)
            .unwrap_or_else(|| panic!("missing scoring candidate {name}"));
        assert_eq!(candidate.repository_id, repository_id, "{name}");
        assert_eq!(candidate.project_id, fixture.project, "{name}");
        assert_eq!(candidate.ready_at, stamp(ready_offset), "{name}");
        assert_eq!(candidate.reason.as_deref(), reason, "{name}");
        assert_eq!(candidate.dispatch_score, score, "{name}");
    }
}

async fn check_history(conn: &mut PgConnection, arch: &Arch) {
    let mut history = recent_builds(conn, arch, stamp(0))
        .await
        .expect("read recent build history");
    history.sort_unstable_by_key(|entry| entry.finished_at);
    let rows: Vec<_> = history
        .iter()
        .map(|entry| {
            (
                entry.prp.project().as_str(),
                entry.prp.repository().as_str(),
                entry.started_at,
                entry.finished_at,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("Build", "standard", Some(stamp(-5)), stamp(0)),
            ("Historical", "removed", None, stamp(1)),
        ],
        "include the exact lower boundary and unstarted builds; exclude older rows and other arches"
    );
}

fn stamp(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_700_000_000 + seconds).expect("valid fixture timestamp")
}

fn fixture_id(rows: &[(i64, String)], name: &str) -> i64 {
    rows.iter()
        .find_map(|(id, key)| (key == name).then_some(*id))
        .unwrap_or_else(|| panic!("fixture does not contain {name}"))
}

async fn seed_targets(conn: &mut PgConnection) -> Fixture {
    let (project, archived, src_shard, repo_shard, standard, ports, host, archived_repo) =
        sqlx::query_as(
            "WITH shards AS (
                 INSERT INTO storage_shards (kind, name, internal_url, external_url)
                 VALUES ('src', 'main', 'https://src.example', 'https://src.example'),
                        ('repo', 'main', 'https://repo.example', 'https://repo.example')
                 RETURNING id, kind
             ), new_projects AS (
                 INSERT INTO projects (name, kind, src_shard_id, repo_shard_id, deleted_at)
                 SELECT specs.name, specs.kind, src.id, repo.id, specs.deleted_at
                 FROM shards src CROSS JOIN shards repo CROSS JOIN (
                     VALUES ('Archived', 'standard', $1::timestamptz),
                            ('Build', 'maintenance', NULL)
                 ) specs(name, kind, deleted_at)
                 WHERE src.kind = 'src' AND repo.kind = 'repo'
                 RETURNING id, name, src_shard_id, repo_shard_id
             ), repos AS (
                 INSERT INTO repositories (project_id, name, rebuild, block, linkedbuild)
                 SELECT p.id, specs.repository, specs.rebuild, specs.block, specs.linkedbuild
                 FROM new_projects p JOIN (
                     VALUES ('Archived', 'base', NULL, NULL, NULL),
                            ('Build', 'host', NULL, NULL, NULL),
                            ('Build', 'ports', NULL, NULL, NULL),
                            ('Build', 'standard', 'direct', 'never', 'alldirect_or_localdep')
                 ) specs(project, repository, rebuild, block, linkedbuild) ON specs.project = p.name
                 RETURNING id, name
             ), arches AS (
                 INSERT INTO repository_architectures (repository_id, arch, position)
                 SELECT r.id, specs.arch, specs.position FROM repos r JOIN (
                     VALUES ('base', 'x86_64', 0), ('host', 'x86_64', 0), ('ports', 'aarch64', 0),
                            ('standard', 'aarch64', 1), ('standard', 'x86_64', 0)
                 ) specs(repository, arch, position) ON specs.repository = r.name
             ), paths AS (
                 INSERT INTO repository_paths (repository_id, kind, position, target_repository_id)
                 SELECT r.id, specs.kind, specs.position, t.id
                 FROM repos r CROSS JOIN (
                     VALUES ('base', 'path', 1), ('host', 'hostsystem', 0), ('ports', 'path', 0)
                 ) specs(target, kind, position) JOIN repos t ON t.name = specs.target
                 WHERE r.name = 'standard'
             )
             SELECT p.id, a.id, p.src_shard_id, p.repo_shard_id, standard.id, ports.id, host.id, base.id
             FROM new_projects p, new_projects a, repos standard, repos ports, repos host, repos base
             WHERE p.name = 'Build' AND a.name = 'Archived' AND standard.name = 'standard'
               AND ports.name = 'ports' AND host.name = 'host' AND base.name = 'base'",
        )
        .bind(stamp(0))
        .fetch_one(conn)
        .await
        .expect("seed scheduling targets");
    Fixture {
        project,
        archived,
        src_shard,
        repo_shard,
        standard,
        ports,
        host,
        archived_repo,
    }
}

async fn seed_project_inputs(conn: &mut PgConnection, fixture: &Fixture) -> Vec<(i64, String)> {
    sqlx::query_as(
        "WITH links AS (
             INSERT INTO project_links (project_id, position, linked_project_id, vrevmode)
             VALUES ($1, 1, $2, 'extend'), ($1, 0, $1, 'unextend')
         ), configs AS (
             INSERT INTO project_config_revisions (
                 project_id, rev, content, md5, time, user_login, comment, requestid
             )
             VALUES ($1, 1, 'Macros:', md5('Macros:'), $3::timestamptz, 'builder', NULL, NULL),
                    ($1, 2, '', $4, $3 + interval '2 seconds', 'cleaner', 'drop local configuration', 42)
         ), pkgs AS (
             INSERT INTO packages (project_id, name, deleted_at)
             VALUES ($1, 'linked', NULL), ($1, 'plain', NULL), ($1, 'empty', NULL),
                    ($1, 'retired', $3)
             RETURNING id, name
         ), trees AS (
             INSERT INTO source_trees (package_id, srcmd5)
             SELECT id, $5 FROM pkgs WHERE name IN ('linked', 'plain')
             UNION ALL SELECT id, $6 FROM pkgs WHERE name = 'linked'
             RETURNING package_id, srcmd5
         ), blobs AS (
             INSERT INTO source_blobs (package_id, md5, sha256, size)
             SELECT id, $5, repeat('0', 64), 0 FROM pkgs WHERE name = 'linked'
             RETURNING package_id, md5, sha256, size
         ), entries AS (
             INSERT INTO source_tree_entries (package_id, srcmd5, name, md5, sha256, size)
             SELECT t.package_id, t.srcmd5, '_link', b.md5, b.sha256, b.size
             FROM trees t JOIN blobs b ON b.package_id = t.package_id WHERE t.srcmd5 = $5
             UNION ALL
             SELECT t.package_id, t.srcmd5, '/LINK', $5, NULL, NULL
             FROM trees t JOIN pkgs p ON p.id = t.package_id WHERE p.name = 'plain'
         ), revisions AS (
             INSERT INTO source_revisions (package_id, rev, vrev, srcmd5, version, time, user_login)
             SELECT t.package_id, specs.rev, specs.vrev, t.srcmd5, specs.version,
                    $3 + specs.offset_seconds * interval '1 second', 'builder'
             FROM trees t JOIN pkgs p ON p.id = t.package_id JOIN (
                 VALUES ('linked', 2, '3.1', $5, '2.0', 2),
                        ('linked', 1, NULL, $6, '1.0', 3),
                        ('plain', 1, NULL, $5, NULL, 1)
             ) specs(package, rev, vrev, srcmd5, version, offset_seconds)
                 ON p.name = specs.package AND t.srcmd5 = specs.srcmd5
         ), project_flags AS (
             INSERT INTO flags (project_id, kind, state, repository, arch, position)
             VALUES ($1, 'lock', 'disable', NULL, 'aarch64', 3),
                    ($1, 'publish', 'enable', 'standard', NULL, 2),
                    ($1, 'access', 'disable', NULL, NULL, 1),
                    ($1, 'build', 'disable', NULL, NULL, 0)
         ), package_flags AS (
             INSERT INTO flags (project_id, package_id, kind, state, repository, arch, position)
             SELECT $1, p.id, specs.kind, specs.state, specs.repository, specs.arch, specs.position
             FROM pkgs p JOIN (
                 VALUES ('linked', 'debuginfo', 'disable', 'standard', NULL, 3),
                        ('linked', 'sourceaccess', 'disable', NULL, NULL, 2),
                        ('linked', 'useforbuild', 'enable', NULL, 'aarch64', 1),
                        ('linked', 'binarydownload', 'enable', NULL, NULL, 0),
                        ('retired', 'publish', 'disable', NULL, NULL, 0)
             ) specs(package, kind, state, repository, arch, position) ON p.name = specs.package
         ) SELECT id, name FROM pkgs",
    )
    .bind(fixture.project)
    .bind(fixture.archived)
    .bind(stamp(0))
    .bind(EMPTY_MD5)
    .bind(SOURCE)
    .bind(OLD_SOURCE)
    .fetch_all(conn)
    .await
    .expect("seed project links, configuration, sources, and mixed flag scopes")
}

async fn seed_jobs(conn: &mut PgConnection, fixture: &Fixture) -> Vec<(i64, String)> {
    sqlx::query_as(
        "INSERT INTO build_jobs (
             repository_id, arch, package_name, repo_shard_id, job_name, srcmd5, versrel,
             bcnt, buildinfo, epoch, state, attempt, ready_at, reason, dispatch_score,
             worker_id, lease_id, session_id, lease_expires_at, cancel_mode, cancel_requested_at,
             result, finished_at, committed_lease_id, manifest_digest, committed_at, manifest
         )
         SELECT repo, arch, package, $3, package || '.job', $4, '1-1', 1, '<buildinfo/>', 1,
                state, attempt, $5::timestamptz + attempt * interval '1 second', reason, score,
                worker, CASE WHEN active THEN nextval('build_job_lease_seq') END,
                CASE WHEN active THEN 'session' END, CASE WHEN active THEN $5 END,
                cancel_mode, CASE WHEN cancel_mode IS NOT NULL THEN $5 END,
                result, CASE WHEN result IS NOT NULL THEN $5 END,
                CASE WHEN result IS NOT NULL THEN nextval('build_job_lease_seq') END,
                CASE WHEN result IS NOT NULL THEN sha256('fixture'::bytea) END,
                CASE WHEN result IS NOT NULL THEN $5 END,
                CASE WHEN result IS NOT NULL THEN '[]'::jsonb END
         FROM (
             VALUES ($1::bigint, 'x86_64', 'pkg:flavor', 'scheduled', 0, 'source changed', 2.5,
                     NULL, false, NULL, NULL),
                    ($1, 'x86_64', 'assigned', 'dispatched', 1, NULL, 99,
                     'dispatch-worker', true, NULL, NULL),
                    ($1, 'x86_64', 'running', 'building', 2, NULL, 0,
                     'build-worker', true, 'kill', NULL),
                    ($1, 'x86_64', 'signed', 'signing', 3, NULL, 0,
                     'sign-worker', false, NULL, 'succeeded'),
                    ($1, 'x86_64', 'complete', 'finished', 4, NULL, 0,
                     NULL, false, NULL, 'unchanged'),
                    ($1, 'x86_64', 'cancelled', 'cancelled', 0, NULL, 0, NULL, false, NULL, NULL),
                    ($1, 'x86_64', 'failure', 'failed', 0, NULL, 0, NULL, false, NULL, NULL),
                    ($1, 'x86_64', 'imported', 'done', 3, NULL, 0, NULL, false, NULL, 'succeeded'),
                    ($1, 'aarch64', 'other-arch', 'scheduled', 0, NULL, 100, NULL, false, NULL, NULL),
                    ($2, 'x86_64', 'other-repository', 'scheduled', 1, NULL, -0.5, NULL, false, NULL, NULL)
         ) specs(repo, arch, package, state, attempt, reason, score, worker, active, cancel_mode, result)
         RETURNING id, package_name",
    )
    .bind(fixture.standard)
    .bind(fixture.host)
    .bind(fixture.repo_shard)
    .bind(SOURCE)
    .bind(stamp(0))
    .fetch_all(conn)
    .await
    .expect("seed jobs across states, repositories, and architectures")
}

async fn seed_history(conn: &mut PgConnection) {
    sqlx::query(
        "INSERT INTO build_job_history (
             project_name, repository_name, arch, package_name, job_id, attempt,
             srcmd5, versrel, bcnt, ready_at, started_at, finished_at, code
         )
         SELECT project, repo, arch, 'pkg', job_id, 1, $1, '1-1', 1,
                $2::timestamptz - interval '10 seconds',
                CASE WHEN started THEN $2 - interval '5 seconds' END,
                $2 + offset_seconds * interval '1 second', 'succeeded'
         FROM (
             VALUES ('Build', 'standard', 'x86_64', 1, true, 0),
                    ('Historical', 'removed', 'x86_64', 2, false, 1),
                    ('Build', 'standard', 'x86_64', 3, true, -1),
                    ('Build', 'standard', 'aarch64', 4, true, 1)
         ) specs(project, repo, arch, job_id, started, offset_seconds)",
    )
    .bind(SOURCE)
    .bind(stamp(0))
    .execute(conn)
    .await
    .expect("seed recent history around the time window boundary");
}
