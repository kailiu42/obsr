#[expect(
    dead_code,
    reason = "other scenario tests use the remaining fixture helpers"
)]
mod common;

use std::time::Duration;

use anyhow::{Context, Result, bail};
use common::{ARCH, Fixture, REPO};
use obsr_db::{
    advisory,
    sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret},
    source::{
        meta::FlagSpec,
        packages::{PackageMetaSpec, PackageRepository, PgPackages},
        prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository},
        projects::{PgProjects, ProjectRepository},
    },
};
use obsr_model::types::{BuildOutcome, FlagKind, FlagState, PackageCode, RepoStateCode};
use obsr_scheduler::{checker::Checked, conflict::ConflictCause};
use serde_json::{Value, json};
use sqlx::{PgPool, PgTransaction};
use time::OffsetDateTime;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, Lines};

const STARTER: &str = "Starter";
const CHILD: &str = "Signing:Child";
const ALPINE: &str = "Signing:Alpine";
const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef01234567";
const PUBLICATION_TIMEOUT: Duration = Duration::from_secs(10);

fn checkpoint(checked: &Checked) -> Result<&Value> {
    checked
        .state
        .lastcheck
        .as_ref()
        .context("missing checkpoint")
}

fn architecture(checkpoint: &Value) -> &Value {
    &checkpoint["publication_policy"]["architectures"][ARCH]
}

fn clean_finished(checked: &Checked) -> Result<&Value> {
    assert_eq!(checked.created, 0, "policy checks must not create jobs");
    assert_eq!(checked.state.state, RepoStateCode::Finished);
    assert!(!checked.state.dirty, "stale causes: {:?}", checked.stale);
    assert!(
        checked.stale.is_empty(),
        "stale causes: {:?}",
        checked.stale
    );
    let checkpoint = checkpoint(checked)?;
    assert!(checkpoint.get("publication_pending").is_none());
    Ok(checkpoint)
}

async fn completed_fixture() -> Result<Fixture> {
    let mut f = Fixture::start("first_build").await?;
    assert_eq!(f.check(STARTER).await?.created, 1);
    f.import(f.claim(STARTER, "app").await?, BuildOutcome::Succeeded)
        .await?;
    Ok(f)
}

async fn add_publish_flag(tx: &mut PgTransaction<'_>, project: i64) -> Result<()> {
    let previous = PgProjectConfigs
        .get(tx, project, None)
        .await?
        .context("original config")?;
    let content = format!("{}\nPublishFlags: createempty\n", previous.content);
    PgProjectConfigs
        .commit(
            tx,
            project,
            NewProjectConfig {
                content: &content,
                user_login: &"fixture".parse()?,
                comment: None,
                request_id: None,
            },
        )
        .await?;
    Ok(())
}

async fn edit_app_meta(
    tx: &mut PgTransaction<'_>,
    project: i64,
    edit: impl FnOnce(&mut PackageMetaSpec),
) -> Result<()> {
    let package = PgPackages
        .get_by_name(tx, project, &"app".parse()?)
        .await?
        .context("fixture package")?;
    let mut meta = PgPackages.load_meta(tx, package.id).await?;
    edit(&mut meta);
    PgPackages.replace_meta(tx, package.id, &meta).await?;
    Ok(())
}

struct PublicationWaiter {
    pid: i32,
    key: i64,
}

async fn check_after_publication_wait(
    f: &mut Fixture,
    edit: impl AsyncFnOnce(&mut PgTransaction<'static>) -> Result<()>,
) -> Result<(Checked, PublicationWaiter)> {
    let repository = f.target(STARTER).target.repository_id;
    let mut tx = f.pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &repository.to_string()).await?;
    let commit = async move {
        // The edit must commit after preparation and before the check's final policy read.
        let waiter = loop {
            if let Some((pid, key)) = sqlx::query_as(
                "SELECT pid, (classid::bigint << 32) | objid::bigint
                 FROM pg_locks
                 WHERE locktype = 'advisory' AND NOT granted
                   AND pg_backend_pid() = ANY(pg_blocking_pids(pid))",
            )
            .fetch_optional(&mut *tx)
            .await?
            {
                break PublicationWaiter { pid, key };
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        edit(&mut tx).await?;
        tx.commit().await?;
        Ok::<_, anyhow::Error>(waiter)
    };
    tokio::time::timeout(PUBLICATION_TIMEOUT, async {
        tokio::try_join!(f.check(STARTER), commit)
    })
    .await
    .context("scheduler must wait for the publication order lock")?
}

#[tokio::test]
async fn policy_only_and_package_visibility_edits_republish_without_new_jobs_or_binaries()
-> Result<()> {
    let mut f = completed_fixture().await?;
    let original = f.check(STARTER).await?;
    let original = checkpoint(&original)?;
    let generation = original["published_generation"]
        .as_i64()
        .context("initial published generation")?;
    assert_eq!(f.events("repo.finished").await?.len(), 1);
    let project = f.target(STARTER).project_id;
    let jobs = f.job_count(STARTER).await?;

    let mut tx = f.pool().begin().await?;
    add_publish_flag(&mut tx, project).await?;
    tx.commit().await?;
    f.race_solv("Inputs");
    let stale = f.check(STARTER).await?;
    assert!(stale.stale.contains(&ConflictCause::PathGeneration));
    assert_eq!(
        checkpoint(&stale)?["policy_digest"],
        original["policy_digest"]
    );
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    let changed = f.check(STARTER).await?;
    let changed = clean_finished(&changed)?;
    assert_eq!(changed["published_generation"], generation);
    assert_ne!(changed["policy_digest"], original["policy_digest"]);
    assert_eq!(architecture(changed)["sourceaccess"], true);
    assert!(architecture(changed)["packages"].get("app").is_none());
    assert_eq!(f.events("repo.finished").await?.len(), 2);

    let (protected, _) = check_after_publication_wait(&mut f, async |tx| {
        edit_app_meta(tx, project, |meta| {
            meta.children.flags.push(FlagSpec {
                kind: FlagKind::SourceAccess,
                state: FlagState::Disable,
                repository: None,
                arch: None,
            });
        })
        .await
    })
    .await?;
    let protected = clean_finished(&protected)?;
    assert_eq!(protected["published_generation"], generation);
    assert_ne!(protected["policy_digest"], changed["policy_digest"]);
    assert_eq!(
        architecture(protected)["packages"]["app"],
        json!({"publish": true, "sourceaccess": false}),
    );
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    let repeated = f.check(STARTER).await?;
    let repeated = clean_finished(&repeated)?;
    assert_eq!(
        repeated["publication_policy"],
        protected["publication_policy"]
    );
    assert_eq!(repeated["policy_digest"], protected["policy_digest"]);
    assert_eq!(repeated["published_generation"], generation);
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    assert_eq!(f.job_count(STARTER).await?, jobs);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn project_sourceaccess_cannot_be_reopened_by_a_package_but_scoped_publish_applies()
-> Result<()> {
    let mut f = completed_fixture().await?;
    let original = f.check(STARTER).await?;
    let original = clean_finished(&original)?;
    let generation = original["published_generation"]
        .as_i64()
        .context("initial published generation")?;
    let jobs = f.job_count(STARTER).await?;
    let project = f.target(STARTER).project_id;
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    let mut tx = f.pool().begin().await?;
    let mut meta = PgProjects.load_meta(&mut tx, project).await?;
    meta.children.flags.push(FlagSpec {
        kind: FlagKind::SourceAccess,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    });
    PgProjects.replace_meta(&mut tx, project, &meta).await?;
    let scope = REPO.parse()?;
    let arch = ARCH.parse()?;
    edit_app_meta(&mut tx, project, |meta| {
        meta.children.flags.extend([
            FlagSpec {
                kind: FlagKind::SourceAccess,
                state: FlagState::Enable,
                repository: None,
                arch: None,
            },
            FlagSpec {
                kind: FlagKind::Publish,
                state: FlagState::Enable,
                repository: None,
                arch: None,
            },
            FlagSpec {
                kind: FlagKind::Publish,
                state: FlagState::Disable,
                repository: Some(scope),
                arch: Some(arch),
            },
        ]);
    })
    .await?;
    tx.commit().await?;

    let changed = f.check(STARTER).await?;
    let changed = clean_finished(&changed)?;
    assert_eq!(changed["published_generation"], generation);
    assert_ne!(changed["policy_digest"], original["policy_digest"]);
    let policy = architecture(changed);
    assert_eq!(policy["sourceaccess"], false);
    assert_eq!(policy["publish"], true);
    assert_eq!(
        policy["packages"]["app"],
        json!({"publish": false, "sourceaccess": false}),
    );
    assert_eq!(f.events("repo.finished").await?.len(), 2);

    let mut tx = f.pool().begin().await?;
    edit_app_meta(&mut tx, project, |meta| {
        meta.fields.description = "Publication-neutral package description".into();
        for flag in &mut meta.children.flags {
            if flag.kind == FlagKind::SourceAccess {
                flag.state = FlagState::Disable;
            }
        }
    })
    .await?;
    tx.commit().await?;
    let repeated = f.check(STARTER).await?;
    let repeated = clean_finished(&repeated)?;
    assert_eq!(
        repeated["publication_policy"],
        changed["publication_policy"]
    );
    assert_eq!(repeated["policy_digest"], changed["policy_digest"]);
    assert_eq!(repeated["published_generation"], generation);
    assert_eq!(f.events("repo.finished").await?.len(), 2);
    assert_eq!(f.job_count(STARTER).await?, jobs);
    f.close().await;
    Ok(())
}

async fn seed_package_rules(pool: &PgPool, project: i64, count: i32) -> Result<()> {
    // Keep the built app at both scales; additional live packages have no revisions.
    sqlx::query(
        "WITH added AS (
             INSERT INTO packages (project_id, name)
             SELECT $1, 'package-' || lpad(number::text, 4, '0')
             FROM generate_series(2, $2::integer) AS series(number)
             RETURNING id
         ), targets AS (
             SELECT id FROM added
             UNION ALL
             SELECT id FROM packages WHERE project_id = $1 AND name = 'app' AND $2 = 1
         )
         INSERT INTO flags (project_id, package_id, kind, state, repository, arch, position)
         SELECT $1, id, kind, 'disable', repository, arch, position
         FROM targets CROSS JOIN (
             VALUES ('publish', $3::text, $4::text, 0),
                    ('sourceaccess', NULL, NULL, 1)
         ) AS rules(kind, repository, arch, position)",
    )
    .bind(project)
    .bind(count)
    .bind(REPO)
    .bind(ARCH)
    .execute(pool)
    .await?;
    Ok(())
}

async fn enable_statement_logging(pool: &PgPool) -> Result<()> {
    // Only the owned Docker fixture runs this. Hold all permits while configuring
    // each session, since the checker chooses its own connection.
    let count = pool.options().get_max_connections() as usize;
    let mut sessions = Vec::with_capacity(count);
    for _ in 0..count {
        let mut session = pool.acquire().await?;
        sqlx::query("SET log_parameter_max_length = 32")
            .execute(&mut *session)
            .await?;
        sqlx::query("SET log_statement = 'all'")
            .execute(&mut *session)
            .await?;
        sessions.push(session);
    }
    Ok(())
}

async fn publication_statement_count(
    stderr: &mut Lines<impl AsyncBufRead + Unpin>,
    waiter: PublicationWaiter,
) -> Result<usize> {
    let PublicationWaiter { pid, key } = waiter;
    let backend = format!(" [{pid}]");
    let lock_parameter = format!("Parameters: $1 = '{key}'");
    tokio::time::timeout(PUBLICATION_TIMEOUT, async {
        let mut awaiting_lock_key = false;
        let mut inside = false;
        let mut package_reads = 0;
        while let Some(line) = stderr.next_line().await? {
            if awaiting_lock_key
                && let Some((prefix, detail)) = line.split_once(" DETAIL:")
                && prefix.ends_with(backend.as_str())
            {
                inside = detail.trim_start() == lock_parameter;
                awaiting_lock_key = false;
                continue;
            }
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
            // No other execution in this session can log until the matching lock is acquired.
            if inside {
                if statement == "COMMIT" {
                    return Ok(package_reads);
                }
                if statement.starts_with("SELECT rules.name AS") {
                    package_reads += 1;
                }
                assert!(
                    !statement.starts_with("SELECT p.id, p.project_id, p.name, p.deleted_at")
                        && !statement.starts_with("SELECT p.project_id, p.title, p.description"),
                    "unexpected package listing or full package metadata read: {statement}"
                );
            } else {
                awaiting_lock_key = statement == "SELECT pg_advisory_xact_lock($1)";
            }
        }
        bail!("Docker stderr ended before publication COMMIT for PID {pid}")
    })
    .await
    .with_context(|| format!("waiting for publication COMMIT for PID {pid}, lock {key}"))?
}

#[tokio::test]
async fn publication_statement_count_is_constant_for_one_and_one_thousand_packages() -> Result<()> {
    let mut f = completed_fixture().await?;
    let mut previous = f.check(STARTER).await?;
    let generation = clean_finished(&previous)?["published_generation"]
        .as_i64()
        .context("initial published generation")?;
    let jobs = f.job_count(STARTER).await?;
    let project = f.target(STARTER).project_id;
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    let mut stderr = f.db.follow_docker_stderr().map(AsyncBufReadExt::lines);
    if stderr.is_some() {
        enable_statement_logging(f.pool()).await?;
    }
    let mut statement_counts = [0; 2];
    for (index, (count, last)) in [(1, "app"), (1_000, "package-1000")]
        .into_iter()
        .enumerate()
    {
        seed_package_rules(f.pool(), project, count).await?;
        let checked = if let Some(stderr) = &mut stderr {
            let (checked, waiter) = check_after_publication_wait(&mut f, async |_| Ok(())).await?;
            statement_counts[index] = publication_statement_count(stderr, waiter).await?;
            checked
        } else {
            f.check(STARTER).await?
        };
        let policy = clean_finished(&checked)?;
        assert_eq!(policy["published_generation"], generation);
        assert_ne!(
            policy["policy_digest"],
            checkpoint(&previous)?["policy_digest"]
        );
        let packages = architecture(policy)["packages"]
            .as_object()
            .context("package publication policy")?;
        assert_eq!(packages.len(), usize::try_from(count)?);
        let expected = json!({"publish": false, "sourceaccess": false});
        for package in ["app", last] {
            assert_eq!(&packages[package], &expected, "{package} at scale {count}");
        }
        assert_eq!(f.events("repo.finished").await?.len(), index + 2);
        previous = checked;
    }
    if stderr.is_some() {
        let [one, thousand] = statement_counts;
        println!("package policy SQL executions: 1 package = {one}, 1000 packages = {thousand}");
        assert_eq!(
            statement_counts,
            [1, 1],
            "package policy SQL executions between publish-request and COMMIT"
        );
    }

    let repeated = f.check(STARTER).await?;
    let repeated = clean_finished(&repeated)?;
    let previous = checkpoint(&previous)?;
    assert_eq!(
        repeated["publication_policy"],
        previous["publication_policy"]
    );
    assert_eq!(repeated["policy_digest"], previous["policy_digest"]);
    assert_eq!(repeated["published_generation"], generation);
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    assert_eq!(f.job_count(STARTER).await?, jobs);
    drop(stderr);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn config_committed_while_waiting_for_publication_keeps_the_previous_digest_pending()
-> Result<()> {
    let mut f = completed_fixture().await?;
    let original = f.check(STARTER).await?;
    let original = checkpoint(&original)?;
    let project = f.target(STARTER).project_id;
    let (stale, _) =
        check_after_publication_wait(&mut f, async |tx| add_publish_flag(tx, project).await)
            .await?;
    assert!(stale.state.dirty);
    assert!(stale.stale.contains(&ConflictCause::Policy));
    let stale = checkpoint(&stale)?;
    assert_eq!(stale["publication_pending"], true);
    assert_eq!(stale["publication_policy"], original["publication_policy"]);
    assert_eq!(stale["policy_digest"], original["policy_digest"]);
    assert_eq!(f.events("repo.finished").await?.len(), 1);
    let clean = f.check(STARTER).await?;
    assert!(clean.stale.is_empty());
    let clean = checkpoint(&clean)?;
    assert!(clean.get("publication_pending").is_none());
    assert_ne!(clean["policy_digest"], original["policy_digest"]);
    assert_eq!(f.events("repo.finished").await?.len(), 2);
    f.close().await;
    Ok(())
}

async fn replace_key(
    f: &Fixture,
    scope: Option<i64>,
    expiry: Option<OffsetDateTime>,
) -> Result<i64> {
    let mut tx = f.pool().begin().await?;
    let key = PgSigningKeys
        .create_or_replace(
            &mut tx,
            scope,
            &NewSigningKey {
                fingerprint: FINGERPRINT,
                algorithm: "RSA",
                key_size: 4096,
                user_id: "fixture",
                public_key: "fixture",
                ssl_certificate: None,
                expires_at: expiry,
            },
            &WrappedSecret::new("fixture".into(), vec![1]),
        )
        .await?;
    tx.commit().await?;
    Ok(key.id)
}

#[tokio::test]
async fn arch_and_apk_require_valid_nearest_keys_but_debian_never_signs_packages() -> Result<()> {
    let mut f = Fixture::start_inline(
        r#"
projects:
  Debian:
    config: "Type: dsc"
    packages:
      app:
        files:
          app.dsc: |
            Format: 3.0 (quilt)
            Source: app
            Version: 1-1
  Signing:
    config: "Type: arch"
  Signing:Alpine:
    config: |
      Type: apk
      Repotype: apk
    packages:
      app:
        files:
          APKBUILD: |
            pkgname=app
            pkgver=1
            pkgrel=0
            arch="all"
  Signing:Child:
    config: "Type: arch"
    packages:
      app:
        files:
          PKGBUILD: |
            pkgname=app
            pkgver=1
            pkgrel=1
            arch=('any')
"#,
    )
    .await?;
    let parent = f.target("Signing").project_id;
    for (state, expiry) in [
        ("missing", None),
        ("expired", Some(OffsetDateTime::UNIX_EPOCH)),
    ] {
        if expiry.is_some() {
            replace_key(&f, None, None).await?;
            replace_key(&f, Some(parent), expiry).await?;
        }
        for project in [CHILD, ALPINE] {
            let blocked = f.check(project).await?;
            assert_eq!(
                blocked.state.state,
                RepoStateCode::Blocked,
                "{project} with {state} key"
            );
            let app = blocked
                .state
                .packstatus
                .packages
                .get("app")
                .with_context(|| format!("{project} package status"))?;
            assert_eq!(
                app.code,
                PackageCode::Blocked,
                "{project} with {state} key: {app:?}"
            );
            assert_eq!(blocked.created, 0, "{project} with {state} key");
            assert_eq!(f.job_count(project).await?, 0, "{project} with {state} key");
        }
        assert!(f.events("repo.finished").await?.is_empty());
    }

    let key = replace_key(&f, Some(parent), None).await?;
    for (project, expected) in [(CHILD, true), (ALPINE, true), ("Debian", false)] {
        assert_eq!(f.check(project).await?.created, 1, "{project}");
        let sign =
            sqlx::query_scalar::<_, bool>("SELECT sign FROM build_jobs WHERE repository_id = $1")
                .bind(f.target(project).target.repository_id)
                .fetch_one(f.pool())
                .await?;
        assert_eq!(sign, expected, "{project} package signing requirement");
    }
    // An unchanged outcome tests the checkpoint without introducing any APK
    // results before the separate signing and publisher implementations.
    f.import(f.claim(ALPINE, "app").await?, BuildOutcome::Unchanged)
        .await?;
    assert_apk_checkpoint_changes(&mut f, key).await?;
    f.close().await;
    Ok(())
}

async fn assert_apk_checkpoint_changes(f: &mut Fixture, key: i64) -> Result<()> {
    let original = f.check(ALPINE).await?;
    let original = clean_finished(&original)?;
    let policy = &original["publication_policy"];
    assert_eq!(
        policy["format"],
        json!({"binary": "apk", "recipe": "apk", "repository": "apk"})
    );
    assert_eq!(architecture(original)["repotype"], json!([b"apk"]));
    assert_eq!(policy["key"]["id"], key);
    assert_eq!(policy["key"]["fingerprint"], FINGERPRINT);
    assert_eq!(policy["key"]["valid"], true);
    let generation = original["published_generation"]
        .as_i64()
        .context("APK published generation")?;
    let original_digest = original["policy_digest"]
        .as_str()
        .context("APK policy digest")?;
    assert_eq!(f.events("repo.finished").await?.len(), 1);

    let project = f.target(ALPINE).project_id;
    let mut tx = f.pool().begin().await?;
    add_publish_flag(&mut tx, project).await?;
    tx.commit().await?;
    let configured = f.check(ALPINE).await?;
    let configured = clean_finished(&configured)?;
    assert_eq!(
        architecture(configured)["publishflags"],
        json!([b"createempty"])
    );
    assert_eq!(configured["published_generation"], generation);
    let configured_digest = configured["policy_digest"]
        .as_str()
        .context("updated APK policy digest")?;
    assert_ne!(configured_digest, original_digest);
    assert_eq!(f.events("repo.finished").await?.len(), 2);

    expire_key(f, key).await?;
    let expired = f.check(ALPINE).await?;
    let expired = clean_finished(&expired)?;
    assert_eq!(expired["publication_policy"]["key"]["id"], key);
    assert_eq!(expired["publication_policy"]["key"]["valid"], false);
    assert_eq!(expired["published_generation"], generation);
    let expired_digest = expired["policy_digest"]
        .as_str()
        .context("expired APK policy digest")?;
    assert_ne!(expired_digest, configured_digest);
    assert_eq!(f.events("repo.finished").await?.len(), 3);

    let repeated = f.check(ALPINE).await?;
    assert_eq!(clean_finished(&repeated)?["policy_digest"], expired_digest);
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    assert_eq!(f.job_count(ALPINE).await?, 1);
    Ok(())
}

async fn expire_key(f: &Fixture, key: i64) -> Result<()> {
    let mut tx = f.pool().begin().await?;
    PgSigningKeys
        .extend(&mut tx, key, "fixture", Some(OffsetDateTime::UNIX_EPOCH))
        .await?;
    tx.commit().await?;
    Ok(())
}

#[tokio::test]
async fn inherited_key_rotation_expiry_and_retirement_are_policy_changes_without_jobs() -> Result<()>
{
    let mut f = Fixture::start_inline(
        r#"
projects:
  Signing:
    config: "Type: dsc"
  Signing:Child:
    config: "Type: dsc"
"#,
    )
    .await?;
    let key = replace_key(&f, Some(f.target("Signing").project_id), None).await?;
    let original = f.check(CHILD).await?;
    let original = checkpoint(&original)?;
    assert_eq!(original["publication_policy"]["key"]["id"], key);
    assert_eq!(original["publication_policy"]["key"]["valid"], true);
    assert_eq!(
        original["publication_policy"]["format"]["repository"],
        "debian"
    );
    let rotated = replace_key(&f, Some(f.target("Signing").project_id), None).await?;
    assert_ne!(rotated, key);
    let check = f.check(CHILD).await?;
    assert_eq!(
        checkpoint(&check)?["publication_policy"]["key"]["id"],
        rotated
    );
    expire_key(&f, rotated).await?;
    let check = f.check(CHILD).await?;
    assert_eq!(
        checkpoint(&check)?["publication_policy"]["key"]["valid"],
        false
    );
    let mut tx = f.pool().begin().await?;
    PgSigningKeys
        .retire_project_key(&mut tx, f.target("Signing").project_id)
        .await?;
    tx.commit().await?;
    let check = f.check(CHILD).await?;
    assert!(checkpoint(&check)?["publication_policy"]["key"].is_null());
    assert_eq!(f.events("repo.finished").await?.len(), 4);
    assert_eq!(f.job_count(CHILD).await?, 0);
    f.close().await;
    Ok(())
}
