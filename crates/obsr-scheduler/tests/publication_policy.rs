#[expect(
    dead_code,
    reason = "other scenario tests use the remaining fixture helpers"
)]
mod common;

use std::time::Duration;

use anyhow::{Context, Result};
use common::Fixture;
use obsr_db::{
    advisory,
    sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret},
    source::{
        meta::FlagSpec,
        packages::{PackageRepository, PgPackages},
        prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository},
    },
};
use obsr_model::types::{BuildOutcome, FlagKind, FlagState, PackageCode, RepoStateCode};
use obsr_scheduler::{checker::Checked, conflict::ConflictCause};
use serde_json::Value;
use sqlx::PgTransaction;
use time::OffsetDateTime;

const STARTER: &str = "Starter";
const CHILD: &str = "Signing:Child";
const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef01234567";

fn checkpoint(checked: &Checked) -> Result<&Value> {
    checked
        .state
        .lastcheck
        .as_ref()
        .context("missing checkpoint")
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

#[tokio::test]
async fn policy_only_and_package_visibility_edits_republish_without_new_jobs_or_binaries()
-> Result<()> {
    let mut f = completed_fixture().await?;
    let original = f.check(STARTER).await?;
    let original = checkpoint(&original)?;
    let generation = &original["published_generation"];
    assert_eq!(f.events("repo.finished").await?.len(), 1);
    let project = f.target(STARTER).project_id;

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
    assert_eq!(changed.created, 0);
    let changed = checkpoint(&changed)?;
    assert_eq!(&changed["published_generation"], generation);
    assert_ne!(changed["policy_digest"], original["policy_digest"]);
    assert_eq!(f.events("repo.finished").await?.len(), 2);

    let mut tx = f.pool().begin().await?;
    let package = PgPackages
        .get_by_name(&mut tx, project, &"app".parse()?)
        .await?
        .context("fixture package")?;
    let mut meta = PgPackages.load_meta(&mut tx, package.id).await?;
    meta.children.flags.push(FlagSpec {
        kind: FlagKind::SourceAccess,
        state: FlagState::Disable,
        repository: None,
        arch: None,
    });
    PgPackages.replace_meta(&mut tx, package.id, &meta).await?;
    tx.commit().await?;
    let protected = f.check(STARTER).await?;
    assert_eq!(protected.created, 0);
    let protected = checkpoint(&protected)?;
    assert_eq!(&protected["published_generation"], generation);
    assert_ne!(protected["policy_digest"], changed["policy_digest"]);
    assert_eq!(
        protected["publication_policy"]["architectures"]["x86_64"]["packages"]["app"]["sourceaccess"],
        false,
    );
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    let repeated = f.check(STARTER).await?;
    assert_eq!(
        checkpoint(&repeated)?["policy_digest"],
        protected["policy_digest"]
    );
    assert_eq!(f.events("repo.finished").await?.len(), 3);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn config_committed_while_waiting_for_publication_keeps_the_previous_digest_pending()
-> Result<()> {
    let mut f = completed_fixture().await?;
    let original = f.check(STARTER).await?;
    let original = checkpoint(&original)?;
    let repository = f.target(STARTER).target.repository_id;
    let project = f.target(STARTER).project_id;
    let mut tx = f.pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &repository.to_string()).await?;
    let commit = async move {
        // Wait for verified contention so the check has already loaded its config.
        while !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                 SELECT FROM pg_locks
                 WHERE locktype = 'advisory' AND NOT granted
                   AND pg_backend_pid() = ANY(pg_blocking_pids(pid))
             )",
        )
        .fetch_one(&mut *tx)
        .await?
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        add_publish_flag(&mut tx, project).await?;
        tx.commit().await?;
        Ok::<_, anyhow::Error>(())
    };
    let (stale, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::try_join!(f.check(STARTER), commit)
    })
    .await
    .context("scheduler must wait for the publication order lock")??;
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
async fn arch_requires_a_valid_nearest_key_but_debian_never_signs_packages() -> Result<()> {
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
    for prepare in [false, true] {
        if prepare {
            replace_key(&f, None, None).await?;
            replace_key(&f, Some(parent), Some(OffsetDateTime::UNIX_EPOCH)).await?;
        }
        let blocked = f.check(CHILD).await?;
        assert_eq!(blocked.state.state, RepoStateCode::Blocked);
        assert_eq!(
            blocked
                .state
                .packstatus
                .packages
                .get("app")
                .context("Arch package status")?
                .code,
            PackageCode::Blocked
        );
        assert_eq!(f.job_count(CHILD).await?, 0);
        assert!(f.events("repo.finished").await?.is_empty());
    }

    replace_key(&f, Some(parent), None).await?;
    assert_eq!(f.check(CHILD).await?.created, 1);
    assert_eq!(f.check("Debian").await?.created, 1);
    for (project, expected) in [(CHILD, true), ("Debian", false)] {
        let sign =
            sqlx::query_scalar::<_, bool>("SELECT sign FROM build_jobs WHERE repository_id = $1")
                .bind(f.target(project).target.repository_id)
                .fetch_one(f.pool())
                .await?;
        assert_eq!(sign, expected, "{project} package signing requirement");
    }
    f.close().await;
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
    let mut tx = f.pool().begin().await?;
    PgSigningKeys
        .extend(
            &mut tx,
            rotated,
            "fixture",
            Some(OffsetDateTime::UNIX_EPOCH),
        )
        .await?;
    tx.commit().await?;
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
