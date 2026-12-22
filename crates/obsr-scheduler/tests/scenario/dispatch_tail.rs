use anyhow::Result;
use obsr_model::{
    types::{BuildOutcome, MultibuildName, PackageCode},
    xml::{self, BuildInfo},
};

use crate::common::{ARCH, Fixture, NEW_SOURCE, OLD_SOURCE};

#[derive(sqlx::FromRow)]
struct ScheduledJob {
    id: i64,
    tail_seconds: Option<i64>,
    dispatch_score: f64,
    buildinfo: String,
    transaction_id: String,
}

impl ScheduledJob {
    fn buildinfo(&self) -> Result<BuildInfo> {
        Ok(xml::from_str(&self.buildinfo)?)
    }
}

async fn scheduled(f: &Fixture, project: &str, package: &str) -> Result<ScheduledJob> {
    Ok(sqlx::query_as(
        "SELECT id, tail_seconds, dispatch_score, buildinfo, xmin::text AS transaction_id
         FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND state = 'scheduled'",
    )
    .bind(f.target(project).target.repository_id)
    .bind(ARCH)
    .bind(package)
    .fetch_one(f.pool())
    .await?)
}

#[tokio::test]
async fn source_change_beats_longer_plain_job_after_loading_stored_profile() -> Result<()> {
    const PROJECT: &str = "Rank";
    const PLAIN_SPEC: &str = "Name: plain\nVersion: 1\nRelease: 1\n";
    let mut f = Fixture::start_inline(
        r#"
projects:
  Rank:
    config: "Type: spec"
    packages:
      changed:
        files: { changed.spec: "Name: changed\nVersion: 1\nRelease: 1\n" }
      plain: { no_revision: true }
"#,
    )
    .await?;
    assert_eq!(f.check(PROJECT).await?.created, 1);
    f.import(f.claim(PROJECT, "changed").await?, BuildOutcome::Succeeded)
        .await?;
    f.change_source(PROJECT, "changed").await?;
    f.replace_source(
        PROJECT,
        "plain",
        1,
        OLD_SOURCE,
        &[("plain.spec", PLAIN_SPEC)],
    )
    .await?;

    // Seed the already-folded fit; this scenario exercises scheduler reads, not telemetry folding.
    sqlx::query(
        "INSERT INTO package_resource_profiles
             (repository_id, arch, package_name, model_version, samples, serial_ms, parallel_ms)
         VALUES ($1, $2, 'plain', $3, '[]', 1800000, 4800000)",
    )
    .bind(f.target(PROJECT).target.repository_id)
    .bind(ARCH)
    .bind(obsr_sizing::MODEL_VERSION)
    .execute(f.pool())
    .await?;
    f.restart_checker();

    assert_eq!(f.check(PROJECT).await?.created, 2);
    let changed = scheduled(&f, PROJECT, "changed").await?;
    let plain = scheduled(&f, PROJECT, "plain").await?;
    assert_eq!(
        changed.buildinfo()?.reason.as_deref(),
        Some("source change")
    );
    assert_eq!(plain.buildinfo()?.reason.as_deref(), Some("new build"));
    assert_eq!(changed.tail_seconds, Some(1200), "no-profile duration");
    assert_eq!(
        plain.tail_seconds,
        Some(3000),
        "stored serial time plus parallel work at the default four jobs",
    );
    assert!(
        changed.dispatch_score > plain.dispatch_score,
        "a source change must outrank a longer plain job",
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn critical_path_beats_direct_fanout_and_refreshes_with_the_pending_graph() -> Result<()> {
    const PROJECT: &str = "Graph";
    const LEAF_SPEC: &str = "Name: leaf\nVersion: 1\nRelease: 1\n";
    let mut f = Fixture::start_inline(
        r#"
projects:
  Graph:
    config: "Type: spec"
    packages:
      root:
        files: { root.spec: "Name: root\nVersion: 1\nRelease: 1\n" }
      mid:
        files: { mid.spec: "Name: mid\nVersion: 1\nRelease: 1\nBuildRequires: root-lib\n" }
      leaf:
        files: { leaf.spec: "Name: leaf\nVersion: 1\nRelease: 1\nBuildRequires: mid-lib missing\n" }
      fanout:
        files: { fanout.spec: "Name: fanout\nVersion: 1\nRelease: 1\n" }
      left:
        files: { left.spec: "Name: left\nVersion: 1\nRelease: 1\nBuildRequires: fanout-lib\n" }
      right:
        files: { right.spec: "Name: right\nVersion: 1\nRelease: 1\nBuildRequires: fanout-lib missing\n" }
    binaries:
      root-lib: { source: root }
      mid-lib: { source: mid }
      fanout-lib: { source: fanout }
"#,
    )
    .await?;

    let initial = f.check(PROJECT).await?;
    assert_eq!(initial.created, 2);
    let leaf: MultibuildName = "leaf".parse()?;
    let right: MultibuildName = "right".parse()?;
    for name in [&leaf, &right] {
        assert_eq!(
            initial.state.packstatus.packages[name].code,
            PackageCode::Unresolvable,
            "{name} must count without a resolvable build environment",
        );
    }
    let root = scheduled(&f, PROJECT, "root").await?;
    let fanout = scheduled(&f, PROJECT, "fanout").await?;
    assert_eq!(
        root.buildinfo()?.needed,
        Some(1),
        "only mid depends on root"
    );
    assert_eq!(
        fanout.buildinfo()?.needed,
        Some(2),
        "legacy direct count includes the unresolvable right consumer",
    );
    assert_eq!(
        root.tail_seconds,
        Some(3600),
        "root, mid, and unresolvable leaf"
    );
    assert_eq!(fanout.tail_seconds, Some(2400), "fanout and one consumer");
    assert!(
        root.dispatch_score > fanout.dispatch_score,
        "the longer chain must outrank the larger direct fanout",
    );

    f.replace_source(PROJECT, "leaf", 2, NEW_SOURCE, &[("leaf.spec", LEAF_SPEC)])
        .await?;
    assert_eq!(f.check(PROJECT).await?.created, 1, "only leaf gains a job");
    let leaf = scheduled(&f, PROJECT, "leaf").await?;
    let refreshed = scheduled(&f, PROJECT, "root").await?;
    assert_eq!(refreshed.id, root.id, "root must keep its scheduled job");
    assert_eq!(
        refreshed.tail_seconds,
        Some(2400),
        "only root and mid remain"
    );
    assert!(
        refreshed.dispatch_score < root.dispatch_score,
        "removing the leaf must also lower the stored score",
    );
    let checkpoint_transaction: String = sqlx::query_scalar(
        "SELECT xmin::text FROM prpa_state WHERE repository_id = $1 AND arch = $2",
    )
    .bind(f.target(PROJECT).target.repository_id)
    .bind(ARCH)
    .fetch_one(f.pool())
    .await?;
    assert_eq!(refreshed.transaction_id, leaf.transaction_id);
    assert_eq!(
        refreshed.transaction_id, checkpoint_transaction,
        "existing job tail and score, new job, and target state must commit together",
    );
    f.close().await;
    Ok(())
}
