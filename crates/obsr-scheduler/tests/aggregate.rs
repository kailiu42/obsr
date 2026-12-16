#[expect(
    dead_code,
    reason = "shared scheduler fixture covers several integration suites"
)]
mod common;

use anyhow::{Context as _, Result};
use common::{Fixture, HDR, binary};
use obsr_buildrecipe::prjconf::RepositoryFormat;
use obsr_db::build::{
    aggregate::{AggregateSelector, PgAggregateInputs},
    scheduling::list_target_jobs,
    transfers::{OutputFile, PgTransfers, Receipt, Selection},
};
use obsr_model::types::{MultibuildName, PackageCode, TransferKind};
use obsr_scheduler::check_aggregate_conditions;
use obsr_storage_client::v1::transfer::TransferView;
use wiremock::{Mock, Request, ResponseTemplate};

const REPOS: &str = r#"
projects:
  Up:
    config: "Type: spec"
    packages:
      p:
        files:
          _multibuild: '<multibuild><flavor>extra</flavor></multibuild>'
          p.spec: "Name: base\nVersion: 1"
          extra.spec: "Name: extra\nVersion: 1"
  Down:
    config: "Type: spec"
    packages:
      bundle:
        files:
          _aggregate: |
            <aggregatelist><aggregate project="Up">
              <repository source="standard" target="standard"/>
              <package>p:extra</package><binary>extra</binary>
              <nosources/><noupdateinfo/>
            </aggregate></aggregatelist>
"#;

#[tokio::test]
async fn aggregate_imports_exact_flavor_once_and_rechecks_the_committed_view() -> Result<()> {
    let mut f = Fixture::start_inline(REPOS).await?;
    let bundle: MultibuildName = "bundle".parse()?;
    f.check("Up").await?;
    f.import_binary(
        "Up",
        f.claim("Up", "p").await?,
        binary("base", "p", HDR),
        RepositoryFormat::Rpm,
    )
    .await?;
    let blocked = f.check("Down").await?;
    assert_eq!(
        blocked.state.packstatus.packages[&bundle].code,
        PackageCode::Blocked
    );
    assert!(PgTransfers.recover(f.pool(), 10).await?.is_empty());

    f.import_binary(
        "Up",
        f.claim("Up", "p:extra").await?,
        binary("extra", "p:extra", HDR),
        RepositoryFormat::Rpm,
    )
    .await?;
    let executor = || {
        Mock::given(|request: &Request| {
            request.url.path().starts_with("/v1/transfers/")
                && request.url.path().ends_with("/execute")
        })
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
    };
    let request = executor().mount_as_scoped(&f.server).await;
    assert_eq!(f.check("Down").await?.created, 0);
    let [id] = PgTransfers
        .recover(f.pool(), 10)
        .await?
        .try_into()
        .ok()
        .context("expected one aggregate registration")?;
    let prepared = PgTransfers.get(f.pool(), id).await?;
    assert_eq!(prepared.plan.kind, TransferKind::Aggregate);
    let [input] = prepared.plan.inputs.as_slice() else {
        anyhow::bail!("unexpected aggregate inputs")
    };
    assert_eq!(input.producer.as_str(), "p:extra");
    let [file] = input.files.as_slice() else {
        anyhow::bail!("unexpected selected files")
    };
    assert_eq!(file.filename.as_str(), "extra-1-2.x86_64.rpm");
    let target = &f.target("Down").target;
    let mut conn = f.pool().acquire().await?;
    let recorded = PgAggregateInputs
        .list(&mut conn, prepared.plan.source_revision_id, target)
        .await?;
    assert_eq!(
        recorded[0].selector,
        AggregateSelector::Package("p:extra".parse()?)
    );
    assert!(recorded[0].options.no_sources && recorded[0].options.no_updateinfo);
    assert!(list_target_jobs(&mut conn, target).await?.is_empty());
    drop(conn);

    let lease = PgTransfers
        .claim(f.pool(), id, "aggregate-test", 60)
        .await?;
    let receipt = Receipt {
        transfer_id: id,
        attempt: lease.attempt,
        repository_id: target.repository_id,
        arch: target.arch.clone(),
        producer: bundle.clone(),
        signature: None,
        files: vec![OutputFile {
            binary_id: file.binary_id,
            filename: file.filename.clone(),
            sha256: file.sha256.clone(),
            size: 1,
        }],
        full: vec![Selection::Output {
            name: "extra.rpm".parse()?,
            filename: file.filename.clone(),
        }],
    };
    PgTransfers
        .verify(f.pool(), &lease, &[receipt], &[])
        .await?;
    let results = PgTransfers
        .commit_checked(f.pool(), &lease, check_aggregate_conditions)
        .await?;
    drop(request);
    f.install_transfer_view(
        "Down",
        "bundle",
        TransferView {
            transfer_id: id,
            attempt: lease.attempt,
            generation: results[0].generation,
        },
    )
    .await?;
    // Losing the in-memory scheduler checkpoint must not register a duplicate.
    f.states.clear();
    let committed = f.check("Down").await?;
    assert_eq!(
        committed.state.packstatus.packages[&bundle].code,
        PackageCode::Succeeded
    );
    assert_eq!(
        committed.state.lastcheck.context("checkpoint")?["aggregate_transfers"]["bundle"],
        id
    );
    assert!(PgTransfers.recover(f.pool(), 10).await?.is_empty());

    f.change_source("Up", "p").await?;
    f.check("Up").await?;
    f.import_binary(
        "Up",
        f.claim("Up", "p:extra").await?,
        binary("extra", "p:extra", "fedcba9876543210fedcba9876543210"),
        RepositoryFormat::Rpm,
    )
    .await?;
    let request = executor().mount_as_scoped(&f.server).await;
    assert_eq!(f.check("Down").await?.created, 0);
    let [next] = PgTransfers
        .recover(f.pool(), 10)
        .await?
        .try_into()
        .ok()
        .context("new upstream proof needs one more registration")?;
    let refreshed = PgTransfers.get(f.pool(), next).await?;
    assert_ne!(refreshed.plan.inputs[0].revision_id, input.revision_id);
    assert_eq!(refreshed.plan.targets[0].generation, results[0].generation);
    assert_eq!(
        PgTransfers.results(f.pool(), id).await?[0].files,
        results[0].files
    );
    assert!(PgTransfers.results(f.pool(), next).await?.is_empty());
    drop(request);
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn scheduler_uses_the_completed_service_aggregate_not_the_original_tree() -> Result<()> {
    use serde_json::json;
    use wiremock::matchers::{body_json, path};

    let mut f = Fixture::start_inline(
        r#"
projects:
  Generated:
    config: "Type: spec"
    packages:
      bundle: { spec: "Name: bundle\nVersion: 1" }
"#,
    )
    .await?;
    let source = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let mark = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    f.commit_service_source(
        "Generated",
        "bundle",
        2,
        source,
        mark,
        &[(
            "_service:generated:_aggregate",
            r#"<aggregatelist><aggregate project="Missing"/></aggregatelist>"#,
        )],
    )
    .await?;
    Mock::given(path("/v1/package/Generated/bundle/expand"))
        .and(body_json(json!({"srcmd5":source})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "xsrcmd5":mark,
            "hops":[],
            "service":{"project":"Generated","package":"bundle","mark":mark,"state":"succeeded"}
        })))
        .mount(&f.server)
        .await;
    let checked = f.check("Generated").await?;
    let bundle = &checked.state.packstatus.packages[&"bundle".parse::<MultibuildName>()?];
    assert_eq!(checked.created, 0);
    assert_eq!(bundle.code, PackageCode::Broken);
    assert_eq!(
        bundle.details.as_deref(),
        Some("missing aggregate repository Missing/standard/x86_64")
    );
    f.close().await;
    Ok(())
}

#[tokio::test]
async fn cycles_and_missing_coordinates_are_broken_not_jobs() -> Result<()> {
    let mut f = Fixture::start_inline(r#"
projects:
  Left:
    config: "Type: spec"
    packages:
      a: { files: { _aggregate: '<aggregatelist><aggregate project="Right"><package>b</package></aggregate></aggregatelist>' } }
      missing:
        files:
          _aggregate: '<aggregatelist><aggregate project="Right"><repository source="absent" target="standard"/></aggregate></aggregatelist>'
  Right:
    config: "Type: spec"
    packages:
      b: { files: { _aggregate: '<aggregatelist><aggregate project="Left"><package>a</package></aggregate></aggregatelist>' } }
"#).await?;
    for (project, packages) in [("Left", &["a", "missing"][..]), ("Right", &["b"][..])] {
        let checked = f.check(project).await?;
        for package in packages {
            let status = &checked.state.packstatus.packages[&package.parse::<MultibuildName>()?];
            assert_eq!(status.code, PackageCode::Broken);
            let detail = status
                .details
                .as_deref()
                .context("broken aggregate diagnostic")?;
            assert!(
                detail.contains(if *package == "missing" {
                    "repository Right/absent"
                } else {
                    "cycle"
                }),
                "{detail}"
            );
        }
        let mut conn = f.pool().acquire().await?;
        assert!(
            list_target_jobs(&mut conn, &f.target(project).target)
                .await?
                .is_empty()
        );
    }
    assert!(PgTransfers.recover(f.pool(), 10).await?.is_empty());
    f.close().await;
    Ok(())
}
