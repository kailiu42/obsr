#[expect(
    dead_code,
    reason = "the scheduling scenarios use additional fixture helpers"
)]
mod common;

use anyhow::{Context, Result};
use common::{ARCH, Fixture, REPO};
use obsr_buildrecipe::prjconf;
use obsr_db::{
    config::{ConfigurationRepository, PgConfiguration},
    sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret},
};
use obsr_model::xml::{self, BuildInfo};

const REQUESTED: &str = "Factory:Branch";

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
