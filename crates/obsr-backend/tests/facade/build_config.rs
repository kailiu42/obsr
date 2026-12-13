use anyhow::Result;
use obsr_backend::{Backend, BackendErrorKind, BuildConfigs};
use obsr_db::config::{ConfigurationRepository, PgConfiguration};
use obsr_db::sign::{NewSigningKey, PgSigningKeys, SigningKeyRepository, WrappedSecret};
use obsr_db::source::meta::{
    ProjectMetaChildren, RepositoryPathKind, RepositoryPathSpec, RepositorySpec,
};
use obsr_db::source::prjconf::{NewProjectConfig, PgProjectConfigs, ProjectConfigRepository};
use obsr_db::source::projects::{PgProjects, ProjectMetaSpec, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind, StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_model::types::Prp;
use sqlx::PgTransaction;

#[tokio::test]
async fn build_config_expands_only_tail_paths_and_uses_parent_vendor() -> Result<()> {
    use RepositoryPathKind::{HostSystem, Path};

    let db = TestDb::start().await;
    let backend = Backend::connect(db.db().clone(), "unused-buildconfig-token")?;
    let mut tx = db.db().pool().begin().await?;
    register_shards(&mut tx).await?;
    let mut settings = PgConfiguration.get(&mut tx).await?;
    settings.name = "build.example.test".into();
    PgConfiguration.update(&mut tx, &settings).await?;
    let parent = PgProjects.create(&mut tx, &"Factory".parse()?).await?;
    PgSigningKeys
        .create_or_replace(
            &mut tx,
            Some(parent.id),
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

    let requested: Prp = "Factory:Branch/standard".parse()?;
    let side: Prp = "Side/standard".parse()?;
    let shared: Prp = "Shared/standard".parse()?;
    let tail: Prp = "Tail/standard".parse()?;
    let base: Prp = "Base/standard".parse()?;
    let skipped: Prp = "Skipped/standard".parse()?;
    let host: Prp = "Host/standard".parse()?;
    let base_id = add_repository(&mut tx, &base, "base", &[]).await?;
    add_repository(&mut tx, &skipped, "skipped", &[]).await?;
    add_repository(&mut tx, &host, "host", &[]).await?;
    add_repository(&mut tx, &side, "side", &[(Path, &skipped)]).await?;
    add_repository(&mut tx, &shared, "shared", &[(Path, &base)]).await?;
    add_repository(&mut tx, &tail, "tail", &[(Path, &shared)]).await?;
    add_repository(
        &mut tx,
        &requested,
        "requested",
        &[
            (Path, &side),
            (Path, &shared),
            (Path, &tail),
            (HostSystem, &host),
        ],
    )
    .await?;
    tx.commit().await?;

    let project = requested.project();
    let repository = requested.repository();
    let implicit = backend.build_config(project, repository, None).await?;
    assert_eq!(
        preferences(&implicit),
        ["base", "tail", "shared", "side", "requested"],
        "reverse the path and expand Shared when it becomes Tail's last entry, without adding it twice"
    );
    assert!(
        implicit
            .lines()
            .any(|line| line == "%vendor obs://build.example.test/Factory"),
        "vendor must be the parent that owns the inherited signing key: {implicit}"
    );

    let explicit = backend
        .build_config(project, repository, Some(&[side.clone(), tail, side]))
        .await?;
    assert_eq!(
        preferences(&explicit),
        ["side", "tail", "side"],
        "an explicit path is not expanded or deduplicated"
    );
    assert!(
        explicit
            .lines()
            .any(|line| line == "%distribution Factory:Branch"),
        "distribution still uses the requested project: {explicit}"
    );

    let mut tx = db.db().pool().begin().await?;
    PgProjects.soft_delete(&mut tx, base_id).await?;
    tx.commit().await?;
    let error = backend
        .build_config(project, repository, None)
        .await
        .expect_err("the implicit path tries to expand the deleted Base project");
    assert_eq!(error.kind(), BackendErrorKind::NotFound);
    db.close().await;
    Ok(())
}

#[tokio::test]
async fn build_config_distinguishes_missing_project_from_missing_repository() -> Result<()> {
    let db = TestDb::start().await;
    let backend = Backend::connect(db.db().clone(), "unused-buildconfig-token")?;
    let mut tx = db.db().pool().begin().await?;
    register_shards(&mut tx).await?;
    let mut settings = PgConfiguration.get(&mut tx).await?;
    settings.name.clear();
    PgConfiguration.update(&mut tx, &settings).await?;
    let requested: Prp = "Factory/standard".parse()?;
    add_repository(&mut tx, &requested, "requested", &[]).await?;
    tx.commit().await?;

    let missing_repository = "unconfigured".parse()?;
    let config = backend
        .build_config(requested.project(), &missing_repository, None)
        .await?;
    assert_eq!(preferences(&config), ["requested"]);
    assert!(
        config
            .lines()
            .any(|line| line == "%distribution Factory / unconfigured"),
        "distribution must preserve the requested repository name: {config}"
    );
    assert!(
        config
            .lines()
            .any(|line| line == "%vendor obs://build.opensuse.org/Factory"),
        "an unnamed instance with no signing key uses the default host and requested project: {config}"
    );

    let error = backend
        .build_config(&"Unknown".parse()?, &missing_repository, None)
        .await
        .expect_err("the requested project must exist");
    assert_eq!(error.kind(), BackendErrorKind::NotFound);
    db.close().await;
    Ok(())
}

fn preferences(config: &str) -> Vec<&str> {
    config
        .lines()
        .filter_map(|line| line.strip_prefix("Prefer: "))
        .collect()
}

async fn register_shards(tx: &mut PgTransaction<'_>) -> Result<()> {
    for (kind, url) in [
        (ShardKind::Src, "http://source.test"),
        (ShardKind::Repo, "http://repo.test"),
    ] {
        PgStorageShards
            .register_shard(
                tx,
                NewStorageShard {
                    kind,
                    name: "main",
                    internal_url: url,
                    external_url: url,
                    default: ShardDefault::Promote,
                },
            )
            .await?;
    }
    Ok(())
}

async fn add_repository(
    tx: &mut PgTransaction<'_>,
    prp: &Prp,
    preference: &str,
    paths: &[(RepositoryPathKind, &Prp)],
) -> Result<i64> {
    let project = PgProjects.create(tx, prp.project()).await?;
    PgProjects
        .replace_meta(
            tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![RepositorySpec {
                        name: prp.repository().clone(),
                        rebuild: None,
                        block: None,
                        linked_build: None,
                        paths: paths
                            .iter()
                            .map(|&(kind, target)| RepositoryPathSpec {
                                kind,
                                target: target.clone(),
                            })
                            .collect(),
                        architectures: vec!["x86_64".parse()?],
                    }],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await?;
    PgProjectConfigs
        .commit(
            tx,
            project.id,
            NewProjectConfig {
                content: &format!("Prefer: {preference}\n"),
                user_login: &"builder".parse()?,
                comment: None,
                request_id: None,
            },
        )
        .await?;
    Ok(project.id)
}
