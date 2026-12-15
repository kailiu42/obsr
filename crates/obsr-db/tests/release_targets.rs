#![cfg(feature = "testing")]

use obsr_db::source::meta::{MetaError, ProjectMetaChildren, RepositorySpec};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectMetaSpec, ProjectRepository};
use obsr_db::source::release_targets::{ManualReleaseTarget, PgReleaseTargets};
use obsr_db::testing::TestDb;
use obsr_model::types::Prp;
use sqlx::PgPool;

#[tokio::test]
async fn metadata_replaces_ordered_release_destinations_atomically() {
    let db = fixture().await;
    let pool = db.db().pool();
    let source = create_project(pool, "Source").await;
    let external = create_project(pool, "Destination").await;
    replace_meta(pool, external, children(&["stable"]))
        .await
        .unwrap();
    let stable = prp("Destination/stable");
    let staging = prp("Source/staging");
    let source_repo = repo("standard");
    let mut metadata = children(&["standard", "staging"]);
    metadata.release_targets = [
        (
            source_repo.name.clone(),
            vec![staging.clone(), stable.clone()],
        ),
        (repo("staging").name, vec![stable.clone()]),
    ]
    .into();
    replace_meta(pool, source, metadata.clone()).await.unwrap();
    let standard_id = repository_id(pool, source, "standard").await;
    let staging_id = repository_id(pool, source, "staging").await;
    let stable_id = repository_id(pool, external, "stable").await;
    let mut conn = pool.acquire().await.unwrap();
    let expected = [
        ManualReleaseTarget {
            repository_id: staging_id,
            target: staging,
        },
        ManualReleaseTarget {
            repository_id: stable_id,
            target: stable.clone(),
        },
    ];
    assert_eq!(
        PgReleaseTargets.list(&mut conn, standard_id).await.unwrap(),
        expected,
        "a target newly declared in the source project must resolve before the external target"
    );
    assert_eq!(
        PgReleaseTargets.list(&mut conn, staging_id).await.unwrap(),
        [expected[1].clone()],
        "two source repositories may target the same destination"
    );
    assert_eq!(
        PgProjects
            .load_meta(&mut conn, source)
            .await
            .unwrap()
            .children
            .release_targets,
        metadata.release_targets
    );

    let mut duplicate = metadata.clone();
    duplicate
        .release_targets
        .get_mut(&source_repo.name)
        .unwrap()
        .push(stable.clone());
    assert!(matches!(
        replace_meta(pool, source, duplicate).await,
        Err(ProjectError::Meta(MetaError::DuplicateReleaseTarget))
    ));
    let mut missing_destination = metadata.clone();
    missing_destination
        .release_targets
        .get_mut(&source_repo.name)
        .unwrap()
        .push(prp("Source/missing"));
    assert!(matches!(
        replace_meta(pool, source, missing_destination).await,
        Err(ProjectError::Meta(MetaError::UnknownRepository(name))) if name.as_str() == "missing"
    ));
    let mut missing_source = metadata.clone();
    missing_source
        .release_targets
        .insert(repo("missing").name, vec![stable]);
    assert!(matches!(
        replace_meta(pool, source, missing_source).await,
        Err(ProjectError::Meta(MetaError::UnknownRepository(name))) if name.as_str() == "missing"
    ));
    assert_eq!(
        PgReleaseTargets.list(&mut conn, standard_id).await.unwrap(),
        expected,
        "rejected metadata must leave the previous complete declaration in place"
    );

    metadata
        .release_targets
        .get_mut(&source_repo.name)
        .unwrap()
        .reverse();
    replace_meta(pool, source, metadata).await.unwrap();
    assert_eq!(
        PgReleaseTargets.list(&mut conn, standard_id).await.unwrap(),
        [expected[1].clone(), expected[0].clone()],
        "replacement must change order without changing the retained source ID"
    );
    replace_meta(pool, source, children(&["standard"]))
        .await
        .unwrap();
    assert!(
        PgReleaseTargets
            .list(&mut conn, standard_id)
            .await
            .unwrap()
            .is_empty(),
        "an omitted local destination must be removable with its incoming edge"
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn incoming_release_edges_block_removal_and_outgoing_edges_cascade() {
    let db = fixture().await;
    let pool = db.db().pool();
    let source = create_project(pool, "Source").await;
    let destination = create_project(pool, "Destination").await;
    let source_repo = repo("standard");
    let mut metadata = children(&["standard"]);
    metadata
        .release_targets
        .insert(source_repo.name, vec![prp("Destination/stable")]);
    replace_meta(pool, destination, children(&["stable"]))
        .await
        .unwrap();
    replace_meta(pool, source, metadata).await.unwrap();
    let old_source_id = repository_id(pool, source, "standard").await;
    let old_destination_id = repository_id(pool, destination, "stable").await;

    assert!(matches!(
        replace_meta(pool, destination, ProjectMetaChildren::default()).await,
        Err(ProjectError::Meta(MetaError::RepositoryInUse))
    ));
    let mut conn = pool.acquire().await.unwrap();
    let targets = PgReleaseTargets
        .list(&mut conn, old_source_id)
        .await
        .unwrap();
    assert_eq!(targets[0].repository_id, old_destination_id);

    sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(old_source_id)
        .execute(pool)
        .await
        .unwrap();
    replace_meta(pool, destination, ProjectMetaChildren::default())
        .await
        .unwrap();
    replace_meta(pool, destination, children(&["stable"]))
        .await
        .unwrap();
    replace_meta(pool, source, children(&["standard"]))
        .await
        .unwrap();
    let new_source_id = repository_id(pool, source, "standard").await;
    let new_destination_id = repository_id(pool, destination, "stable").await;
    assert_ne!(old_source_id, new_source_id);
    assert_ne!(old_destination_id, new_destination_id);
    assert!(
        PgReleaseTargets
            .list(&mut conn, new_source_id)
            .await
            .unwrap()
            .is_empty(),
        "new incarnations must not inherit a deleted repository's release configuration"
    );
    drop(conn);
    db.close().await;
}

#[tokio::test]
async fn recreating_an_archived_destination_does_not_rebind_release_configuration() {
    let db = fixture().await;
    let pool = db.db().pool();
    let source = create_project(pool, "Source").await;
    let destination = create_project(pool, "Destination").await;
    replace_meta(pool, destination, children(&["stable"]))
        .await
        .unwrap();
    let mut metadata = children(&["standard", "staging"]);
    metadata.release_targets.insert(
        repo("standard").name,
        vec![prp("Source/staging"), prp("Destination/stable")],
    );
    replace_meta(pool, source, metadata.clone()).await.unwrap();
    let source_id = repository_id(pool, source, "standard").await;
    let mut tx = pool.begin().await.unwrap();
    PgProjects.soft_delete(&mut tx, destination).await.unwrap();
    tx.commit().await.unwrap();
    let replacement = create_project(pool, "Destination").await;
    replace_meta(pool, replacement, children(&["stable"]))
        .await
        .unwrap();
    let replacement_id = repository_id(pool, replacement, "stable").await;

    let mut conn = pool.acquire().await.unwrap();
    assert!(
        matches!(
            PgReleaseTargets.list(&mut conn, source_id).await,
            Err(MetaError::UnknownRepository(name)) if name.as_str() == "stable"
        ),
        "release must reject the entire configuration if a destination is archived"
    );
    replace_meta(pool, source, metadata).await.unwrap();
    let targets = PgReleaseTargets.list(&mut conn, source_id).await.unwrap();
    assert_eq!(
        targets[1].repository_id, replacement_id,
        "only explicit replacement can bind the new repository"
    );
    drop(conn);
    db.close().await;
}

async fn fixture() -> TestDb {
    let db = TestDb::start().await;
    sqlx::query(
        "INSERT INTO storage_shards (kind, name, internal_url, external_url, is_default)
         VALUES ('src', 'default', 'http://src.test', 'https://src.test', true),
                ('repo', 'default', 'http://repo.test', 'https://repo.test', true)",
    )
    .execute(db.db().pool())
    .await
    .expect("seed default shards");
    db
}

async fn create_project(pool: &PgPool, name: &str) -> i64 {
    let mut tx = pool.begin().await.expect("begin project creation");
    let project = PgProjects
        .create(&mut tx, &name.parse().expect("valid project name"))
        .await
        .expect("create project");
    tx.commit().await.expect("commit project");
    project.id
}

fn repo(name: &str) -> RepositorySpec {
    RepositorySpec {
        name: name.parse().expect("valid repository name"),
        rebuild: None,
        block: None,
        linked_build: None,
        paths: Vec::new(),
        architectures: Vec::new(),
    }
}

fn children(names: &[&str]) -> ProjectMetaChildren {
    ProjectMetaChildren {
        repositories: names.iter().map(|name| repo(name)).collect(),
        ..Default::default()
    }
}

fn prp(value: &str) -> Prp {
    value.parse().expect("valid release destination")
}

async fn replace_meta(
    pool: &PgPool,
    id: i64,
    children: ProjectMetaChildren,
) -> Result<(), ProjectError> {
    let mut tx = pool.begin().await.expect("begin metadata replacement");
    let spec = ProjectMetaSpec {
        children,
        ..Default::default()
    };
    match PgProjects.replace_meta(&mut tx, id, &spec).await {
        Ok(()) => tx.commit().await.expect("commit metadata"),
        Err(error) => {
            tx.rollback().await.expect("roll back rejected metadata");
            return Err(error);
        }
    }
    Ok(())
}

async fn repository_id(pool: &PgPool, project_id: i64, name: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM repositories WHERE project_id = $1 AND name = $2")
        .bind(project_id)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("read repository identity")
}
