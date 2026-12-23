use std::collections::BTreeMap;

use axum::body::Body;
use futures_util::TryStreamExt as _;
use obsr_db::auth::users::{OidcIdentity, PgUsers, UserProfile, UserRepository};
use obsr_db::build::resolve_target;
use obsr_db::build::transfers::{
    InputFile, TargetSelection, TransferInput, TransferPlan, TransferTarget,
};
use obsr_db::source::meta::{ProjectMetaChildren, RepositorySpec};
use obsr_db::source::packages::{PackageFields, PackageMetaSpec};
use obsr_db::source::projects::ProjectMetaSpec;
use obsr_db::source::scm;
use obsr_db::yocto::projects as yocto_projects;
use obsr_model::scm::ScmUrl;
use obsr_model::types::{Arch, Login, Prp, Prpa, RepoName};
use obsr_model::yocto::YoctoRole;
use obsr_storage_client::v1::CommitTarget;
use obsr_storage_client::v1::transfer::TransferAttempt;

use crate::commitinfo_pg::Fixture;

use super::*;

#[tokio::test]
async fn prepares_an_invisible_link_snapshot_and_fences_a_later_link_target_commit() {
    let fixture = Fixture::start().await;
    let project = fixture.project("Source", None).await;
    let upstream = fixture.project("Upstream", None).await;
    let target = fixture.project("Destination", None).await;
    let root = fixture.package(&project, &"root".parse().unwrap()).await;
    let linked = fixture.package(&upstream, &"base".parse().unwrap()).await;
    let actor: Login = "tester".parse().unwrap();
    let contents = b"the linked source bytes";

    let file = fixture
        .upload(
            &upstream,
            &linked,
            "archive".parse().unwrap(),
            Body::from(&contents[..]),
        )
        .await;
    let manifest = fixture
        .upload(
            &upstream,
            &linked,
            "_multibuild".parse().unwrap(),
            Body::from(
                r#"<multibuild buildemptyflavor="false"><flavor>debug</flavor></multibuild>"#,
            ),
        )
        .await;
    let (_, content_digest) = fixture
        .commit(
            &upstream,
            &linked,
            CommitTarget::Revision,
            vec![file.clone(), manifest],
        )
        .await;
    let link = fixture
        .upload(
            &project,
            &root,
            "_link".parse().unwrap(),
            Body::from(r#"<link project="Upstream" package="base"/>"#),
        )
        .await;
    let (_, raw_digest) = fixture
        .commit(&project, &root, CommitTarget::Revision, vec![link])
        .await;

    let arch: Arch = "x86_64".parse().unwrap();
    let repo_name: RepoName = "repo".parse().unwrap();
    let repo = RepositorySpec {
        name: repo_name.clone(),
        rebuild: None,
        block: None,
        linked_build: None,
        paths: vec![],
        architectures: vec![arch.clone()],
    };
    let pool = fixture.state.db().pool();
    let mut tx = pool.begin().await.unwrap();
    PgUsers
        .login_upsert(
            &mut tx,
            OidcIdentity {
                issuer: "https://issuer.test",
                subject: "release-test",
            },
            &actor,
            UserProfile::default(),
        )
        .await
        .unwrap();
    PgProjects
        .replace_meta(
            &mut tx,
            target.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![repo.clone()],
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await
        .unwrap();
    PgProjects
        .replace_meta(
            &mut tx,
            project.id,
            &ProjectMetaSpec {
                children: ProjectMetaChildren {
                    repositories: vec![repo],
                    release_targets: BTreeMap::from([(
                        repo_name.clone(),
                        vec![Prp::new(target.name.clone(), repo_name.clone())],
                    )]),
                    ..ProjectMetaChildren::default()
                },
                ..ProjectMetaSpec::default()
            },
        )
        .await
        .unwrap();
    PgPackages
        .replace_meta(
            &mut tx,
            root.id,
            &PackageMetaSpec {
                fields: PackageFields {
                    releasename: Some("released".to_owned()),
                    ..PackageFields::default()
                },
                ..PackageMetaSpec::default()
            },
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let source = preview(&fixture.state, &project.name, &root.name)
        .await
        .unwrap();
    assert_eq!(source.raw_srcmd5, raw_digest);
    assert_ne!(
        source.raw_srcmd5, source.effective_srcmd5,
        "successful build uses the expanded key"
    );
    assert_eq!(source.content_srcmd5, content_digest);
    assert_eq!(source.hops[0].package_id, Some(linked.id));
    assert_eq!(
        source
            .producers
            .iter()
            .map(MultibuildName::as_str)
            .collect::<Vec<_>>(),
        ["root:debug"]
    );
    let release_name: PackageName = "released".parse().unwrap();

    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *tx)
        .await
        .unwrap();
    let input = resolve_target(
        &mut tx,
        &Prpa::new(project.name.clone(), repo_name.clone(), arch.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    let output = resolve_target(
        &mut tx,
        &Prpa::new(target.name.clone(), repo_name, arch.clone()),
    )
    .await
    .unwrap()
    .unwrap();
    let plan = TransferPlan {
        kind: TransferKind::Release,
        source_package_id: root.id,
        source_revision_id: source.revision_id,
        actor: actor.clone(),
        // Repostore verification is not performed in this source-shard test.
        inputs: vec![TransferInput {
            package_id: root.id,
            revision_id: source.revision_id,
            repository_id: input.repository_id,
            arch: arch.clone(),
            producer: "root:debug".parse().unwrap(),
            generation: 1,
            files: vec![InputFile {
                binary_id: 1,
                filename: "artifact.rpm".parse().unwrap(),
                sha256: "1".repeat(64).parse().unwrap(),
            }],
            selection: source.selection.clone(),
        }],
        targets: vec![TransferTarget {
            repository_id: output.repository_id,
            arch,
            producer: "released:debug".parse().unwrap(),
            package_id: None,
            head_id: None,
            generation: 0,
            inputs: vec![0],
            policy_digest: None,
        }],
    };
    let guard = PgTransfers
        .freeze(&mut tx, &plan, TargetSelection::All)
        .await
        .unwrap();
    let facts = freeze(
        &mut tx,
        source,
        &actor,
        vec![ServiceTarget {
            project: target.name.clone(),
            package: Some(release_name.clone()),
        }],
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let transfer = PgTransfers
        .register(pool, plan, guard, facts.clone())
        .await
        .unwrap();
    let lease = PgTransfers
        .claim(pool, transfer.id, "release-test", TRANSFER_LEASE_SECONDS)
        .await
        .unwrap();

    let tree = stage(
        &fixture.state,
        ReleaseTreeRequest {
            attempt: TransferAttempt {
                transfer_id: lease.id,
                attempt: lease.attempt,
                owner: lease.owner.clone(),
            },
            target_project_id: target.id,
        },
    )
    .await
    .unwrap();
    assert_eq!(tree.target_srcmd5, content_digest);
    assert_eq!(
        tree.files
            .iter()
            .map(|file| file.name.as_str())
            .collect::<Vec<_>>(),
        ["_multibuild", "archive"]
    );
    let path = routes::blob_path(&release_name, &file.md5, &file.name).unwrap();
    let reader = fixture.state.volume().open_object(&path).await.unwrap();
    let length = reader.len();
    let bytes = reader
        .range(0, length)
        .await
        .unwrap()
        .try_fold(Vec::new(), |mut bytes, chunk| async move {
            bytes.extend_from_slice(&chunk);
            Ok(bytes)
        })
        .await
        .unwrap();
    assert_eq!(bytes.as_slice(), contents);
    let mut tx = pool.begin().await.unwrap();
    assert!(
        PgPackages
            .get_by_name(&mut tx, target.id, &release_name)
            .await
            .unwrap()
            .is_none()
    );
    revalidate(&mut tx, &transfer, &facts)
        .await
        .expect("unmanaged pending-create destination should still be releasable");
    tx.rollback().await.unwrap();

    let url = ScmUrl::parse("https://git.example.test/destination.git#main").unwrap();
    let mut tx = pool.begin().await.unwrap();
    scm::set_source(&mut tx, target.id, None, &url)
        .await
        .unwrap();
    let result = revalidate(&mut tx, &transfer, &facts).await;
    assert!(
        matches!(result, Err(RevalidationError::ReadOnlyDestination)),
        "project SCM registration should block pending package creation: {result:?}"
    );
    tx.rollback().await.unwrap();

    // Test the roles without an SCM registration or either of the other mutations.
    for role in [YoctoRole::Layer, YoctoRole::Bitbake] {
        let mut tx = pool.begin().await.unwrap();
        yocto_projects::install_role(&mut tx, target.id, role)
            .await
            .unwrap();
        let result = revalidate(&mut tx, &transfer, &facts).await;
        assert!(
            matches!(result, Err(RevalidationError::ReadOnlyDestination)),
            "{role:?} should block pending package creation even without SCM: {result:?}"
        );
        tx.rollback().await.unwrap();
    }

    let changed = fixture
        .upload(
            &upstream,
            &linked,
            file.name,
            Body::from("new linked source"),
        )
        .await;
    fixture
        .commit(&upstream, &linked, CommitTarget::Revision, vec![changed])
        .await;
    let mut tx = pool.begin().await.unwrap();
    assert!(matches!(
        revalidate(&mut tx, &transfer, &facts).await,
        Err(RevalidationError::Transfer(TransferError::Conflict))
    ));
    tx.rollback().await.unwrap();
    fixture.close().await;
}
