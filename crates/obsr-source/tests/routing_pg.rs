mod support;

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::Bytes;
use futures_util::stream;
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as PgKind, ShardMatcher, ShardRule,
    StorageShardRepository,
};
use obsr_db::testing::TestDb;
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_model::types::{FileName, PackageName, ProjectName};
use obsr_proto::capability::CapabilityKeyring;
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::{SrcstoreState, router};
use obsr_storage_client::{
    CatalogFuture, ClientError, ProjectPlacement, ServiceToken, ShardCatalog, ShardEndpoint,
    ShardId, ShardKind, ShardRouter, StorageClient,
};
use tokio::net::TcpListener;

use support::{SERVICE_TOKEN, authenticator, register};

#[tokio::test]
async fn pg_placement_routes_uploads_and_421_invalidates_a_stale_placement() {
    let fixture = TestDb::start().await;
    let db = fixture.db();
    let default_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind default source shard");
    let team_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind team source shard");
    let default_url = format!(
        "http://{}",
        default_listener
            .local_addr()
            .expect("default listener address")
    );
    let team_url = format!(
        "http://{}",
        team_listener.local_addr().expect("team listener address")
    );
    let default_row = register(
        db,
        NewStorageShard {
            kind: PgKind::Src,
            name: "main",
            internal_url: &default_url,
            external_url: "https://storage.test/srcstore/main/",
            default: ShardDefault::Promote,
        },
    )
    .await;
    let team_row = register(
        db,
        NewStorageShard {
            kind: PgKind::Src,
            name: "team",
            internal_url: &team_url,
            external_url: "https://storage.test/srcstore/team/",
            default: ShardDefault::Keep,
        },
    )
    .await;
    let repo = register(
        db,
        NewStorageShard {
            kind: PgKind::Repo,
            name: "main",
            internal_url: "http://repostore.test",
            external_url: "https://storage.test/repostore/main/",
            default: ShardDefault::Promote,
        },
    )
    .await;

    let default_project: ProjectName = "Factory".parse().expect("default-routed project");
    let team_project: ProjectName = "Team:Tools".parse().expect("team-routed project");
    let mut tx = db.pool().begin().await.expect("begin placement setup");
    PgStorageShards
        .replace_rules(
            &mut tx,
            PgKind::Src,
            &[ShardRule {
                matcher: ShardMatcher::Prefix("Team:"),
                shard_id: team_row.id,
            }],
        )
        .await
        .expect("route team projects");
    for name in [&default_project, &team_project] {
        PgProjects
            .create(&mut tx, name)
            .await
            .expect("create routed project");
    }
    // Replacing a rule must not move an existing project.
    PgStorageShards
        .replace_rules(&mut tx, PgKind::Src, &[])
        .await
        .expect("clear creation-time rules");
    tx.commit()
        .await
        .expect("persist projects and changed rules");

    let catalog = PgShardCatalog::new(db.clone());
    assert_eq!(
        catalog
            .placement(&team_project)
            .await
            .expect("read project placement"),
        Some(ProjectPlacement {
            src: ShardId(team_row.id),
            repo: ShardId(repo.id),
        })
    );
    let missing = "Missing".parse().expect("absent project name");
    assert!(
        catalog
            .placement(&missing)
            .await
            .expect("read absent project placement")
            .is_none()
    );

    let endpoints = catalog
        .endpoints()
        .await
        .expect("load registered storage endpoints");
    let get_endpoint = |id| {
        endpoints
            .iter()
            .find(|endpoint| endpoint.id == ShardId(id))
            .expect("registered endpoint")
    };
    let default = get_endpoint(default_row.id);
    let team = get_endpoint(team_row.id);
    assert_eq!(get_endpoint(repo.id).kind, ShardKind::Repository);
    let default_dir = tempfile::tempdir().expect("default temp volume");
    let team_dir = tempfile::tempdir().expect("team temp volume");
    let empty_keyring = CapabilityKeyring::from_pem_entries(std::iter::empty::<(&str, &str)>())
        .expect("service-only fixture keyring");
    let auth = authenticator(empty_keyring);
    let default_volume = Volume::open(
        default_dir.path(),
        VolumeIdentity::new("src", default.id),
        VolumeOptions::default(),
    )
    .await
    .expect("open default volume");
    let team_volume = Volume::open(
        team_dir.path(),
        VolumeIdentity::new("src", team.id),
        VolumeOptions::default(),
    )
    .await
    .expect("open team volume");
    let default_app = router(
        SrcstoreState::new(default_volume, default, db.clone(), auth.clone())
            .expect("default router state"),
    );
    let team_app =
        router(SrcstoreState::new(team_volume, team, db.clone(), auth).expect("team router state"));
    let default_server = tokio::spawn(async move {
        axum::serve(default_listener, default_app)
            .await
            .expect("serve default srcstore");
    });
    let team_server = tokio::spawn(async move {
        axum::serve(team_listener, team_app)
            .await
            .expect("serve team srcstore");
    });

    let token_file = tempfile::NamedTempFile::new().expect("temp service token file");
    std::fs::write(token_file.path(), SERVICE_TOKEN).expect("write service token");
    let client = StorageClient::new(
        ShardRouter::new(Arc::new(catalog.clone())),
        ServiceToken::new(token_file.path()),
    )
    .expect("storage client");
    let package: PackageName = "shared"
        .parse()
        .expect("same package name in both projects");
    let name: FileName = "source.txt".parse().expect("file name");
    for (project, expected, other, data) in [
        (
            &default_project,
            default_dir.path(),
            team_dir.path(),
            b"default data".as_slice(),
        ),
        (
            &team_project,
            team_dir.path(),
            default_dir.path(),
            b"team data".as_slice(),
        ),
    ] {
        let written = client
            .put_source_blob(project, &package, &name, payload(data), None)
            .await
            .expect("route storage upload");
        let relative_path = format!("sources/{package}/{}-{name}", written.md5);
        assert_eq!(
            std::fs::read(expected.join(&relative_path)).expect("file on assigned volume"),
            data
        );
        assert!(
            !other.join(relative_path).exists(),
            "upload for {project} leaked to another shard"
        );
    }

    let stale = InitiallyStalePlacement {
        actual: catalog,
        project: team_project.clone(),
        wrong_src: default.id,
        first_lookup: AtomicBool::new(true),
    };
    let stale_client = StorageClient::new(
        ShardRouter::new(Arc::new(stale)),
        ServiceToken::new(token_file.path()),
    )
    .expect("client with stale routing");
    let retry_name: FileName = "retry.txt".parse().expect("retry file name");
    let rejected = stale_client
        .put_source_blob(
            &team_project,
            &package,
            &retry_name,
            payload(b"retry"),
            None,
        )
        .await;
    assert!(
        matches!(rejected, Err(ClientError::Misdirected)),
        "wrong shard must reject the request without client replay"
    );
    let accepted = stale_client
        .put_source_blob(
            &team_project,
            &package,
            &retry_name,
            payload(b"retry"),
            None,
        )
        .await
        .expect("retry after placement invalidation");
    let relative = format!("sources/{package}/{}-{retry_name}", accepted.md5);
    assert!(
        !default_dir.path().join(&relative).exists(),
        "421 must not publish any object"
    );
    assert_eq!(
        std::fs::read(team_dir.path().join(relative)).expect("retry file on the owning shard"),
        b"retry"
    );

    default_server.abort();
    team_server.abort();
    let _ = tokio::join!(default_server, team_server);
    fixture.close().await;
}

fn payload(
    data: &'static [u8],
) -> impl futures_util::TryStream<Ok = Bytes, Error = Infallible> + Send {
    stream::once(async move { Ok(Bytes::from_static(data)) })
}

struct InitiallyStalePlacement {
    actual: PgShardCatalog,
    project: ProjectName,
    wrong_src: ShardId,
    first_lookup: AtomicBool,
}

impl ShardCatalog for InitiallyStalePlacement {
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>> {
        self.actual.endpoints()
    }

    fn placement<'a>(
        &'a self,
        name: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>> {
        Box::pin(async move {
            let mut placement = self.actual.placement(name).await?;
            if name == &self.project
                && let Some(placement) = &mut placement
                && self.first_lookup.swap(false, Ordering::Relaxed)
            {
                placement.src = self.wrong_src;
            }
            Ok(placement)
        })
    }
}
