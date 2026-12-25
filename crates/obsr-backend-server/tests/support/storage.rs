use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use axum::Router;
use obsr_db::pool::Db;
use obsr_db::storage::{
    NewStorageShard, PgStorageShards, ShardDefault, ShardKind as DbShardKind,
    StorageShardRepository as _,
};
use obsr_filestore::{Volume, VolumeIdentity, VolumeOptions};
use obsr_proto::capability::CapabilityKeyring;
use obsr_repostore::{Repostore, VolumeSettings};
use obsr_source::placement::PgShardCatalog;
use obsr_source::srcstore::SrcstoreState;
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification,
};
use obsr_storage_client::{
    ServiceToken, ShardEndpoint, ShardId, ShardKind, ShardRouter, StorageClient,
};
use sqlx::PgTransaction;
use tokio::fs;
use tokio::net::TcpListener;

use crate::fixture_server::Server;

pub(crate) fn serve_http(listener: TcpListener, router: Router) -> Server {
    Server::spawn(|stop| async move {
        axum::serve(listener, router)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await?;
        Ok(())
    })
}

pub(crate) async fn register_shard(
    tx: &mut PgTransaction<'_>,
    shard: NewStorageShard<'_>,
) -> Result<ShardEndpoint> {
    let kind = match shard.kind {
        DbShardKind::Src => ShardKind::Source,
        DbShardKind::Repo => ShardKind::Repository,
    };
    let internal_url = shard.internal_url.parse()?;
    let external_url = shard.external_url.parse()?;
    let shard = PgStorageShards.register_shard(tx, shard).await?;
    Ok(ShardEndpoint {
        kind,
        id: ShardId(shard.id),
        name: shard.name,
        internal_url,
        external_url,
    })
}

pub(crate) async fn bind_shard(
    tx: &mut PgTransaction<'_>,
    kind: DbShardKind,
    name: &str,
    default: ShardDefault,
) -> Result<(TcpListener, ShardEndpoint)> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let url = format!("http://{}/", listener.local_addr()?);
    let endpoint = register_shard(
        tx,
        NewStorageShard {
            kind,
            name,
            internal_url: &url,
            external_url: &url,
            default,
        },
    )
    .await?;
    Ok((listener, endpoint))
}

async fn open_volume(root: &Path, endpoint: &ShardEndpoint) -> Result<Volume> {
    fs::create_dir(root).await?;
    Ok(Volume::open(
        root,
        VolumeIdentity::new(endpoint.kind.to_string(), &endpoint.name),
        VolumeOptions::default(),
    )
    .await?)
}

pub(crate) async fn open_repo(
    root: &Path,
    endpoint: &ShardEndpoint,
    db: &Db,
    auth: CallerAuthenticator,
    pesign: obsr_config::components::PesignPolicy,
) -> Result<Repostore> {
    Repostore::open(
        open_volume(root, endpoint).await?,
        endpoint,
        db.clone(),
        auth,
        VolumeSettings {
            root: root.to_owned(),
            max_object_bytes: 12 * 1024 * 1024,
            evidence: None,
            pesign,
            plan_cache: None,
        },
    )
    .await
}

pub(crate) async fn open_source(
    root: &Path,
    endpoint: &ShardEndpoint,
    db: &Db,
    auth: CallerAuthenticator,
    storage: StorageClient,
) -> Result<SrcstoreState> {
    Ok(SrcstoreState::new(
        open_volume(root, endpoint).await?,
        endpoint,
        db.clone(),
        auth,
    )?
    .with_peer_storage(storage))
}

pub(crate) fn authenticator(token: &str) -> Result<CallerAuthenticator> {
    Ok(CallerAuthenticator::new(
        CapabilityKeyring::from_pem_entries([] as [(&str, &str); 0])?,
        RepositoryService(token.into()),
    ))
}

pub(crate) fn peer_storage(db: &Db, path: &Path, token: &str) -> Result<StorageClient> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(token.as_bytes())?;
    Ok(StorageClient::new(
        ShardRouter::new(Arc::new(PgShardCatalog::new(db.clone()))),
        ServiceToken::new(path.to_owned()),
    )?)
}

struct RepositoryService(Arc<str>);

impl ServiceTokenVerifier for RepositoryService {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == &*self.0 {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        })
    }
}
