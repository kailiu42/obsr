use obsr_db::pool::Db;
use obsr_db::storage::{NewStorageShard, PgStorageShards, StorageShard, StorageShardRepository};
use obsr_proto::capability::CapabilityKeyring;
use obsr_storage_client::server::auth::{
    AuthError, CallerAuthenticator, ServiceTokenVerifier, Verification,
};

pub const SERVICE_TOKEN: &str = "srcstore-test-service";

pub fn authenticator(keyring: CapabilityKeyring) -> CallerAuthenticator {
    CallerAuthenticator::new(keyring, FixtureService)
}

struct FixtureService;

impl ServiceTokenVerifier for FixtureService {
    fn verify<'a>(&'a self, bearer: &'a str) -> Verification<'a> {
        Box::pin(async move {
            if bearer == SERVICE_TOKEN {
                Ok(())
            } else {
                Err(AuthError::InvalidToken)
            }
        })
    }
}

pub async fn register(db: &Db, shard: NewStorageShard<'_>) -> StorageShard {
    let mut tx = db.pool().begin().await.expect("begin shard registration");
    let shard = PgStorageShards
        .register_shard(&mut tx, shard)
        .await
        .expect("register test shard");
    tx.commit().await.expect("commit shard registration");
    shard
}
