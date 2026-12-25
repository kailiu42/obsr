//! Registration, routing rules, and persisted assignments for storage shards.

mod shards;

pub(crate) use shards::resolve_project_shards;
pub use shards::{
    CacheShard, NewCacheShard, NewStorageShard, PgStorageShards, ProjectShards, ShardDefault,
    ShardError, ShardKind, ShardMatcher, ShardRule, StorageShard, StorageShardRepository,
};
