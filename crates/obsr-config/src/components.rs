//! Configuration roots for individual OBSR deployment roles.

mod admin;
mod api;
mod cachestore;
mod dispatcher;
mod pesign;
mod publisher;
mod scheduler;
mod signer;
mod storage;

pub use admin::AdminConfig;
pub use api::{
    ApiConfig, ApiSettings, ApiYoctoConfig, BuildInfoClientConfig, CursorKeys, McpConfig,
    McpDevDatabaseConfig, McpDevDebugConfig, McpDevKubernetesConfig, OwnerSearchLimits,
    RateLimitConfig, RateLimitQuota, SignerClientConfig,
};
pub use cachestore::{CacheGcConfig, CacheStorageConfig, CachestoreConfig, CachestoreTlsConfig};
pub use dispatcher::{
    DispatcherConfig, DispatcherSettings, DispatcherTlsConfig, DispatcherYoctoConfig,
    PoolSizingConfig, SizingDimension, SizingSettings, YoctoDomainConcurrency,
};
pub use pesign::PesignPolicy;
pub use publisher::{PublisherConfig, PublisherSettings};
pub use scheduler::{
    BuildInfoAuthConfig, BuildInfoServerConfig, SchedulerConfig, SchedulerSettings,
    SchedulerYoctoConfig, YoctoExecutorConfig,
};
pub use signer::{KeyBackend, SignerAuthConfig, SignerConfig, SignerSettings};
pub use storage::{
    LayerLimitsConfig, RepostoreConfig, RepostoreEvidenceConfig, RepostorePlanCacheConfig,
    ScmsyncConfig, SrcstoreConfig, StorageConfig,
};
