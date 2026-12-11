use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use obsr_model::types::ProjectName;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;

use crate::{ShardEndpoint, ShardId, ShardKind};

/// Catalog lookup failed; the original adapter error is retained as its source.
#[derive(Debug, Error)]
#[error("storage shard catalog lookup failed")]
pub struct CatalogError(#[source] Box<dyn StdError + Send + Sync>);

impl CatalogError {
    /// Wraps an adapter error without adding a dependency on its implementation.
    #[must_use]
    pub fn new(error: impl StdError + Send + Sync + 'static) -> Self {
        Self(Box::new(error))
    }
}

/// A catalog operation borrowing the catalog (and optionally a project name).
pub type CatalogFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, CatalogError>> + Send + 'a>>;

/// The two persisted storage assignments of a project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectPlacement {
    /// Source shard.
    pub src: ShardId,
    /// Binary repository shard.
    pub repo: ShardId,
}

impl ProjectPlacement {
    fn for_kind(self, kind: ShardKind) -> ShardId {
        match kind {
            ShardKind::Source => self.src,
            ShardKind::Repository => self.repo,
        }
    }
}

/// Supplies endpoint addresses and existing project assignments.
pub trait ShardCatalog: Send + Sync {
    /// Loads a complete snapshot of registered shards.
    fn endpoints(&self) -> CatalogFuture<'_, Vec<ShardEndpoint>>;

    /// Loads the persisted assignment, or `None` if the project is absent.
    fn placement<'a>(
        &'a self,
        project: &'a ProjectName,
    ) -> CatalogFuture<'a, Option<ProjectPlacement>>;
}

/// Refresh and capacity settings for a shard router.
#[derive(Debug, Clone, Copy)]
pub struct RoutingOptions {
    /// Time before the registered endpoint snapshot is refreshed.
    pub endpoint_ttl: Duration,
    /// Time before an existing project assignment is refreshed.
    pub placement_ttl: Duration,
    /// Maximum cached assignments; zero disables placement caching.
    pub placement_capacity: usize,
}

impl Default for RoutingOptions {
    fn default() -> Self {
        Self {
            endpoint_ttl: Duration::from_secs(60),
            placement_ttl: Duration::from_secs(10 * 60),
            placement_capacity: 4096,
        }
    }
}

/// No endpoint could be resolved for a storage request.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum RoutingError {
    /// The catalog could not supply the requested routing data.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
    /// No placement exists for the requested project.
    #[error("project has no storage assignment")]
    UnknownProject,
    /// The endpoint could not be found after consulting the catalog.
    #[error("unknown {kind} storage shard {id}")]
    UnknownShard {
        /// Service owning the shard.
        kind: ShardKind,
        /// Unknown identifier.
        id: ShardId,
    },
}

/// Resolves projects and shard identities using independent, shared TTL caches.
#[derive(Clone)]
pub struct ShardRouter {
    inner: Arc<RouterInner>,
}

impl std::fmt::Debug for ShardRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardRouter")
            .field("options", &self.inner.options)
            .finish_non_exhaustive()
    }
}

struct RouterInner {
    catalog: Arc<dyn ShardCatalog>,
    options: RoutingOptions,
    endpoints: Mutex<Option<EndpointSnapshot>>,
    placements: RwLock<Placements>,
}

type EndpointKey = (ShardKind, ShardId);

struct EndpointSnapshot {
    loaded: Instant,
    endpoints: HashMap<EndpointKey, Arc<ShardEndpoint>>,
}

#[derive(Default)]
struct Placements {
    entries: HashMap<ProjectName, (Instant, ProjectPlacement)>,
    // An invalidation must not let an already in-flight lookup repopulate stale data.
    revision: u64,
}

impl ShardRouter {
    /// Creates a lazily loaded router with the protocol's standard cache settings.
    #[must_use]
    pub fn new(catalog: Arc<dyn ShardCatalog>) -> Self {
        Self::with_options(catalog, RoutingOptions::default())
    }

    /// Creates a lazily loaded router with explicit cache settings.
    #[must_use]
    pub fn with_options(catalog: Arc<dyn ShardCatalog>, options: RoutingOptions) -> Self {
        Self {
            inner: Arc::new(RouterInner {
                catalog,
                options,
                endpoints: Mutex::new(None),
                placements: RwLock::new(Placements::default()),
            }),
        }
    }

    /// Resolves the persisted assignment for `project` and the requested shard kind.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError`] if the project or endpoint is absent, or if its lookup fails.
    pub async fn route(
        &self,
        project: &ProjectName,
        kind: ShardKind,
    ) -> Result<Arc<ShardEndpoint>, RoutingError> {
        let placement = self.placement(project).await?;
        self.endpoint(kind, placement.for_kind(kind)).await
    }

    /// Resolves a shard, refreshing once on an expired snapshot or an unknown identity.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError`] if the shard does not exist or the catalog lookup fails.
    pub async fn endpoint(
        &self,
        kind: ShardKind,
        id: ShardId,
    ) -> Result<Arc<ShardEndpoint>, RoutingError> {
        let mut cached = self.inner.endpoints.lock().await;
        let key = (kind, id);
        if let Some(snapshot) = cached.as_ref()
            && snapshot.loaded.elapsed() < self.inner.options.endpoint_ttl
            && let Some(endpoint) = snapshot.endpoints.get(&key)
        {
            return Ok(Arc::clone(endpoint));
        }
        let snapshot = self.load_endpoints().await?;
        let endpoint = snapshot.endpoints.get(&key).cloned();
        *cached = Some(snapshot);
        endpoint.ok_or(RoutingError::UnknownShard { kind, id })
    }

    /// Removes the cached assignment so the next lookup consults the catalog.
    pub async fn invalidate(&self, project: &ProjectName) {
        let mut placements = self.inner.placements.write().await;
        placements.entries.remove(project);
        placements.revision = placements.revision.wrapping_add(1);
    }

    pub(crate) async fn invalidate_endpoints(&self) {
        *self.inner.endpoints.lock().await = None;
    }

    async fn placement(&self, project: &ProjectName) -> Result<ProjectPlacement, RoutingError> {
        let revision = {
            let cached = self.inner.placements.read().await;
            if let Some(&(loaded, placement)) = cached.entries.get(project)
                && loaded.elapsed() < self.inner.options.placement_ttl
            {
                return Ok(placement);
            }
            cached.revision
        };
        // Negative lookups are not cached: a newly created project is immediately routable.
        let placement = self
            .inner
            .catalog
            .placement(project)
            .await?
            .ok_or(RoutingError::UnknownProject)?;
        let capacity = self.inner.options.placement_capacity;
        if capacity != 0 {
            let mut cached = self.inner.placements.write().await;
            if cached.revision == revision {
                let entries = &mut cached.entries;
                if entries.len() == capacity && !entries.contains_key(project) {
                    // TTL controls freshness, not eviction order. Do not scan or sort the cache.
                    entries.extract_if(|_, _| true).next();
                }
                entries.insert(project.clone(), (Instant::now(), placement));
            }
        }
        Ok(placement)
    }

    async fn load_endpoints(&self) -> Result<EndpointSnapshot, CatalogError> {
        let endpoints = self
            .inner
            .catalog
            .endpoints()
            .await?
            .into_iter()
            .map(|endpoint| ((endpoint.kind, endpoint.id), Arc::new(endpoint)))
            .collect();
        Ok(EndpointSnapshot {
            loaded: Instant::now(),
            endpoints,
        })
    }
}
