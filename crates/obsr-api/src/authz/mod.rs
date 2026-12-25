//! Authorization of OBS projects, packages, attributes, and build artifacts.
//!
//! PostgreSQL is authoritative. Writers must call [`Authz::commit_and_invalidate`]
//! after changing roles, memberships, suspensions, flags, or project/package
//! existence. Each request pins the cache generation before reading policy facts.

mod authorized;
mod cache;
mod denial;
mod facts;
mod flags;
mod permission;
mod policy;
pub mod protection;
pub(crate) mod resource_policy;
mod store;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod transaction_tests;

use std::{fmt, future::Future, sync::Arc, time::Duration};

use moka::future::Cache as LocalCache;
use obsr_db::config::{Configuration, ConfigurationRepository, PgConfiguration};
use obsr_db::redis::Redis;
use obsr_db::source::{
    meta::RepositorySpec,
    packages::{Package, PackageError, PackageRepository, PgPackages},
    projects::{PgProjects, Project, ProjectError, ProjectRepository},
};
use obsr_model::types::{GlobalRole, Login, PackageName, ProjectName};
use serde::{Serialize, de::DeserializeOwned};
use sqlx::{PgConnection, PgPool, PgTransaction};
use uuid::Uuid;

use crate::{auth::Principal, error::ApiError};
use cache::Cache;
use facts::{ProjectFacts, SubjectFacts};

pub use authorized::{Authorized, CreatePackage, CreateProject, ModifyPackage, ModifyProject};
pub use denial::Denial;
pub(crate) use policy::AttributeContainer;
pub use policy::{LockMode, PackageScope, ProjectScope};

const SETTINGS_TTL: Duration = Duration::from_secs(30);

tokio::task_local! {
    static UNCACHED_READ: ();
}

/// Result of looking up a live package under the subject's source-read policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackageRead {
    /// The project does not exist or is not visible to the subject.
    Hidden,
    /// No live package with this name was found in the visible project.
    Absent,
    /// The package exists in a visible project, but its sources are protected from the subject.
    Denied,
    /// The subject can read the sources of the package with this ID.
    Readable(i64),
}

/// Request-scoped identity whose privileges have been loaded by the authorization layer.
#[derive(Clone)]
pub struct Subject {
    facts: Option<Arc<SubjectFacts>>,
    generation: Option<Uuid>,
}

impl fmt::Debug for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Subject")
            .field("user_id", &self.user_id())
            .finish_non_exhaustive()
    }
}

impl Subject {
    pub(crate) const fn public() -> Self {
        Self {
            facts: None,
            generation: None,
        }
    }

    /// Keep the request's identity but read policy facts from PostgreSQL.
    pub(crate) fn uncached(&self) -> Self {
        Self {
            facts: self.facts.clone(),
            generation: None,
        }
    }

    /// Resolves a source-readable package on the caller's connection without using cached facts.
    pub(crate) async fn readable_package(
        &self,
        conn: &mut PgConnection,
        project: &ProjectName,
        name: &PackageName,
    ) -> Result<Option<i64>, ApiError> {
        Ok(match self.package_read(conn, project, name).await? {
            PackageRead::Readable(id) => Some(id),
            PackageRead::Hidden | PackageRead::Absent | PackageRead::Denied => None,
        })
    }

    /// Classifies a package lookup using uncached policy facts on the caller's connection.
    ///
    /// # Errors
    ///
    /// Returns lookup errors and policy denials other than protected-source access.
    pub(crate) async fn package_read(
        &self,
        conn: &mut PgConnection,
        project: &ProjectName,
        name: &PackageName,
    ) -> Result<PackageRead, ApiError> {
        let Some(target) = store::project_on_connection(conn, project).await? else {
            return Ok(PackageRead::Hidden);
        };
        if !policy::visible(self, &target) {
            return Ok(PackageRead::Hidden);
        }
        let Some(package) = PgPackages
            .get_by_name(conn, target.id, name)
            .await
            .map_err(ApiError::internal)?
        else {
            return Ok(PackageRead::Absent);
        };
        let id = package.id;
        let facts = match store::load_package(conn, package).await {
            Ok(facts) => facts,
            Err(PackageError::NotFound) => return Ok(PackageRead::Absent),
            Err(error) => return Err(ApiError::internal(error)),
        };
        let mut chain = vec![target];
        for parent in ancestor_names(project) {
            if let Some(parent) = store::project_on_connection(conn, &parent).await? {
                chain.push(parent);
            }
        }
        match PackageScope::new(self, chain, facts).source_access() {
            Ok(()) => Ok(PackageRead::Readable(id)),
            Err(Denial::SourceAccess) => Ok(PackageRead::Denied),
            Err(error) => Err(error.into()),
        }
    }

    /// Returns the local account ID, if authenticated.
    pub fn user_id(&self) -> Option<i64> {
        self.facts.as_ref().map(|facts| facts.user_id)
    }

    /// Returns the local login used to audit a write on behalf of this subject.
    pub(crate) fn login(&self) -> Option<&Login> {
        self.facts.as_ref().map(|facts| &facts.login)
    }

    pub(crate) fn global_roles(&self) -> &[GlobalRole] {
        self.facts.as_ref().map_or(&[], |facts| &facts.global_roles)
    }

    /// Reports whether the account has the current instance-wide `Admin` role.
    pub fn is_admin(&self) -> bool {
        self.facts
            .as_ref()
            .is_some_and(|facts| !facts.suspended && permission::is_admin(facts))
    }

    /// Loads policy facts by stable owner ID after admission has locked the account.
    pub(crate) async fn for_owner(conn: &mut PgConnection, owner_id: i64) -> Result<Self, Denial> {
        let facts = store::subject_by_id(conn, owner_id)
            .await
            .map_err(|_| Denial::Unavailable)?
            .filter(|facts| !facts.suspended)
            .ok_or(Denial::InactiveUser)?;
        Ok(Self {
            facts: Some(Arc::new(facts)),
            generation: None,
        })
    }

    /// Loads project policy from a caller-owned snapshot without taking row locks.
    pub(crate) async fn project_snapshot(
        &self,
        conn: &mut PgConnection,
        name: &ProjectName,
    ) -> Result<ProjectScope<'_>, Denial> {
        let target = store::project_on_connection(conn, name)
            .await
            .map_err(|_| Denial::Unavailable)?
            .filter(|target| policy::visible(self, target))
            .ok_or_else(|| Denial::UnknownProject(name.clone()))?;
        let mut chain = vec![target];
        for parent in ancestor_names(name) {
            if let Some(facts) = store::project_on_connection(conn, &parent)
                .await
                .map_err(|_| Denial::Unavailable)?
            {
                chain.push(facts);
            }
        }
        Ok(ProjectScope::new(self, chain))
    }

    /// Loads policy and configured repositories for a project already locked in `tx`.
    pub(crate) async fn project_in(
        &self,
        tx: &mut PgTransaction<'_>,
        project: Project,
    ) -> Result<(ProjectScope<'_>, Vec<RepositorySpec>), Denial> {
        let mut meta = PgProjects
            .load_meta(tx, project.id)
            .await
            .map_err(|error| match error {
                ProjectError::NotFound => Denial::UnknownProject(project.name.clone()),
                _ => Denial::Unavailable,
            })?
            .children;
        let repositories = std::mem::take(&mut meta.repositories);
        let target = store::project_facts(project, meta);
        if !policy::visible(self, &target) {
            return Err(Denial::UnknownProject(target.name));
        }
        let mut chain = Vec::new();
        // Ancestor roles can grant modification rights. Keep their metadata
        // stable until admission commits, just like the target's metadata.
        for parent in ancestor_names(&target.name) {
            if let Some(facts) = store::locked_ancestor(tx, &parent)
                .await
                .map_err(|_| Denial::Unavailable)?
            {
                chain.push(facts);
            }
        }
        chain.insert(0, target);
        Ok((ProjectScope::new(self, chain), repositories))
    }
}

impl<'subject> ProjectScope<'subject> {
    /// Loads the policy of the package already locked in the project's transaction.
    pub(crate) async fn package_in(
        self,
        conn: &mut PgConnection,
        package: Package,
    ) -> Result<PackageScope<'subject>, Denial> {
        let facts = store::load_package(conn, package)
            .await
            .map_err(|_| Denial::Unavailable)?;
        Ok(PackageScope::from_project(self, facts))
    }
}

/// Resolves authorization scopes from the instance's repositories and optional cache.
#[derive(Clone)]
pub struct Authz(Arc<Inner>);

struct Inner {
    pool: PgPool,
    cache: Cache,
    settings: LocalCache<(), Arc<Configuration>>,
}

impl fmt::Debug for Authz {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Authz").finish_non_exhaustive()
    }
}

impl Authz {
    /// Uses PostgreSQL directly when no cache client is supplied or Valkey is unreachable.
    pub fn new(pool: PgPool, cache: Option<Redis>) -> Self {
        Self(Arc::new(Inner {
            pool,
            cache: Cache::new(cache),
            settings: LocalCache::builder()
                .max_capacity(1)
                .time_to_live(SETTINGS_TTL)
                .build(),
        }))
    }

    pub(crate) async fn settings(&self) -> Result<Arc<Configuration>, ApiError> {
        self.0
            .settings
            .try_get_with((), async {
                let mut connection = self.0.pool.acquire().await.map_err(anyhow::Error::from)?;
                Ok::<_, anyhow::Error>(Arc::new(PgConfiguration.get(&mut connection).await?))
            })
            .await
            .map_err(ApiError::internal)
    }

    /// Drops this replica's cached settings after a configuration commit.
    pub(crate) async fn invalidate_settings(&self) {
        self.0.settings.invalidate(&()).await;
    }

    pub(crate) async fn subject(&self, principal: &Principal) -> Result<Subject, ApiError> {
        if UNCACHED_READ.try_with(|()| ()).is_ok() {
            return self.subject_uncached(principal).await;
        }
        let generation = self.0.cache.generation().await;
        self.subject_with_generation(principal, generation).await
    }

    /// A bounded MCP request must not reintroduce a cached generation when an
    /// existing handler resolves its principal again.
    pub(crate) async fn uncached_read<T>(read: impl Future<Output = T>) -> T {
        UNCACHED_READ.scope((), read).await
    }

    /// Re-read policy facts after waiting for a metadata write lock. The
    /// generation pinned by the request may predate the previous writer.
    pub(crate) async fn subject_uncached(
        &self,
        principal: &Principal,
    ) -> Result<Subject, ApiError> {
        self.subject_with_generation(principal, None).await
    }

    async fn subject_with_generation(
        &self,
        principal: &Principal,
        generation: Option<Uuid>,
    ) -> Result<Subject, ApiError> {
        let facts = match principal {
            Principal::Anonymous => None,
            Principal::User { user_id, login, .. } => {
                let facts = self
                    .facts(
                        generation,
                        || format!("usr:{user_id}"),
                        store::subject(&self.0.pool, login),
                    )
                    .await?;
                let Some(facts) = facts else {
                    return Err(Denial::InactiveUser.into());
                };
                if facts.suspended || facts.user_id != *user_id {
                    return Err(Denial::InactiveUser.into());
                }
                Some(Arc::new(facts))
            }
        };
        Ok(Subject { facts, generation })
    }

    /// Loads a visible project without disclosing hidden projects.
    ///
    /// # Errors
    ///
    /// Returns a denial if the project is absent, hidden, or cannot be loaded.
    pub async fn project<'subject>(
        &self,
        subject: &'subject Subject,
        name: &ProjectName,
    ) -> Result<ProjectScope<'subject>, Denial> {
        let target = self.visible_project(subject, name).await?;
        let mut chain = vec![target];
        self.ancestors(subject, name, &mut chain).await?;
        Ok(ProjectScope::new(subject, chain))
    }

    /// Loads a package and its owning project's authorization scope.
    ///
    /// # Errors
    ///
    /// Returns a denial if the project is not visible, the package is absent,
    /// or its policy data cannot be loaded.
    pub async fn package<'subject>(
        &self,
        subject: &'subject Subject,
        project: &ProjectName,
        package: &PackageName,
    ) -> Result<PackageScope<'subject>, Denial> {
        let target = self.visible_project(subject, project).await?;
        let package_facts = self
            .facts(
                subject.generation,
                || format!("pkg:{}:{package}", target.id),
                store::package(&self.0.pool, target.id, package),
            )
            .await
            .map_err(|_| Denial::Unavailable)?
            .ok_or_else(|| Denial::UnknownPackage {
                project: project.clone(),
                package: package.clone(),
            })?;
        let mut chain = vec![target];
        self.ancestors(subject, project, &mut chain).await?;
        Ok(PackageScope::new(subject, chain, package_facts))
    }

    /// Authorizes creation at the requested project name.
    ///
    /// # Errors
    ///
    /// Returns a denial when creation is not allowed or required policy data is unavailable.
    pub async fn create_project(
        &self,
        subject: &Subject,
        name: &ProjectName,
    ) -> Result<Authorized<CreateProject>, Denial> {
        let mut chain = Vec::new();
        let settings = self.settings().await.map_err(|_| Denial::Unavailable)?;
        self.ancestors(subject, name, &mut chain).await?;
        policy::create_project(subject, name, &chain, &settings)
    }

    /// Commits an authorization-affecting write before rotating the cache generation.
    ///
    /// # Errors
    ///
    /// Returns the PostgreSQL commit error; cache failures do not undo a successful
    /// commit. Cached facts expire after at most their remaining TTL.
    pub async fn commit_and_invalidate(&self, tx: PgTransaction<'_>) -> Result<(), sqlx::Error> {
        tx.commit().await?;
        self.invalidate().await;
        Ok(())
    }

    /// Rotates the cache generation after an authorization-affecting commit.
    pub async fn invalidate(&self) {
        self.0.cache.invalidate().await;
    }

    async fn visible_project(
        &self,
        subject: &Subject,
        name: &ProjectName,
    ) -> Result<ProjectFacts, Denial> {
        self.project_facts(subject, name)
            .await?
            .filter(|facts| policy::visible(subject, facts))
            .ok_or_else(|| Denial::UnknownProject(name.clone()))
    }

    async fn project_facts(
        &self,
        subject: &Subject,
        name: &ProjectName,
    ) -> Result<Option<ProjectFacts>, Denial> {
        self.facts(
            subject.generation,
            || format!("prj:{name}"),
            store::project(&self.0.pool, name),
        )
        .await
        .map_err(|_| Denial::Unavailable)
    }

    async fn ancestors(
        &self,
        subject: &Subject,
        name: &ProjectName,
        chain: &mut Vec<ProjectFacts>,
    ) -> Result<(), Denial> {
        for parent in ancestor_names(name) {
            if let Some(facts) = self.project_facts(subject, &parent).await? {
                chain.push(facts);
            }
        }
        Ok(())
    }

    async fn facts<T: Serialize + DeserializeOwned>(
        &self,
        generation: Option<Uuid>,
        key: impl FnOnce() -> String,
        load: impl Future<Output = Result<T, ApiError>>,
    ) -> Result<T, ApiError> {
        let Some(generation) = generation else {
            return load.await;
        };
        let key = key();
        if let Some(facts) = self.0.cache.get(generation, &key).await {
            return Ok(facts);
        }
        let facts = load.await?;
        self.0.cache.put(generation, &key, &facts).await;
        Ok(facts)
    }
}

fn ancestor_names(name: &ProjectName) -> impl Iterator<Item = ProjectName> + use<'_> {
    name.parents().filter_map(|prefix| prefix.parse().ok())
}
