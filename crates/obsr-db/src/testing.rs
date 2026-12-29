//! Isolated real-service fixtures and fault-injection hooks for integration tests.
//! Register new container images in `.github/test-images.txt` so CI pulls them with retries before tests.

use std::env;
use std::fmt;
use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use sqlx::Postgres;
use sqlx::migrate::MigrateDatabase;
use testcontainers_modules::postgres::Postgres as PostgresImage;
use testcontainers_modules::testcontainers::{ContainerAsync, ImageExt};
use tokio::io::AsyncBufRead;
use url::Url;

use crate::migrate;
use crate::pool::{Db, DbOptions};

mod certs;
pub(crate) mod container;
mod lease;
#[cfg(feature = "redis")]
mod redis_tls;
mod session;
mod tls;
mod transitions;

#[cfg(feature = "redis")]
pub use crate::redis::testing::TestRedis;
pub use lease::{
    expire_build_job_badhost, expire_build_job_lease, expire_sign_task_lease,
    seed_scheduled_build_job, worker_badhost_generation,
};
#[cfg(feature = "redis")]
pub use redis_tls::TestRedisTls;
pub use session::terminate_advisory_lock_holder;
pub use transitions::{RecordedTransition, TransitionRecorder};

/// Valid pinned execution data for tests that do not need real source snapshots.
#[must_use]
pub fn yocto_execution() -> obsr_model::yocto::YoctoExecution {
    use obsr_model::yocto::{YoctoExecution, YoctoRelease, YoctoSnapshotRef};

    let context_digest = "a".repeat(64);
    YoctoExecution {
        release: YoctoRelease::Scarthgap,
        executor_image: format!("sha256:{context_digest}"),
        context_digest: context_digest.parse().expect("fixture digest"),
        bitbake: YoctoSnapshotRef {
            project: "obsr:bitbake".parse().expect("fixture project"),
            snapshot_id: 1,
            commit: "a".repeat(40).parse().expect("fixture commit"),
        },
        core_project: None,
        layers: Vec::new(),
        machine: "qemux86-64".into(),
        distro: "poky".into(),
        local_conf: String::new(),
        targets: vec!["core-image-minimal".into()],
        revisions: Default::default(),
        domain_chain: vec![1],
    }
}

/// A PostgreSQL database owned by one test.
pub struct TestDb {
    db: Db,
    url: String,
    resource: Resource,
}

enum Resource {
    Container(Box<ContainerAsync<PostgresImage>>),
    Tls(tls::TlsPostgres),
    External(ExternalDatabase),
}

struct ExternalDatabase(Option<String>);

impl fmt::Debug for TestDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestDb").finish_non_exhaustive()
    }
}

impl TestDb {
    /// Starts a fresh database and applies all embedded migrations.
    ///
    /// # Panics
    ///
    /// Panics if the real service cannot be started or migrated.
    pub async fn start() -> Self {
        let fixture = Self::empty().await;
        migrate::run(fixture.db())
            .await
            .expect("apply migrations to isolated test database");
        fixture
    }

    /// Starts an unmigrated database in Docker or on `OBSR_TEST_DATABASE_URL`.
    ///
    /// # Panics
    ///
    /// Panics if the external URL is invalid, the role cannot create a database,
    /// or, without an external URL, Docker is unavailable.
    pub async fn empty() -> Self {
        let (url, resource) = match env::var("OBSR_TEST_DATABASE_URL") {
            Ok(base) => {
                let mut url = Url::parse(&base).expect("OBSR_TEST_DATABASE_URL must be a URL");
                let base = Db::connect(&DbOptions::new(base))
                    .await
                    .expect("connect to external PostgreSQL test server");
                let name = sqlx::query_scalar!(
                    r#"SELECT 'obsr_test_' || replace(gen_random_uuid()::text, '-', '') AS "name!""#
                )
                .fetch_one(base.pool())
                .await
                .expect("generate isolated database name");
                url.set_path(&name);
                // SQLx applies the last `dbname` parameter after the path.
                // Override any database specified in the original test URL.
                url.query_pairs_mut().append_pair("dbname", &name);
                let url: String = url.into();
                Postgres::create_database(&url)
                    .await
                    .expect("OBSR_TEST_DATABASE_URL role must have CREATEDB");
                let resource = Resource::External(ExternalDatabase(Some(url.clone())));
                (url, resource)
            }
            Err(env::VarError::NotPresent) => {
                let container = container::start_with_pull_retry(
                    "start postgres:17; enable Docker or set OBSR_TEST_DATABASE_URL",
                    || PostgresImage::default().with_tag("17"),
                )
                .await;
                let host = container.get_host().await.expect("resolve PostgreSQL host");
                let port = container
                    .get_host_port_ipv4(5432)
                    .await
                    .expect("resolve PostgreSQL port");
                let url =
                    format!("postgres://postgres:postgres@{host}:{port}/postgres?sslmode=disable");
                (url, Resource::Container(Box::new(container)))
            }
            Err(env::VarError::NotUnicode(_)) => {
                panic!("OBSR_TEST_DATABASE_URL is not valid UTF-8")
            }
        };
        Self::connect(url, resource).await
    }

    /// Starts an unmigrated PostgreSQL 17 database that requires TLS and SCRAM authentication.
    ///
    /// Returns `None` when `OBSR_TEST_DATABASE_URL` selects an external server, whose
    /// certificates and authentication rules the fixture does not control.
    ///
    /// # Panics
    ///
    /// Panics if the test certificates cannot be created or the Docker database cannot be started.
    pub async fn empty_tls() -> Option<Self> {
        if env::var_os("OBSR_TEST_DATABASE_URL").is_some() {
            return None;
        }
        let (url, resource) = tls::TlsPostgres::start().await;
        Some(Self::connect(url, Resource::Tls(resource)).await)
    }

    async fn connect(url: String, resource: Resource) -> Self {
        let mut options = DbOptions::new(url.as_str()).startup_timeout(Duration::from_secs(30));
        if let Resource::Tls(resource) = &resource {
            options = options.ssl_root_cert(resource.ca_cert_path());
        }
        let db = Db::connect(&options)
            .await
            .expect("connect to isolated test database");
        Self { db, url, resource }
    }

    /// Borrows the database handle.
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// Follows PostgreSQL stderr from startup for the standard Docker fixture.
    ///
    /// Returns `None` for an external server or TLS fixture.
    pub fn follow_docker_stderr(&self) -> Option<Pin<Box<dyn AsyncBufRead + Send>>> {
        match &self.resource {
            Resource::Container(container) => Some(container.stderr(true)),
            Resource::Tls(_) | Resource::External(_) => None,
        }
    }

    /// Returns the test URL for opening additional sessions or running a CLI.
    ///
    /// When using [`Self::empty_tls`], configure the CA separately with [`Self::ca_cert_path`].
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns the temporary root certificate path for a TLS fixture.
    pub fn ca_cert_path(&self) -> Option<&Path> {
        match &self.resource {
            Resource::Tls(resource) => Some(resource.ca_cert_path()),
            _ => None,
        }
    }

    /// Awaits removal of the fixture.
    ///
    /// # Panics
    ///
    /// Panics if PostgreSQL or Docker fails to remove the fixture.
    pub async fn close(self) {
        self.db.pool().close().await;
        match self.resource {
            Resource::Container(container) => {
                container.rm().await.expect("remove PostgreSQL container")
            }
            Resource::Tls(resource) => resource.close().await,
            Resource::External(mut database) => {
                let url = database.0.as_deref().expect("external database is owned");
                Postgres::force_drop_database(url)
                    .await
                    .expect("remove external PostgreSQL test database");
                database.0 = None;
            }
        }
    }
}

impl Drop for ExternalDatabase {
    fn drop(&mut self) {
        // Tests may unwind before close(). Don't queue the cleanup on the
        // test's runtime, which may be shutting down.
        if let Some(url) = self.0.take() {
            let _ = std::thread::Builder::new()
                .name("obsr-test-db-cleanup".into())
                .spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    if let Ok(runtime) = runtime {
                        let removed = runtime.block_on(async {
                            tokio::time::timeout(
                                Duration::from_secs(5),
                                Postgres::force_drop_database(&url),
                            )
                            .await
                        });
                        if !matches!(removed, Ok(Ok(()))) {
                            tracing::warn!("failed to remove external PostgreSQL test database");
                        }
                    }
                });
        }
    }
}
