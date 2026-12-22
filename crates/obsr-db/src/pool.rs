//! PostgreSQL pools and session policy shared by services and operator commands.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::time::Duration;
use std::{fmt, io};

use obsr_config::sections::{DatabaseConfig, DatabaseSslMode};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode, PgTransaction};
use sqlx::{Connection, PgConnection, PgPool};

/// Commits successful work or awaits rollback before returning the original error.
pub(crate) async fn finish<T, E: From<sqlx::Error>>(
    tx: PgTransaction<'_>,
    result: Result<T, E>,
) -> Result<T, E> {
    match result {
        Ok(value) => {
            tx.commit().await?;
            Ok(value)
        }
        Err(error) => {
            if let Err(rollback_error) = tx.rollback().await {
                tracing::warn!(%rollback_error, "failed to roll back PostgreSQL transaction");
            }
            Err(error)
        }
    }
}

/// Connection policy whose PostgreSQL URL and password are intentionally not printable.
#[derive(Clone)]
pub struct DbOptions {
    url: String,
    password: Option<String>,
    ssl_mode: Option<DatabaseSslMode>,
    ssl_root_cert_file: Option<PathBuf>,
    max_connections: NonZeroU32,
    min_connections: u32,
    acquire_timeout: Duration,
    statement_timeout: Duration,
    idle_transaction_timeout: Duration,
    application_name: String,
    startup_timeout: Duration,
}

impl fmt::Debug for DbOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DbOptions")
            .field("ssl_mode", &self.ssl_mode)
            .field("max_connections", &self.max_connections)
            .field("min_connections", &self.min_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("idle_transaction_timeout", &self.idle_transaction_timeout)
            .field("application_name", &self.application_name)
            .field("startup_timeout", &self.startup_timeout)
            .finish_non_exhaustive()
    }
}

impl From<&DatabaseConfig> for DbOptions {
    fn from(config: &DatabaseConfig) -> Self {
        Self {
            password: config
                .password
                .as_ref()
                .map(|secret| secret.expose().to_owned()),
            ssl_mode: Some(config.ssl_mode),
            ssl_root_cert_file: config.ssl_root_cert_file.clone(),
            max_connections: config.max_connections,
            min_connections: config.min_connections,
            acquire_timeout: config.acquire_timeout.as_std(),
            ..Self::new(config.url.as_str())
        }
    }
}

impl DbOptions {
    /// Starts with a ten-connection pool and UTC sessions.
    ///
    /// Honors explicit URL credentials and TLS modes unless overridden by a builder.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            password: None,
            ssl_mode: None,
            ssl_root_cert_file: None,
            max_connections: NonZeroU32::new(10).expect("pool default is nonzero"),
            min_connections: 0,
            acquire_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(30),
            idle_transaction_timeout: Duration::from_secs(60),
            application_name: "obsr".to_owned(),
            startup_timeout: Duration::from_secs(5),
        }
    }

    /// Overrides any password supplied by the connection URL.
    #[must_use]
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Overrides the TLS policy supplied by the connection URL.
    #[must_use]
    pub fn ssl_mode(mut self, mode: DatabaseSslMode) -> Self {
        self.ssl_mode = Some(mode);
        self
    }

    /// Sets the path to a PEM trust bundle used when verifying the server certificate.
    #[must_use]
    pub fn ssl_root_cert(mut self, file: impl Into<PathBuf>) -> Self {
        self.ssl_root_cert_file = Some(file.into());
        self
    }

    /// Sets the pool size limit.
    #[must_use]
    pub fn max_connections(mut self, limit: NonZeroU32) -> Self {
        self.max_connections = limit;
        self
    }

    /// Sets the minimum number of connections the pool tries to maintain.
    #[must_use]
    pub fn min_connections(mut self, minimum: u32) -> Self {
        self.min_connections = minimum;
        self
    }

    /// Sets the deadline to acquire an application pool connection.
    #[must_use]
    pub fn acquire_timeout(mut self, timeout: Duration) -> Self {
        self.acquire_timeout = timeout;
        self
    }

    /// Sets the server-side deadline for each statement.
    #[must_use]
    pub fn statement_timeout(mut self, timeout: Duration) -> Self {
        self.statement_timeout = timeout;
        self
    }

    /// Sets the server-side limit for idle open transactions.
    #[must_use]
    pub fn idle_transaction_timeout(mut self, timeout: Duration) -> Self {
        self.idle_transaction_timeout = timeout;
        self
    }

    /// Sets the component name visible to PostgreSQL operators.
    #[must_use]
    pub fn application_name(mut self, name: impl Into<String>) -> Self {
        self.application_name = name.into();
        self
    }

    /// Sets the overall connection retry budget at startup.
    #[must_use]
    pub fn startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    async fn postgres_options(&self) -> Result<PgConnectOptions, ConnectError> {
        if !(self.url.starts_with("postgres://") || self.url.starts_with("postgresql://")) {
            return Err(ConnectError::InvalidUrl);
        }
        let mut options: PgConnectOptions =
            self.url.parse().map_err(|_| ConnectError::InvalidUrl)?;
        let ssl_mode = match self.ssl_mode {
            Some(DatabaseSslMode::Disable) => PgSslMode::Disable,
            Some(DatabaseSslMode::Require) => PgSslMode::Require,
            Some(DatabaseSslMode::VerifyCa) => PgSslMode::VerifyCa,
            Some(DatabaseSslMode::VerifyFull) => PgSslMode::VerifyFull,
            // Do not silently downgrade network connections to plaintext.
            None => match options.get_ssl_mode() {
                PgSslMode::Prefer => PgSslMode::VerifyFull,
                mode => mode,
            },
        };
        options = options.ssl_mode(ssl_mode);
        if let Some(password) = self.password.as_deref() {
            options = options.password(password);
        }
        if let Some(path) = &self.ssl_root_cert_file {
            // A failed read is a configuration error, not a network error to retry.
            let pem =
                tokio::fs::read(path)
                    .await
                    .map_err(|source| ConnectError::RootCertificate {
                        path: path.clone(),
                        source,
                    })?;
            options = options.ssl_root_cert_from_pem(pem);
        }
        Ok(options.application_name(&self.application_name).options([
            ("TimeZone", "UTC".to_owned()),
            (
                "statement_timeout",
                format!("{}ms", self.statement_timeout.as_millis()),
            ),
            (
                "idle_in_transaction_session_timeout",
                format!("{}ms", self.idle_transaction_timeout.as_millis()),
            ),
        ]))
    }
}

/// Failure to configure or open the application pool.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectError {
    /// The URL could not be parsed; its contents are not logged.
    #[error("invalid PostgreSQL connection URL")]
    InvalidUrl,
    /// The configured PEM trust bundle could not be read.
    #[error("could not read PostgreSQL root certificate {path:?}")]
    RootCertificate {
        /// Path to the configured trust bundle.
        path: PathBuf,
        /// Cause of the read failure.
        #[source]
        source: io::Error,
    },
    /// PostgreSQL was not reachable within the startup budget.
    #[error("PostgreSQL did not become available within {0:?}")]
    StartupTimeout(Duration),
    /// The connection failed with a non-transient error.
    #[error("could not connect to PostgreSQL")]
    Connect(#[source] sqlx::Error),
}

/// Cloneable handle to the connection pool.
#[derive(Clone)]
pub struct Db(PgPool);

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db").finish_non_exhaustive()
    }
}

impl Db {
    /// Connects and verifies that PostgreSQL accepts sessions.
    ///
    /// # Errors
    ///
    /// Returns immediately for invalid configuration, TLS or authentication errors;
    /// temporarily unavailable servers are retried within the startup budget.
    pub async fn connect(options: &DbOptions) -> Result<Self, ConnectError> {
        let postgres = options.postgres_options().await?;
        let pool = PgPoolOptions::new()
            .max_connections(options.max_connections.get())
            .min_connections(options.min_connections)
            .acquire_timeout(options.acquire_timeout)
            .connect_lazy_with(postgres);
        let ready = async {
            loop {
                match pool.acquire().await {
                    Ok(connection) => return Ok(connection),
                    Err(error) if temporary(&error) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Err(error) => return Err(ConnectError::Connect(error)),
                }
            }
        };
        drop(
            tokio::time::timeout(options.startup_timeout, ready)
                .await
                .map_err(|_| ConnectError::StartupTimeout(options.startup_timeout))??,
        );
        Ok(Self(pool))
    }

    /// Borrows the application connection pool.
    pub fn pool(&self) -> &PgPool {
        &self.0
    }

    /// Opens a dedicated session that cannot return to the application pool.
    ///
    /// # Errors
    ///
    /// Returns a connection error or `PoolTimedOut` if connection takes too long.
    pub async fn connect_direct(&self) -> Result<PgConnection, sqlx::Error> {
        let options = self.0.connect_options();
        tokio::time::timeout(
            self.0.options().get_acquire_timeout(),
            PgConnection::connect_with(&options),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }
}

fn temporary(error: &sqlx::Error) -> bool {
    match error {
        // SQLx propagates Rustls handshake failures (including certificate verification)
        // as I/O errors with this kind, not just as sqlx::Error::Tls.
        sqlx::Error::Io(error) => error.kind() != io::ErrorKind::InvalidData,
        sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Database(error) => {
            matches!(error.code().as_deref(), Some("57P03" | "53300"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::time::Duration;

    use obsr_config::sections::{DatabaseConfig, DatabaseSslMode};
    use sqlx::ConnectOptions;
    use sqlx::postgres::PgSslMode;

    use super::{ConnectError, Db, DbOptions};

    #[tokio::test]
    async fn legacy_url_upgrades_prefer_and_honors_explicit_disable() {
        let options = DbOptions::new("postgres://user@localhost/test?sslmode=prefer");
        assert!(matches!(
            options
                .postgres_options()
                .await
                .expect("valid URL")
                .get_ssl_mode(),
            PgSslMode::VerifyFull
        ));
        let options = DbOptions::new("postgres://user@localhost/test?sslmode=disable");
        assert!(matches!(
            options
                .postgres_options()
                .await
                .expect("explicit local opt-out")
                .get_ssl_mode(),
            PgSslMode::Disable
        ));
        assert!(matches!(
            DbOptions::new("https://user@localhost/test")
                .postgres_options()
                .await,
            Err(ConnectError::InvalidUrl)
        ));
    }

    #[tokio::test]
    async fn typed_configuration_defaults_to_verified_tls_and_supplies_the_resolved_password() {
        // Deserialize the value that the config loader produces after resolving password_file.
        let config: DatabaseConfig = serde_json::from_value(serde_json::json!({
            "url": "postgres://user@localhost/test",
            "password_file": "typedPassword123",
        }))
        .expect("deserialize resolved database config");
        let postgres = DbOptions::from(&config)
            .postgres_options()
            .await
            .expect("valid database config");

        assert!(matches!(postgres.get_ssl_mode(), PgSslMode::VerifyFull));
        assert!(postgres.to_url_lossy().password() == Some("typedPassword123"));
    }

    #[tokio::test]
    async fn explicit_policy_overrides_the_url_and_debug_redacts_credentials() {
        let options =
            DbOptions::new("postgres://user:urlPassword123@localhost/test?sslmode=disable")
                .password("builderPassword123")
                .ssl_mode(DatabaseSslMode::Require);
        let debug = format!("{options:?}");
        assert!(!debug.contains("urlPassword123"));
        assert!(!debug.contains("builderPassword123"));
        assert!(!debug.contains("localhost"));

        let postgres = options.postgres_options().await.expect("valid URL");
        assert!(matches!(postgres.get_ssl_mode(), PgSslMode::Require));
        assert!(postgres.to_url_lossy().password() == Some("builderPassword123"));
    }

    #[tokio::test]
    async fn missing_root_certificate_fails_before_the_connection_budget() {
        let dir = tempfile::tempdir().expect("create empty CA directory");
        let ca = dir.path().join("root.pem");
        let options = DbOptions::new("postgres://user@localhost/test")
            .ssl_mode(DatabaseSslMode::VerifyFull)
            .ssl_root_cert(&ca)
            .startup_timeout(Duration::ZERO);

        assert!(matches!(
            Db::connect(&options).await,
            Err(ConnectError::RootCertificate { path, source })
                if path == ca && source.kind() == ErrorKind::NotFound
        ));
    }
}
