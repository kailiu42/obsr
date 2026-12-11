//! PostgreSQL pools and session policy shared by services and operator commands.

use std::num::NonZeroU32;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{Connection, PgConnection, PgPool};

/// Connection policy; its PostgreSQL URL is intentionally not printable.
#[derive(Clone)]
pub struct DbOptions {
    url: String,
    max_connections: NonZeroU32,
    acquire_timeout: Duration,
    statement_timeout: Duration,
    idle_transaction_timeout: Duration,
    application_name: String,
    startup_timeout: Duration,
}

impl std::fmt::Debug for DbOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbOptions")
            .field("max_connections", &self.max_connections)
            .field("acquire_timeout", &self.acquire_timeout)
            .field("statement_timeout", &self.statement_timeout)
            .field("idle_transaction_timeout", &self.idle_transaction_timeout)
            .field("application_name", &self.application_name)
            .field("startup_timeout", &self.startup_timeout)
            .finish_non_exhaustive()
    }
}

impl DbOptions {
    /// Starts with a ten-connection pool and UTC sessions.
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            max_connections: NonZeroU32::new(10).expect("pool default is nonzero"),
            acquire_timeout: Duration::from_secs(5),
            statement_timeout: Duration::from_secs(30),
            idle_transaction_timeout: Duration::from_secs(60),
            application_name: "obsr".to_owned(),
            startup_timeout: Duration::from_secs(5),
        }
    }

    /// Sets the pool size limit.
    #[must_use]
    pub fn max_connections(mut self, limit: NonZeroU32) -> Self {
        self.max_connections = limit;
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

    fn postgres_options(&self) -> Result<PgConnectOptions, ConnectError> {
        if !(self.url.starts_with("postgres://") || self.url.starts_with("postgresql://")) {
            return Err(ConnectError::InvalidUrl);
        }
        let mut options: PgConnectOptions =
            self.url.parse().map_err(|_| ConnectError::InvalidUrl)?;
        // Do not silently downgrade network connections to plaintext.
        if matches!(options.get_ssl_mode(), PgSslMode::Prefer) {
            options = options.ssl_mode(PgSslMode::VerifyFull);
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

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db").finish_non_exhaustive()
    }
}

impl Db {
    /// Connects and verifies that PostgreSQL accepts sessions.
    ///
    /// # Errors
    ///
    /// Returns immediately for invalid configuration or authentication errors;
    /// temporarily unavailable servers are retried within the startup budget.
    pub async fn connect(options: &DbOptions) -> Result<Self, ConnectError> {
        let postgres = options.postgres_options()?;
        let pool = PgPoolOptions::new()
            .max_connections(options.max_connections.get())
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
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut => true,
        sqlx::Error::Database(error) => {
            matches!(error.code().as_deref(), Some("57P03" | "53300"))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use sqlx::postgres::PgSslMode;

    use super::{ConnectError, DbOptions};

    #[test]
    fn connection_policy_is_verified_by_default_and_redacts_credentials() {
        let options = DbOptions::new("postgres://user:sentinel-secret@host/database");
        assert!(!format!("{options:?}").contains("sentinel-secret"));
        assert!(matches!(
            options
                .postgres_options()
                .expect("valid URL")
                .get_ssl_mode(),
            PgSslMode::VerifyFull
        ));
        let options = DbOptions::new("postgres://user@localhost/test?sslmode=disable");
        assert!(matches!(
            options
                .postgres_options()
                .expect("explicit local opt-out")
                .get_ssl_mode(),
            PgSslMode::Disable
        ));
        assert!(matches!(
            DbOptions::new("https://user:sentinel-secret@host/database").postgres_options(),
            Err(ConnectError::InvalidUrl)
        ));
    }
}
