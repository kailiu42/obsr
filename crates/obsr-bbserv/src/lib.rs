//! Embedded BitBake hash equivalence and package revision sessions.
//!
//! The caller authenticates workers and supplies the trust domain and access
//! mode. Create one [`Server`] shared by both endpoints to share the connection
//! ceiling, and pass it an already connected stream for each admitted worker.
//!
//! Both supported BitBake releases send the same handshake. The service
//! implements the RFC's union of commands, uses 2.8's read-only prediction for
//! `report`, and keeps request statistics local to each session. There is no
//! upstream replication or client-controlled administration.

mod codec;
mod hash;
mod pr;
mod session;

use std::error::Error as StdError;
use std::io;
use std::num::NonZeroUsize;
use std::time::Duration;

use serde_json::Value;
use sqlx::{PgPool, PgTransaction};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;

/// The permissions established by the caller for one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Look up data without writing or refreshing it.
    ReadOnly,
    /// Look up data and report or allocate in the session's domain.
    ReadWrite,
}

/// Trusted session context; never decoded from a request.
#[derive(Debug, Clone, Copy)]
pub struct SessionAccess {
    domain_id: i64,
    access: Access,
}

impl SessionAccess {
    pub const fn new(domain_id: i64, access: Access) -> Self {
        Self { domain_id, access }
    }

    const fn can_write(self) -> bool {
        matches!(self.access, Access::ReadWrite)
    }
}

/// Resource ceilings shared by both protocols.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Concurrent sessions, including handshakes.
    pub max_connections: NonZeroUsize,
    /// Wire bytes per line, excluding the newline.
    pub max_line_bytes: NonZeroUsize,
    /// JSON bytes per message, including the concatenated payload of a chunk stream.
    pub max_message_bytes: NonZeroUsize,
    /// Non-empty data lines in a chunk stream.
    pub max_chunks: NonZeroUsize,
    /// Separate deadlines for the handshake, one complete read, execution and write.
    pub timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: NonZeroUsize::new(128).unwrap_or(NonZeroUsize::MIN),
            max_line_bytes: NonZeroUsize::new(32 * 1024).unwrap_or(NonZeroUsize::MIN),
            max_message_bytes: NonZeroUsize::new(1024 * 1024).unwrap_or(NonZeroUsize::MIN),
            max_chunks: NonZeroUsize::new(256).unwrap_or(NonZeroUsize::MIN),
            timeout: Duration::from_secs(30),
        }
    }
}

/// An embedded protocol service sharing connection limits.
pub struct Server {
    pool: PgPool,
    limits: Limits,
    connections: Semaphore,
}

impl Server {
    pub fn new(pool: PgPool, limits: Limits) -> Self {
        Self {
            pool,
            limits,
            connections: Semaphore::new(limits.max_connections.get().min(Semaphore::MAX_PERMITS)),
        }
    }

    /// Serve one session until EOF or a protocol, transport or storage failure.
    ///
    /// No listener or unbounded admission queue is created. At the connection
    /// ceiling this returns before reading from the supplied stream.
    ///
    /// # Errors
    ///
    /// Returns an error on limit exhaustion, timeout, rejected messages, or
    /// failure of the underlying stream or storage.
    pub async fn serve(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin,
        access: SessionAccess,
    ) -> Result<(), Error> {
        let _permit = self
            .connections
            .try_acquire()
            .map_err(|_| Error::ConnectionLimit)?;
        session::serve(self, stream, access).await
    }
}

/// Failure of an embedded session.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("BitBake connection limit reached")]
    ConnectionLimit,
    #[error("BitBake session deadline elapsed")]
    Timeout,
    #[error("BitBake message exceeded the configured bounds")]
    MessageLimit,
    #[error("BitBake protocol error: {0}")]
    Protocol(&'static str),
    #[error("BitBake storage operation failed")]
    Storage(#[source] Box<dyn StdError + Send + Sync>),
    #[error(transparent)]
    Io(#[from] io::Error),
}

enum CommandError {
    Invalid(&'static str),
    Unsupported,
    Storage(Box<dyn StdError + Send + Sync>),
}

fn storage_error(error: impl StdError + Send + Sync + 'static) -> CommandError {
    CommandError::Storage(Box::new(error))
}

async fn begin_write(pool: &PgPool) -> Result<PgTransaction<'static>, CommandError> {
    pool.begin_with("BEGIN ISOLATION LEVEL READ COMMITTED READ WRITE")
        .await
        .map_err(storage_error)
}

fn text<'a>(args: &'a Value, key: &'static str) -> Result<&'a str, CommandError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && !value.contains('\0'))
        .ok_or(CommandError::Invalid(key))
}

/// Exercise the same handshake, framing and stream parsers as production,
/// without a PostgreSQL connection.
#[doc(hidden)]
pub fn fuzz_protocol(input: &[u8]) {
    session::fuzz(input);
}
