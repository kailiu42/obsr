//! Shared logging, metrics, and health probes for OBSR services.

mod admin;
mod logging;
mod metrics;
mod status;

pub use admin::{Health, Readiness, admin_router, serve_admin};
pub use logging::{LogFormat, LogGuard, LogOptions, init_logging};
pub use metrics::{MetricsHandle, install_metrics};
pub use status::{ComponentStatus, bind_status_listener};

/// A failure to configure process-wide telemetry.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("could not read RUST_LOG")]
    LogEnvironment(#[source] std::env::VarError),
    #[error("invalid log filter")]
    LogFilter(#[source] tracing_subscriber::filter::ParseError),
    #[error("could not install the global tracing subscriber")]
    LoggingInstall(#[source] tracing::subscriber::SetGlobalDefaultError),
    #[error("a global metrics recorder is already installed")]
    MetricsInstall,
    #[error("could not start Prometheus upkeep")]
    MetricsUpkeep(#[source] std::io::Error),
}
