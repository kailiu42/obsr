use std::{env, io, net::SocketAddr};

use axum::{Json, Router, extract::State, routing::get};
use serde::{Serialize, Serializer};
use tokio::net::TcpListener;

use crate::{Health, MetricsHandle, admin_router};

/// Builds management routes from a role's build metadata and live readiness.
#[derive(Clone, Debug)]
pub struct ComponentStatus {
    health: Health,
    name: &'static str,
    version: &'static str,
    git_commit: &'static str,
    crates: &'static [(&'static str, &'static str)],
}

impl ComponentStatus {
    /// Pairs generated build metadata with the same readiness used by `/readyz`.
    pub fn new(
        health: Health,
        name: &'static str,
        version: &'static str,
        git_commit: &'static str,
        crates: &'static [(&'static str, &'static str)],
    ) -> Self {
        Self {
            health,
            name,
            version,
            git_commit,
            crates,
        }
    }

    /// Exposes only `/internal/status`. Use on a trusted management listener.
    pub fn router(&self) -> Router {
        Router::new()
            .route("/internal/status", get(status))
            .with_state(self.clone())
    }

    /// Exposes status, liveness, readiness, and optional metrics to trusted clients.
    pub fn admin_router(&self, metrics: Option<MetricsHandle>) -> Router {
        admin_router(self.health.clone(), metrics).merge(self.router())
    }
}

#[derive(Serialize)]
struct Report {
    name: &'static str,
    status: Status,
    version: &'static str,
    git_commit: &'static str,
    crates: Crates,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Healthy,
    Degraded,
}

struct Crates(&'static [(&'static str, &'static str)]);

impl Serialize for Crates {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Crate {
            name: &'static str,
            version: &'static str,
        }
        serializer.collect_seq(
            self.0
                .iter()
                .map(|&(name, version)| Crate { name, version }),
        )
    }
}

async fn status(State(component): State<ComponentStatus>) -> Json<Report> {
    Json(Report {
        name: component.name,
        status: if component.health.is_ready() {
            Status::Healthy
        } else {
            Status::Degraded
        },
        version: component.version,
        git_commit: component.git_commit,
        crates: Crates(component.crates),
    })
}

/// Binds the optional status-only listener configured by `OBSR_COMPONENT_STATUS_BIND`.
///
/// # Errors
///
/// The configured address must be a valid socket address and available to bind.
pub async fn bind_status_listener() -> io::Result<Option<TcpListener>> {
    const VAR: &str = "OBSR_COMPONENT_STATUS_BIND";
    let value = match env::var(VAR) {
        Ok(value) => value,
        Err(env::VarError::NotPresent) => return Ok(None),
        Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidInput, error)),
    };
    let address = value.parse::<SocketAddr>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "OBSR_COMPONENT_STATUS_BIND must be a socket address",
        )
    })?;
    TcpListener::bind(address).await.map(Some)
}
