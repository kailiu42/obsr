use std::{
    collections::BTreeMap,
    future::Future,
    io,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{
    Router,
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use tokio::net::TcpListener;

use crate::MetricsHandle;

type Components = Arc<Mutex<BTreeMap<&'static str, bool>>>;

/// Shared readiness state for the components of a service.
#[derive(Clone, Debug, Default)]
pub struct Health {
    components: Components,
}

impl Health {
    /// Starts with no components, so the service is ready until one is registered.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an initially unready component, or reuses its existing state.
    pub fn component(&self, name: &'static str) -> Readiness {
        self.components
            .lock()
            .expect("readiness state poisoned")
            .entry(name)
            .or_insert(false);
        Readiness {
            components: self.components.clone(),
            name,
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.components
            .lock()
            .expect("readiness state poisoned")
            .values()
            .all(|&ready| ready)
    }
}

/// A handle for updating a registered component's readiness.
#[derive(Clone)]
pub struct Readiness {
    components: Components,
    name: &'static str,
}

impl Readiness {
    pub fn set(&self, ready: bool) {
        let mut components = self.components.lock().expect("readiness state poisoned");
        *components
            .get_mut(self.name)
            .expect("component is registered for the lifetime of the handle") = ready;
    }
}

/// Creates an unauthenticated admin router with `/livez`, `/readyz`, and,
/// when a recorder is provided, `/metrics`. Expose it only on a trusted network.
pub fn admin_router(health: Health, metrics: Option<MetricsHandle>) -> Router {
    let router = Router::new()
        .route("/livez", get(|| async { (StatusCode::OK, "live\n") }))
        .route("/readyz", get(ready))
        .with_state(health);
    match metrics {
        Some(handle) => router.merge(
            Router::new()
                .route("/metrics", get(scrape))
                .with_state(handle),
        ),
        None => router,
    }
}

async fn ready(State(health): State<Health>) -> Response {
    let mut body = String::new();
    for (name, ready) in health
        .components
        .lock()
        .expect("readiness state poisoned")
        .iter()
    {
        if !ready {
            if body.is_empty() {
                body.push_str("unready: ");
            } else {
                body.push_str(", ");
            }
            body.push_str(name);
        }
    }
    if body.is_empty() {
        (StatusCode::OK, "ready\n").into_response()
    } else {
        body.push('\n');
        (StatusCode::SERVICE_UNAVAILABLE, body).into_response()
    }
}

async fn scrape(State(handle): State<MetricsHandle>) -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        handle.0.render(),
    )
}

/// Serves probes until `shutdown` resolves. Bind to loopback for local
/// consumers or to an interface restricted to trusted probe and scrape clients.
/// This listener does not add authentication or TLS.
pub async fn serve_admin(
    addr: SocketAddr,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, router)
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use axum::{
        body::{Body, Bytes},
        http::Request,
    };
    use http_body_util::BodyExt;
    use metrics_exporter_prometheus::PrometheusBuilder;
    use tower::ServiceExt;

    use super::*;
    use crate::ComponentStatus;

    async fn get(router: &Router, path: &str) -> Response {
        router
            .clone()
            .oneshot(
                Request::get(path)
                    .body(Body::empty())
                    .expect("valid probe request"),
            )
            .await
            .expect("infallible router")
    }

    async fn body(response: Response) -> Bytes {
        response
            .into_body()
            .collect()
            .await
            .expect("read probe response")
            .to_bytes()
    }

    #[tokio::test]
    async fn probes_report_components_until_all_are_ready() {
        let health = Health::new();
        let pg = health.component("pg");
        let queue = health.clone().component("queue");
        let router = admin_router(health, None);

        assert_eq!(get(&router, "/livez").await.status(), StatusCode::OK);
        let response = get(&router, "/readyz").await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = body(response).await;
        let text = str::from_utf8(&bytes).expect("readiness is UTF-8");
        assert!(text.contains("pg"));
        assert!(text.contains("queue"));

        pg.set(true);
        let response = get(&router, "/readyz").await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let bytes = body(response).await;
        let text = str::from_utf8(&bytes).expect("readiness is UTF-8");
        assert!(!text.contains("pg"));
        assert!(text.contains("queue"));

        queue.set(true);
        assert_eq!(get(&router, "/readyz").await.status(), StatusCode::OK);
        pg.set(false);
        assert_eq!(
            get(&router, "/readyz").await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(get(&router, "/livez").await.status(), StatusCode::OK);
        assert_eq!(
            get(&router, "/metrics").await.status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn component_report_has_only_build_metadata_and_aggregate_readiness() {
        let health = Health::new();
        let database = health.component("private-check-name");
        let listener = health.component("listener");
        let component = ComponentStatus::new(
            health,
            "test-role",
            "1.2.3",
            "0123456789abcdef",
            &[("obsr-one", "1.2.3"), ("obsr-two", "1.0.0")],
        );
        let status = component.router();
        let recorder = PrometheusBuilder::new().build_recorder();
        let admin = component.admin_router(Some(MetricsHandle(recorder.handle())));

        database.set(true);
        listener.set(true);
        for (expected, ready) in [
            ("healthy", StatusCode::OK),
            ("degraded", StatusCode::SERVICE_UNAVAILABLE),
        ] {
            for router in [&status, &admin] {
                let response = get(router, "/internal/status").await;
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
                let actual: serde_json::Value =
                    serde_json::from_slice(&body(response).await).expect("status JSON");
                assert_eq!(
                    actual,
                    serde_json::json!({
                        "name": "test-role",
                        "version": "1.2.3",
                        "git_commit": "0123456789abcdef",
                        "status": expected,
                        "crates": [
                            {"name": "obsr-one", "version": "1.2.3"},
                            {"name": "obsr-two", "version": "1.0.0"}
                        ]
                    })
                );
            }
            assert_eq!(get(&admin, "/readyz").await.status(), ready);
            database.set(false);
        }

        for path in ["/livez", "/readyz", "/metrics"] {
            assert_eq!(get(&status, path).await.status(), StatusCode::NOT_FOUND);
        }
        assert_eq!(get(&admin, "/livez").await.status(), StatusCode::OK);
        assert_eq!(get(&admin, "/metrics").await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn metrics_expose_the_recorded_counter_in_prometheus_format() {
        let recorder = PrometheusBuilder::new().build_recorder();
        ::metrics::with_local_recorder(&recorder, || {
            ::metrics::counter!("obsr_telemetry_requests_total").increment(3);
        });
        let router = admin_router(Health::new(), Some(MetricsHandle(recorder.handle())));

        let response = get(&router, "/metrics").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/plain; version=0.0.4; charset=utf-8"
        );
        let bytes = body(response).await;
        assert!(
            str::from_utf8(&bytes)
                .expect("metrics are UTF-8")
                .lines()
                .any(|line| line == "obsr_telemetry_requests_total 3")
        );
    }
}
