use std::time::Instant;

use axum::Router;
use axum::extract::{DefaultBodyLimit, MatchedPath, Request};
use axum::http::Method;
use axum::middleware::{self, Next};
use axum::response::Response;
use metrics::{
    SharedString, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};
use obsr_source::srcstore::BytesWritten;
use obsr_storage_client::ShardKind;
use obsr_storage_client::routes;

#[derive(Clone, Copy)]
pub(super) struct StorageMetrics {
    requests: &'static str,
    duration: &'static str,
    written: &'static str,
    free: &'static str,
}

impl StorageMetrics {
    pub(super) const fn for_shard(kind: ShardKind) -> Self {
        match kind {
            ShardKind::Source => Self {
                requests: "obsr_srcstore_http_requests_total",
                duration: "obsr_srcstore_http_request_duration_seconds",
                written: "obsr_srcstore_bytes_written_total",
                free: "obsr_srcstore_volume_free_bytes",
            },
            ShardKind::Repository => Self {
                requests: "obsr_repostore_http_requests_total",
                duration: "obsr_repostore_http_request_duration_seconds",
                written: "obsr_repostore_bytes_written_total",
                free: "obsr_repostore_volume_free_bytes",
            },
        }
    }

    pub(super) fn describe(self) {
        describe_counter!(self.requests, "Storage HTTP requests by route and status");
        describe_histogram!(
            self.duration,
            "Time to produce storage HTTP response headers"
        );
        describe_counter!(self.written, "Bytes published as new objects");
        describe_gauge!(self.free, "Available bytes on the storage volume");
        counter!(self.written).absolute(0);
    }

    pub(super) fn volume_free(self, free: u64) {
        gauge!(self.free).set(free as f64);
    }

    pub(super) fn instrument(self, router: Router) -> Router {
        router
            .layer(DefaultBodyLimit::disable())
            .layer(middleware::from_fn(move |request, next| {
                self.observe(request, next)
            }))
    }

    async fn observe(self, request: Request, next: Next) -> Response {
        let started = Instant::now();
        let route = match request
            .extensions()
            .get::<MatchedPath>()
            .map(MatchedPath::as_str)
        {
            Some(routes::SHARD_PATH) => "shard",
            Some(routes::SOURCE_PUT_PATH) => "source_upload",
            Some(routes::SOURCE_READ_PATH) => "source_read",
            Some(path) if path.ends_with(routes::WORKER_SOURCE_READ_PATH) => "worker_source_read",
            Some(routes::COMMIT_PATH) => "result_commit",
            Some(routes::REPO_BINARY_PATH) => "package_binary",
            Some(routes::REPOSITORY_BINARY_PATH) => "repository_binary",
            Some(routes::FULL_SOLV_PATH) => "full_solv",
            Some(routes::PACKAGE_LOG_PATH) => "package_log",
            Some(routes::JOB_LOG_PATH) => "job_log",
            Some(routes::YOCTO_ARTIFACT_PATH) => "yocto_artifact",
            Some(routes::YOCTO_LOG_PATH) => "yocto_log",
            Some(routes::GENBUILDREQS_PATH) => "generated_buildreqs",
            Some(path) if path.ends_with(routes::WORKER_BINARY_PATH) => "worker_binary_read",
            Some(path) if path.ends_with(routes::WORKER_UPLOAD_PATH) => "worker_result_upload",
            _ => "unmatched",
        };
        let method = match *request.method() {
            Method::GET => "GET",
            Method::HEAD => "HEAD",
            Method::PUT => "PUT",
            Method::POST => "POST",
            Method::PATCH => "PATCH",
            _ => "other",
        };
        let mut response = next.run(request).await;
        let elapsed = started.elapsed();
        let labels = [
            ("route", SharedString::from(route)),
            ("method", SharedString::from(method)),
            (
                "status",
                SharedString::from(response.status().as_str().to_owned()),
            ),
        ];
        counter!(self.requests, &labels).increment(1);
        histogram!(self.duration, &labels).record(elapsed.as_secs_f64());
        if let Some(BytesWritten(bytes)) = response.extensions_mut().remove() {
            counter!(self.written).increment(bytes);
        }
        response
    }
}
