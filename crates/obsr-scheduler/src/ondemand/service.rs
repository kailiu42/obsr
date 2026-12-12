use std::{num::NonZeroU32, sync::Arc, time::Duration};

use obsr_config::components::BuildInfoAuthConfig;
use obsr_model::{types::Arch, xml};
use obsr_storage_client::{
    ServiceToken,
    buildinfo::{
        MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES,
        proto::{
            GetBuildInfoRequest, GetBuildInfoResponse,
            build_info_service_server::{BuildInfoService, BuildInfoServiceServer},
        },
    },
    server::{
        auth::ServiceTokenVerifier,
        grpc_auth::{AuthPolicy, ServiceAuthLayer},
        token_review::{TokenReviewOptions, TokenReviewVerifier},
    },
};
use sqlx::PgPool;
use tokio::{
    net::TcpListener,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout},
};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status, transport::Server};

use super::{compute, unavailable};
use crate::sources::Sources;

// Leave half of the client's one-minute budget for computation and transport.
const QUEUE_TIMEOUT: Duration = Duration::from_secs(30);

struct Policy(TokenReviewVerifier);

impl AuthPolicy for Policy {
    fn verifier(&self, path: &str) -> Result<&dyn ServiceTokenVerifier, Status> {
        match path {
            "/obsr.buildinfo.v1.BuildInfoService/GetBuildInfo" => Ok(&self.0),
            _ => Err(Status::unimplemented("unknown buildinfo method")),
        }
    }
}

#[derive(Debug)]
struct Capacity {
    running: Arc<Semaphore>,
    waiting: Semaphore,
}

impl Capacity {
    fn new(limit: NonZeroU32) -> Self {
        let limit = limit.get() as usize;
        Self {
            running: Arc::new(Semaphore::new(limit)),
            waiting: Semaphore::new(limit),
        }
    }

    async fn enter(&self) -> Result<OwnedSemaphorePermit, Status> {
        // Waiting RPCs can hold a complete uploaded archive. Bound these too.
        let _slot = self
            .waiting
            .try_acquire()
            .map_err(|_| Status::unavailable("buildinfo queue full"))?;
        timeout(QUEUE_TIMEOUT, self.running.clone().acquire_owned())
            .await
            .map_err(|_| Status::unavailable("buildinfo queue timeout"))?
            .map_err(unavailable)
    }
}

/// Read-only, architecture-local build information service for any replica.
#[derive(Debug)]
pub struct BuildInfoServer {
    pool: PgPool,
    sources: Sources,
    arch: Arch,
    capacity: Capacity,
}

impl BuildInfoServer {
    pub(crate) fn new(
        pool: PgPool,
        sources: Sources,
        arch: Arch,
        max_concurrency: NonZeroU32,
    ) -> Self {
        Self {
            pool,
            sources,
            arch,
            capacity: Capacity::new(max_concurrency),
        }
    }

    /// Checks reviewer credentials before returning the serving future.
    ///
    /// # Errors
    /// Returns credential, trust root or transport setup and serving errors.
    pub async fn prepare(
        self,
        listener: TcpListener,
        auth: BuildInfoAuthConfig,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> anyhow::Result<impl Future<Output = anyhow::Result<()>> + Send + 'static> {
        let review = auth.token_review;
        ServiceToken::new(&review.token_file)
            .authorization()
            .await?;
        let verifier = TokenReviewVerifier::new(TokenReviewOptions::new(
            review.api_server,
            review.ca_file,
            review.token_file,
            auth.audience,
            auth.allowed_service_accounts.into_iter().collect(),
            auth.cache_ttl.as_std(),
        ))
        .await?;
        let rpc = BuildInfoServiceServer::new(self)
            .max_decoding_message_size(MAX_REQUEST_BYTES)
            .max_encoding_message_size(MAX_RESPONSE_BYTES);
        Ok(async move {
            Server::builder()
                .layer(ServiceAuthLayer::new(Policy(verifier)))
                .add_service(rpc)
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown)
                .await?;
            Ok(())
        })
    }

    async fn resolve(
        &self,
        request: GetBuildInfoRequest,
    ) -> Result<Response<GetBuildInfoResponse>, Status> {
        if request.arch != self.arch.as_str() {
            return Err(Status::not_found(
                "architecture not served by this scheduler",
            ));
        }
        let permit = self.capacity.enter().await?;
        let sources = self.sources.clone();
        let pool = self.pool.clone();
        // A cancelled RPC cannot cancel a running blocking solver. Keep the
        // permit in the task until that work actually finishes.
        tokio::spawn(async move {
            let _permit = permit;
            let _inflight = Inflight::new();
            let info = compute(&pool, &sources, request).await?;
            let buildinfo_xml =
                xml::to_string(&info).map_err(|_| Status::internal("invalid build information"))?;
            Ok(Response::new(GetBuildInfoResponse { buildinfo_xml }))
        })
        .await
        .map_err(unavailable)?
    }
}

struct Inflight(metrics::Gauge);

impl Inflight {
    fn new() -> Self {
        let gauge = metrics::gauge!("obsr_scheduler_buildinfo_inflight");
        gauge.increment(1.0);
        Self(gauge)
    }
}

impl Drop for Inflight {
    fn drop(&mut self) {
        self.0.decrement(1.0);
    }
}

#[tonic::async_trait]
impl BuildInfoService for BuildInfoServer {
    async fn get_build_info(
        &self,
        request: Request<GetBuildInfoRequest>,
    ) -> Result<Response<GetBuildInfoResponse>, Status> {
        let started = Instant::now();
        let result = self.resolve(request.into_inner()).await;
        let outcome = match &result {
            Ok(_) => "ok",
            Err(error) => error.code().description(),
        };
        metrics::counter!("obsr_scheduler_buildinfo_requests_total", "outcome" => outcome)
            .increment(1);
        metrics::histogram!("obsr_scheduler_buildinfo_seconds").record(started.elapsed());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn saturated_queue_expires_and_releases_its_slot() {
        let capacity = Capacity::new(NonZeroU32::MIN);
        let running = capacity.enter().await.expect("first slot");
        let start = Instant::now();
        let mut queued = std::pin::pin!(capacity.enter());
        assert!(futures_util::poll!(&mut queued).is_pending());
        let overflow = capacity.enter().await.expect_err("queue full");
        assert_eq!(overflow.code(), tonic::Code::Unavailable);
        assert_eq!(start.elapsed(), Duration::ZERO);
        let error = queued.await.expect_err("slot still held");
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(start.elapsed(), QUEUE_TIMEOUT);
        drop(running);
        let _next = capacity.enter().await.expect("slot freed");
        assert_eq!(start.elapsed(), QUEUE_TIMEOUT);
    }
}
