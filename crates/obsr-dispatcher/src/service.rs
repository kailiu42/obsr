//! The gateway authenticates each RPC independently of the session connection.

use obsr_proto::worker::v1::{
    self, project_certificate_server::ProjectCertificate,
    project_public_key_server::ProjectPublicKey, worker_gateway_server::WorkerGateway,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming, metadata::MetadataMap};

use crate::{
    Gateway, capability, inputs, logs, project_certificate, project_public_key, session, upload,
};

impl Gateway {
    async fn authorize(
        &self,
        metadata: &MetadataMap,
        job: u64,
        attempt: u32,
    ) -> Result<capability::Authorized, Status> {
        let identity = self.0.auth.authenticate(metadata).await?;
        capability::authorize(self, &identity, metadata, job, attempt).await
    }
}

#[tonic::async_trait]
impl ProjectCertificate for Gateway {
    async fn get(
        &self,
        request: Request<v1::ProjectCertificateGetRequest>,
    ) -> Result<Response<v1::ProjectCertificateGetResponse>, Status> {
        let req = request.get_ref();
        let grant = self
            .authorize(request.metadata(), req.job_id, req.attempt)
            .await?;
        let certificate_pem = project_certificate::get(self, &grant).await?;
        Ok(Response::new(v1::ProjectCertificateGetResponse {
            certificate_pem,
        }))
    }
}

#[tonic::async_trait]
impl ProjectPublicKey for Gateway {
    async fn get(
        &self,
        request: Request<v1::ProjectPublicKeyGetRequest>,
    ) -> Result<Response<v1::ProjectPublicKeyGetResponse>, Status> {
        let req = request.get_ref();
        let grant = self
            .authorize(request.metadata(), req.job_id, req.attempt)
            .await?;
        let public_key_armored = project_public_key::get(self, &grant).await?;
        Ok(Response::new(v1::ProjectPublicKeyGetResponse {
            public_key_armored,
        }))
    }
}

#[tonic::async_trait]
impl WorkerGateway for Gateway {
    type SessionStream = ReceiverStream<Result<v1::SessionResponse, Status>>;

    async fn session(
        &self,
        request: Request<Streaming<v1::SessionRequest>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        if self.0.shutdown.is_cancelled() {
            return Err(Status::unavailable("dispatcher shutting down"));
        }
        let identity = self.0.auth.authenticate(request.metadata()).await?;
        session::open(self.clone(), identity, request.into_inner())
            .await
            .map(Response::new)
    }

    async fn stream_log(
        &self,
        request: Request<Streaming<v1::StreamLogRequest>>,
    ) -> Result<Response<v1::StreamLogResponse>, Status> {
        let identity = self.0.auth.authenticate(request.metadata()).await?;
        logs::stream(self, &identity, request)
            .await
            .map(Response::new)
    }

    async fn resolve_inputs(
        &self,
        request: Request<v1::ResolveInputsRequest>,
    ) -> Result<Response<v1::ResolveInputsResponse>, Status> {
        let req = request.get_ref();
        let grant = self
            .authorize(request.metadata(), req.job_id, req.attempt)
            .await?;
        inputs::resolve(self, &grant).await.map(Response::new)
    }

    async fn begin_upload(
        &self,
        request: Request<v1::BeginUploadRequest>,
    ) -> Result<Response<v1::BeginUploadResponse>, Status> {
        let req = request.get_ref();
        let (job, shard, expires_at) =
            capability::authorize_upload(self, request.metadata(), req.job_id, req.attempt).await?;
        upload::begin(self, job, shard, expires_at)
            .await
            .map(Response::new)
    }

    async fn commit_result(
        &self,
        request: Request<v1::CommitResultRequest>,
    ) -> Result<Response<v1::CommitResultResponse>, Status> {
        let req = request.get_ref();
        let (capability, target) = capability::authorize_commit(self, request.metadata(), req)
            .await
            .inspect_err(|status| {
                if status.code() == tonic::Code::FailedPrecondition {
                    tracing::warn!(
                        job_id = req.job_id,
                        attempt = req.attempt,
                        lease_id = req.lease_id,
                        "result commit failed attempt authorization"
                    );
                }
            })?;
        let req = request.into_inner();
        match target {
            capability::CommitTarget::Package(inputs) => {
                let grant = capability::Authorized { inputs, capability };
                upload::commit(self, &grant, req).await
            }
            capability::CommitTarget::Yocto {
                job,
                shard,
                arch,
                units,
            } => {
                upload::commit_yocto(
                    self,
                    job,
                    shard,
                    &arch,
                    req,
                    units.iter().map(|unit| &unit.unit),
                )
                .await
            }
        }
        .map(Response::new)
    }
}
