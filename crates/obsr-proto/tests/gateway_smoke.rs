use std::error::Error;
use std::iter::Once;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use obsr_proto::worker::v1::worker_gateway_client::WorkerGatewayClient;
use obsr_proto::worker::v1::worker_gateway_server::{WorkerGateway, WorkerGatewayServer};
use obsr_proto::worker::v1::{
    BeginUploadRequest, BeginUploadResponse, CommitResultRequest, CommitResultResponse,
    ExecutionClass, Hello, ResolveInputsRequest, ResolveInputsResponse, ResourceVector,
    SessionRequest, SessionResponse, SourceInput, StreamLogRequest, StreamLogResponse, Welcome,
    session_request, session_response,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_stream::Iter;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Endpoint, Server};
use tonic::{Request, Response, Status, Streaming};

const AUTHORIZATION: &str = "Bearer oidc-fixture";
const CAPABILITY: &str = "capability-fixture";
const SOURCE_URL: &str = "https://storage.example/source/123";
const JOB_ID: u64 = 42;
const ATTEMPT: u32 = 2;

struct SmokeGateway;

#[tonic::async_trait]
impl WorkerGateway for SmokeGateway {
    type SessionStream = Iter<Once<Result<SessionResponse, Status>>>;

    async fn session(
        &self,
        request: Request<Streaming<SessionRequest>>,
    ) -> Result<Response<Self::SessionStream>, Status> {
        if request
            .metadata()
            .get("authorization")
            .is_none_or(|value| value != AUTHORIZATION)
        {
            return Err(Status::unauthenticated("expected fixture authorization"));
        }
        let first = request.into_inner().message().await?;
        let Some(session_request::Message::Hello(hello)) =
            first.and_then(|request| request.message)
        else {
            return Err(Status::invalid_argument("expected Hello"));
        };
        let welcome = SessionResponse {
            message: Some(session_response::Message::Welcome(Welcome {
                session_id: format!("session-{}", hello.worker_id),
                protocol_revision: hello.protocol_revision,
                heartbeat_interval: 30,
            })),
        };
        let replies = tokio_stream::iter(std::iter::once(Ok(welcome)));
        Ok(Response::new(replies))
    }

    async fn stream_log(
        &self,
        _: Request<Streaming<StreamLogRequest>>,
    ) -> Result<Response<StreamLogResponse>, Status> {
        Err(Status::unimplemented("outside the smoke scenario"))
    }

    async fn resolve_inputs(
        &self,
        request: Request<ResolveInputsRequest>,
    ) -> Result<Response<ResolveInputsResponse>, Status> {
        let metadata = request.metadata();
        if metadata
            .get("authorization")
            .is_none_or(|value| value != AUTHORIZATION)
        {
            return Err(Status::unauthenticated("expected fixture authorization"));
        }
        if metadata
            .get("obsr-capability")
            .is_none_or(|value| value != CAPABILITY)
        {
            return Err(Status::permission_denied("expected fixture capability"));
        }
        let request = request.into_inner();
        if (request.job_id, request.attempt) != (JOB_ID, ATTEMPT) {
            return Err(Status::invalid_argument("unexpected job attempt"));
        }
        Ok(Response::new(ResolveInputsResponse {
            sources: vec![SourceInput {
                name: "package.spec".into(),
                url: SOURCE_URL.into(),
                ..Default::default()
            }],
            binaries: Vec::new(),
        }))
    }

    async fn begin_upload(
        &self,
        _: Request<BeginUploadRequest>,
    ) -> Result<Response<BeginUploadResponse>, Status> {
        Err(Status::unimplemented("outside the smoke scenario"))
    }

    async fn commit_result(
        &self,
        _: Request<CommitResultRequest>,
    ) -> Result<Response<CommitResultResponse>, Status> {
        Err(Status::unimplemented("outside the smoke scenario"))
    }
}

async fn exercise_gateway(address: SocketAddr) -> Result<(), Box<dyn Error>> {
    let channel = Endpoint::from_shared(format!("http://{address}"))?
        .connect()
        .await?;
    let mut client = WorkerGatewayClient::new(channel);
    let (send, receive) = mpsc::channel(1);
    send.send(SessionRequest {
        message: Some(session_request::Message::Hello(Hello {
            worker_id: "smoke-worker".into(),
            protocol_revision: 1,
            slots: 1,
            capacity: Some(ResourceVector {
                cpu_millis: 1_000,
                memory_bytes: 1 << 30,
                disk_bytes: 10 << 30,
            }),
            execution_class: ExecutionClass::Container as i32,
            capabilities: vec!["network".into()],
            ..Default::default()
        })),
    })
    .await?;
    let mut request = Request::new(ReceiverStream::new(receive));
    request
        .metadata_mut()
        .insert("authorization", AUTHORIZATION.parse()?);
    let mut replies = client.session(request).await?.into_inner();
    let welcome = replies
        .message()
        .await?
        .expect("gateway sends Welcome before the client half-closes");
    assert_eq!(
        welcome.message,
        Some(session_response::Message::Welcome(Welcome {
            session_id: "session-smoke-worker".into(),
            protocol_revision: 1,
            heartbeat_interval: 30,
        }))
    );
    drop(send);

    let mut request = Request::new(ResolveInputsRequest {
        job_id: JOB_ID,
        attempt: ATTEMPT,
    });
    let metadata = request.metadata_mut();
    metadata.insert("authorization", AUTHORIZATION.parse()?);
    metadata.insert("obsr-capability", CAPABILITY.parse()?);
    let resolved = client.resolve_inputs(request).await?.into_inner();
    let [source] = resolved.sources.as_slice() else {
        panic!("gateway must return a single source for the fixture");
    };
    assert_eq!(source.name, "package.spec");
    assert_eq!(source.url, SOURCE_URL);
    Ok(())
}

#[tokio::test]
async fn gateway_exchanges_session_and_unary_messages_on_loopback() -> Result<(), Box<dyn Error>> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let address = listener.local_addr()?;
    let server = Server::builder().serve_with_incoming(
        WorkerGatewayServer::new(SmokeGateway),
        TcpListenerStream::new(listener),
    );
    timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = server => panic!("loopback gateway stopped before the client finished: {result:?}"),
            result = exercise_gateway(address) => result,
        }
    })
    .await?
}
