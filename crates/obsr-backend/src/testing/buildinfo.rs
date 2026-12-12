//! Loopback buildinfo service for exercising the facade and its API callers.

use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::PathBuf;

use obsr_model::types::Prpa;
use obsr_model::xml::{self, BuildInfo};
use obsr_storage_client::buildinfo::proto::build_info_service_server::{
    BuildInfoService, BuildInfoServiceServer,
};
use obsr_storage_client::buildinfo::proto::{
    GetBuildInfoRequest, GetBuildInfoResponse, get_build_info_request::Subject,
};
use obsr_storage_client::buildinfo::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use reqwest::Url;
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::task::{self, JoinHandle};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use crate::BuildInfoSubject;

const TEST_TOKEN: &str = "obsr-test-buildinfo-token";

/// A request received by the loopback scheduler after decoding the RPC.
#[derive(Debug)]
#[non_exhaustive]
pub struct BuildInfoCall {
    /// Project, repository, and architecture of the requested build.
    pub prpa: Prpa,
    /// Package or repository upload selected for the build.
    pub subject: BuildInfoSubject,
    /// Extra direct build dependencies.
    pub add: Vec<String>,
    /// Whether the caller requested the scheduler's job view.
    pub internal: bool,
    /// Whether the caller requested a dependency expansion trace.
    pub debug: bool,
    /// Recipe or cpio bytes for POST, or `None` for GET.
    pub upload: Option<Vec<u8>>,
}

/// Runs an authenticated buildinfo server on loopback until dropped.
#[derive(Debug)]
pub struct TestBuildInfoServer {
    endpoint: Url,
    token: NamedTempFile,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl TestBuildInfoServer {
    /// Starts the server, invoking `respond` for each authenticated request.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if the listener or test token file cannot be created.
    pub async fn start(
        respond: impl Fn(BuildInfoCall) -> Result<BuildInfo, Status> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        let mut token = NamedTempFile::new()?;
        token.write_all(TEST_TOKEN.as_bytes())?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = listener.local_addr()?;
        let endpoint = Url::parse(&format!("http://{address}"))
            .expect("loopback socket address is a valid HTTP endpoint");
        let service = BuildInfoServiceServer::new(Fixture(respond))
            .max_decoding_message_size(MAX_REQUEST_BYTES)
            .max_encoding_message_size(MAX_RESPONSE_BYTES);
        let task = task::spawn(
            Server::builder()
                .add_service(service)
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        Ok(Self {
            endpoint,
            token,
            task,
        })
    }

    /// Returns the URL to configure for the test's scheduler architecture.
    #[must_use]
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    /// Returns the token file path to supply to the facade.
    #[must_use]
    pub fn token_path(&self) -> PathBuf {
        self.token.path().to_owned()
    }
}

impl Drop for TestBuildInfoServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Fixture<F>(F);

#[tonic::async_trait]
impl<F> BuildInfoService for Fixture<F>
where
    F: Fn(BuildInfoCall) -> Result<BuildInfo, Status> + Send + Sync + 'static,
{
    async fn get_build_info(
        &self,
        request: Request<GetBuildInfoRequest>,
    ) -> Result<Response<GetBuildInfoResponse>, Status> {
        let token = request
            .metadata()
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        if token != Some(TEST_TOKEN) {
            return Err(Status::unauthenticated("invalid test buildinfo token"));
        }

        let request = request.into_inner();
        let prpa = Prpa::new(
            request
                .project
                .try_into()
                .map_err(|_| Status::invalid_argument("invalid project"))?,
            request
                .repository
                .try_into()
                .map_err(|_| Status::invalid_argument("invalid repository"))?,
            request
                .arch
                .try_into()
                .map_err(|_| Status::invalid_argument("invalid architecture"))?,
        );
        let subject = match request.subject {
            Some(Subject::Package(package)) => BuildInfoSubject::Package(
                package
                    .try_into()
                    .map_err(|_| Status::invalid_argument("invalid package"))?,
            ),
            Some(Subject::RepositoryFlavor(flavor)) => BuildInfoSubject::Repository {
                flavor: (!flavor.is_empty()).then_some(flavor),
            },
            None => return Err(Status::invalid_argument("missing buildinfo subject")),
        };
        let buildinfo = (self.0)(BuildInfoCall {
            prpa,
            subject,
            add: request.add,
            internal: request.internal,
            debug: request.debug,
            upload: request.upload,
        })?;
        let buildinfo_xml = xml::to_string(&buildinfo)
            .map_err(|_| Status::internal("could not encode test buildinfo"))?;
        Ok(Response::new(GetBuildInfoResponse { buildinfo_xml }))
    }
}
