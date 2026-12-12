use std::path::PathBuf;
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, HeaderMap};
use tonic::metadata::MetadataMap;
use tonic::transport::{Channel, ClientTlsConfig, Endpoint};
use tonic::{Request, Status};

use crate::{ServiceToken, ServiceTokenError};

use super::proto::GetBuildInfoRequest;
use super::proto::build_info_service_client::BuildInfoServiceClient;
use super::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_UPLOAD_BYTES};

/// Mount path for the projected token used to call the scheduler's buildinfo service.
pub const DEFAULT_BUILDINFO_TOKEN_PATH: &str = "/var/run/secrets/obsr/buildinfo/token";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// Authenticated client for one scheduler's on-demand build information service.
#[derive(Clone, Debug)]
pub struct BuildInfoClient {
    rpc: BuildInfoServiceClient<Channel>,
    token: ServiceToken,
}

impl BuildInfoClient {
    /// Creates a lazy channel and reads the projected token anew for each RPC.
    ///
    /// # Errors
    ///
    /// Returns a transport error for an invalid endpoint or TLS configuration.
    ///
    /// # Panics
    ///
    /// Must be called from a Tokio runtime.
    pub fn new(endpoint: &str, token_path: PathBuf) -> Result<Self, tonic::transport::Error> {
        let mut endpoint =
            Endpoint::from_shared(endpoint.to_owned())?.connect_timeout(Duration::from_secs(5));
        if endpoint.uri().scheme_str() == Some("https") {
            endpoint = endpoint.tls_config(ClientTlsConfig::new().with_native_roots())?;
        }
        Ok(Self {
            rpc: BuildInfoServiceClient::new(endpoint.connect_lazy())
                .max_encoding_message_size(MAX_REQUEST_BYTES)
                .max_decoding_message_size(MAX_RESPONSE_BYTES),
            token: ServiceToken::new(token_path),
        })
    }

    /// Computes build information and returns the scheduler's XML response.
    ///
    /// # Errors
    ///
    /// Returns a gRPC status for oversized uploads, unavailable credentials or transport,
    /// expired requests, or errors reported by the scheduler.
    pub async fn get_build_info(&self, request: GetBuildInfoRequest) -> Result<String, Status> {
        if request
            .upload
            .as_ref()
            .is_some_and(|upload| upload.len() > MAX_UPLOAD_BYTES)
        {
            return Err(Status::resource_exhausted(format!(
                "buildinfo upload exceeds {MAX_UPLOAD_BYTES} bytes"
            )));
        }
        tokio::time::timeout(REQUEST_TIMEOUT, self.request(request))
            .await
            .map_err(|_| Status::deadline_exceeded("buildinfo request timed out"))?
    }

    async fn request(&self, message: GetBuildInfoRequest) -> Result<String, Status> {
        let authorization = self.token.authorization().await.map_err(|err| match err {
            ServiceTokenError::Read(_) => {
                Status::unavailable("could not read projected buildinfo token")
            }
            ServiceTokenError::Invalid => {
                Status::unauthenticated("invalid projected buildinfo token")
            }
        })?;
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, authorization);
        let mut request = Request::new(message);
        *request.metadata_mut() = MetadataMap::from_headers(headers);
        request.set_timeout(REQUEST_TIMEOUT);
        let response = self.rpc.clone().get_build_info(request).await?;
        Ok(response.into_inner().buildinfo_xml)
    }
}
