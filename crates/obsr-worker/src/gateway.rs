//! TLS transport and request credentials for the worker control plane.

use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use obsr_proto::{
    MAX_PROJECT_CERTIFICATE_PEM_BYTES, MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES,
    capability::{CAPABILITY_METADATA_KEY, CapabilityToken},
    worker::v1::{
        project_certificate_client::ProjectCertificateClient,
        project_public_key_client::ProjectPublicKeyClient,
        worker_gateway_client::WorkerGatewayClient,
    },
};
use tokio::{fs, io::AsyncReadExt as _, time::Instant};
use tonic::{
    Request, Status,
    metadata::MetadataValue,
    service::{Interceptor, interceptor::InterceptedService},
    transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity},
};

use crate::{
    auth::{AccessToken, OidcClient, https_url, open_private_file},
    config::WorkerConfig,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

pub(crate) type Client = WorkerGatewayClient<InterceptedService<Channel, BearerAuth>>;

/// A shared dispatcher channel and its OIDC credentials.
#[derive(Clone)]
pub(crate) struct Gateway {
    channel: Channel,
    oidc: Arc<OidcClient>,
}

impl Gateway {
    /// Configures the channel without requiring the dispatcher or IdP to be up at startup.
    pub(crate) async fn new(config: &WorkerConfig) -> Result<Self> {
        let gateway = &config.gateway;
        let url = https_url(&gateway.url).context("invalid gateway URL")?;
        ensure!(
            url.path() == "/" && url.query().is_none(),
            "gateway URL must be an HTTPS origin"
        );
        let mut tls = ClientTlsConfig::new();
        if let Some(path) = &gateway.ca_file {
            let ca = fs::read(path).await.context("read gateway CA file")?;
            tls = tls.ca_certificate(Certificate::from_pem(ca));
        } else {
            tls = tls.with_native_roots();
        }
        match (&gateway.cert_file, &gateway.key_file) {
            (Some(cert_file), Some(key_file)) => {
                let cert = fs::read(cert_file)
                    .await
                    .context("read gateway client certificate")?;
                let mut key = Vec::new();
                open_private_file(key_file)
                    .await
                    .context("gateway client key")?
                    .read_to_end(&mut key)
                    .await
                    .context("read gateway client key")?;
                tls = tls.identity(Identity::from_pem(cert, key));
            }
            (None, None) => {}
            _ => bail!("gateway client certificate and key must be configured together"),
        }
        let endpoint = Endpoint::from_shared(String::from(url))
            .map_err(|_| anyhow::anyhow!("invalid gateway endpoint"))?
            .connect_timeout(CONNECT_TIMEOUT)
            .http2_keep_alive_interval(gateway.keepalive)
            .keep_alive_timeout(CONNECT_TIMEOUT)
            .keep_alive_while_idle(true)
            // A request timeout here would also apply to the long-lived Session.
            .tls_config(tls)
            .map_err(|_| anyhow::anyhow!("invalid gateway TLS configuration"))?;
        let oidc = OidcClient::new(&config.oidc).await?;
        Ok(Self {
            channel: endpoint.connect_lazy(),
            oidc: Arc::new(oidc),
        })
    }

    /// Creates a client with current authorization; call again before each job RPC/retry.
    pub(crate) async fn client(&self) -> Result<Client> {
        Ok(self.session_client().await?.0)
    }

    pub(crate) async fn project_certificate_client(
        &self,
    ) -> Result<ProjectCertificateClient<InterceptedService<Channel, BearerAuth>>> {
        let token = self.oidc.token().await?;
        Ok(
            ProjectCertificateClient::with_interceptor(self.channel.clone(), BearerAuth(token))
                // The protobuf bytes field adds a tag and a length varint.
                .max_decoding_message_size(MAX_PROJECT_CERTIFICATE_PEM_BYTES + 4),
        )
    }

    pub(crate) async fn project_public_key_client(
        &self,
    ) -> Result<ProjectPublicKeyClient<InterceptedService<Channel, BearerAuth>>> {
        let token = self.oidc.token().await?;
        Ok(
            ProjectPublicKeyClient::with_interceptor(self.channel.clone(), BearerAuth(token))
                // The protobuf bytes field adds a tag and a length varint.
                .max_decoding_message_size(MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES + 4),
        )
    }

    /// Creates a Session client and returns the deadline for reconnecting with a fresh token.
    pub(crate) async fn session_client(&self) -> Result<(Client, Instant)> {
        let token = self.oidc.token().await?;
        let expires_at = token.expires_at;
        let client = WorkerGatewayClient::with_interceptor(self.channel.clone(), BearerAuth(token))
            .max_encoding_message_size(MAX_MESSAGE_BYTES)
            .max_decoding_message_size(MAX_MESSAGE_BYTES);
        Ok((client, expires_at))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct BearerAuth(AccessToken);

impl Interceptor for BearerAuth {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if Instant::now() >= self.0.expires_at {
            return Err(Status::unavailable(
                "OIDC access token expired before dispatch",
            ));
        }
        request
            .metadata_mut()
            .insert("authorization", self.0.authorization.clone());
        Ok(request)
    }
}

/// Adds the job capability independently of the OIDC bearer header.
pub(crate) fn job_request<T>(body: T, cap: &CapabilityToken) -> Result<Request<T>> {
    let mut value = MetadataValue::try_from(cap.as_str())
        .map_err(|_| anyhow::anyhow!("invalid job capability metadata"))?;
    value.set_sensitive(true);
    let mut request = Request::new(body);
    request
        .metadata_mut()
        .insert(CAPABILITY_METADATA_KEY, value);
    Ok(request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_is_sent_as_sensitive_job_metadata() -> Result<()> {
        let capability = CapabilityToken::try_from("obsrcap.v1.secret-capability".to_owned())?;
        let request = job_request((), &capability)?;
        let metadata = request
            .metadata()
            .get(CAPABILITY_METADATA_KEY)
            .context("missing job capability")?;
        assert_eq!(metadata.to_str()?, capability.as_str());
        assert!(metadata.is_sensitive());
        assert!(!format!("{request:?}").contains("secret-capability"));
        Ok(())
    }
}
