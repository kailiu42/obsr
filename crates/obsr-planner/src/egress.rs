//! Controller-only control-plane access to the sandbox egress proxy.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use anyhow::{Context as _, Result, ensure};
use obsr_model::scm::CredentialName;
use obsr_storage_client::ServiceToken;
use reqwest::{Client, StatusCode, Url, header::AUTHORIZATION};
use serde::{Deserialize, Serialize};

use crate::{
    config::{number, required},
    fetch::SessionPolicy,
    job::{EGRESS_PORT, JobConfig},
    transfer::{DownloadStaging, EgressBootstrap},
};

#[derive(Serialize)]
pub(crate) struct CredentialGrant {
    pub(crate) name: CredentialName,
    pub(crate) origin: String,
    pub(crate) path_prefix: String,
}

#[derive(Deserialize)]
pub(crate) struct Observation {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) credentialed: bool,
}

#[derive(Deserialize)]
pub(crate) struct Session {
    id: String,
    token: String,
    pub(crate) origin_ca: Option<String>,
}

pub(crate) struct Egress {
    http: Client,
    control_url: Url,
    control_token: ServiceToken,
    lifetime_secs: u64,
    endpoint: SocketAddr,
    server_name: String,
    ca_pem: String,
    pub(crate) fetch_credential: ServiceToken,
    staging: DownloadStaging,
}

impl Egress {
    #[cfg(test)]
    pub(crate) fn for_test(
        http: Client,
        control_url: Url,
        control_token: ServiceToken,
        config: &JobConfig,
        directory: PathBuf,
        ca_pem: String,
    ) -> Result<Self> {
        let net = config
            .egress
            .as_ref()
            .context("test egress network absent")?;
        Ok(Self {
            http,
            control_url,
            fetch_credential: control_token.clone(),
            control_token,
            lifetime_secs: 120,
            endpoint: SocketAddr::new(net.service_address, EGRESS_PORT),
            server_name: format!("{}.{}.svc", net.service_name, config.controller_namespace),
            ca_pem,
            staging: DownloadStaging {
                directory,
                file_limit: config.download_file_limit,
                total_limit: config.download_total_limit,
            },
        })
    }

    pub(crate) async fn load(config: &JobConfig) -> Result<Option<Self>> {
        let Some(net) = &config.egress else {
            return Ok(None);
        };
        let lifetime_secs = number("EGRESS_LIFETIME_SECONDS", 7200_u64)?;
        ensure!(
            lifetime_secs > u64::from(config.deadline_seconds),
            "egress session lifetime must exceed the planner Job deadline"
        );
        let control_url = Url::parse(&required("EGRESS_CONTROL_URL")?)?;
        ensure!(
            control_url.scheme() == "https"
                && control_url.domain().is_some()
                && control_url.port() == Some(8445)
                && control_url.path() == "/"
                && control_url.username().is_empty()
                && control_url.password().is_none()
                && control_url.query().is_none()
                && control_url.fragment().is_none(),
            "invalid egress control endpoint"
        );
        let ca_pem = tokio::fs::read_to_string(required("EGRESS_CA_PATH")?)
            .await
            .context("read egress service CA")?;
        let roots = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())?;
        ensure!(!roots.is_empty(), "missing egress service CA");
        let http = Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .tls_certs_only(roots)
            .timeout(Duration::from_secs(10))
            .build()?;
        let control_token = ServiceToken::new(required("EGRESS_CONTROL_TOKEN")?);
        control_token.authorization().await?;
        let fetch_credential = ServiceToken::new(required("FETCH_CACHESTORE_TOKEN")?);
        fetch_credential.authorization().await?;

        // This subdirectory belongs exclusively to the single controller. Clear
        // files left by a killed process before any new attempts are accepted.
        let directory = PathBuf::from(required("FETCH_STAGE_DIR")?).join("attempts");
        match tokio::fs::remove_dir_all(&directory).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("clean planner staging directory"),
        }
        let mut builder = tokio::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&directory)
            .await
            .context("create private planner staging directory")?;
        Ok(Some(Self {
            http,
            control_url,
            control_token,
            lifetime_secs,
            endpoint: SocketAddr::new(net.service_address, EGRESS_PORT),
            server_name: format!("{}.{}.svc", net.service_name, config.controller_namespace),
            ca_pem,
            fetch_credential,
            staging: DownloadStaging {
                directory,
                file_limit: config.download_file_limit,
                total_limit: config.download_total_limit,
            },
        }))
    }

    pub(crate) async fn open(&self, policy: &SessionPolicy) -> Result<Option<Session>> {
        #[derive(Serialize)]
        struct Request<'a> {
            tunnels: &'a [String],
            credentials: &'a [CredentialGrant],
            lifetime_secs: u64,
        }
        let response = self
            .http
            .post(self.control_url.join("/v1/fetch-sessions")?)
            .header(AUTHORIZATION, self.control_token.authorization().await?)
            .json(&Request {
                tunnels: &policy.tunnels,
                credentials: &policy.credentials,
                lifetime_secs: self.lifetime_secs,
            })
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        match response.status() {
            StatusCode::CREATED => response
                .json()
                .await
                .map(Some)
                .map_err(reqwest::Error::without_url)
                .context("decode egress session"),
            StatusCode::BAD_REQUEST | StatusCode::FORBIDDEN => Ok(None),
            status => anyhow::bail!("egress session creation returned {status}"),
        }
    }

    pub(crate) fn bootstrap(&self, session: &Session) -> EgressBootstrap {
        EgressBootstrap {
            endpoint: self.endpoint,
            server_name: self.server_name.clone(),
            ca_pem: self.ca_pem.clone(),
            token: session.token.clone(),
        }
    }

    pub(crate) fn staging(&self) -> DownloadStaging {
        DownloadStaging {
            directory: self.staging.directory.clone(),
            file_limit: self.staging.file_limit,
            total_limit: self.staging.total_limit,
        }
    }

    pub(crate) async fn revoke(&self, session: &Session) -> Result<Vec<Observation>> {
        #[derive(Deserialize)]
        struct Audit {
            origins: Vec<Observation>,
        }
        let mut url = self.control_url.join("/v1/sessions")?;
        url.path_segments_mut()
            .map_err(|()| anyhow::anyhow!("invalid egress control endpoint"))?
            .push(&session.id);
        let response = self
            .http
            .delete(url)
            .header(AUTHORIZATION, self.control_token.authorization().await?)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?;
        ensure!(
            response.status() == StatusCode::OK,
            "egress session revocation returned {}",
            response.status()
        );
        Ok(response
            .json::<Audit>()
            .await
            .map_err(reqwest::Error::without_url)?
            .origins)
    }
}
