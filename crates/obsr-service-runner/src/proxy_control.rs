//! Authenticated control listener for short-lived sandbox egress sessions.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path as RoutePath, State},
    http::{HeaderMap, StatusCode, header},
    routing::{delete, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use obsr_egress::{BridgeSessionSpec, InterceptRule, PrivateOrigin, SessionSpec, Sessions};
use obsr_model::scm::{CredentialName, CredentialScope, ScmUrl};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use url::Url;

use crate::transfer::Https;

const CREDENTIAL_ROOT: &str = "/var/run/obsr/proxy-credentials";
const MAX_CONTROL_BODY: usize = 128 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(5);
const SESSION_LIFETIME: Duration = Duration::from_secs(330);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ControlConfig {
    bind: SocketAddr,
    token: PathBuf,
    credentials: Vec<CredentialConfig>,
    private_origins: Vec<PrivateOrigin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialConfig {
    name: CredentialName,
    origin: Url,
    path_prefix: String,
}

struct Control {
    token: PathBuf,
    credentials: Vec<(CredentialName, CredentialScope)>,
    private_origins: Vec<PrivateOrigin>,
    sessions: Sessions,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SessionRequest<'a> {
    pub(crate) repository: &'a str,
    pub(crate) credential: Option<CredentialName>,
    pub(crate) allow_public: bool,
    pub(crate) asset_origins: Option<Vec<Url>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Grant {
    pub(crate) id: String,
    pub(crate) token: String,
    pub(crate) origin_ca: Option<String>,
}

pub(crate) async fn bind(
    config: ControlConfig,
    sessions: Sessions,
    acceptor: TlsAcceptor,
) -> Result<(Https, Router)> {
    control_token(&config.token).await?;
    let mut credentials = Vec::with_capacity(config.credentials.len());
    for credential in config.credentials {
        ensure!(origin(&credential.origin), "invalid Git credential origin");
        let (host, port) = authority(&credential.origin).context("missing credential authority")?;
        let scope = CredentialScope::new(host, port, &credential.path_prefix)
            .context("invalid Git credential scope")?;
        ensure!(
            credentials.iter().all(|(name, _)| name != &credential.name),
            "duplicate Git credential name"
        );
        credentials.push((credential.name, scope));
    }
    let state = Arc::new(Control {
        token: config.token,
        credentials,
        private_origins: config.private_origins,
        sessions,
    });
    let router = Router::new()
        .route("/v1/sessions", post(create))
        .route("/v1/sessions/{id}", delete(revoke))
        .layer(DefaultBodyLimit::max(MAX_CONTROL_BODY))
        .with_state(state);
    let tcp = TcpListener::bind(config.bind)
        .await
        .context("bind proxy control listener")?;
    Ok((Https::new(tcp, acceptor), router))
}

async fn create(
    State(state): State<Arc<Control>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<(StatusCode, Json<Grant>), StatusCode> {
    authorize(&state.token, &headers).await?;
    let request: SessionRequest<'_> =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let repository = ScmUrl::parse(request.repository).map_err(|_| StatusCode::FORBIDDEN)?;
    let transport = Url::parse(repository.repository_url()).map_err(|_| StatusCode::FORBIDDEN)?;
    let mut target = transport.clone();
    target.set_path("/");
    let private = state
        .private_origins
        .iter()
        .find(|private| authority(&private.origin) == authority(&target));
    if private.is_none() && !request.allow_public {
        return Err(StatusCode::FORBIDDEN);
    }
    let authorization = match request.credential {
        None => None,
        Some(name) => {
            if transport.path() == "/"
                || !state
                    .credentials
                    .iter()
                    .any(|(configured, scope)| configured == &name && scope.allows(&repository))
            {
                return Err(StatusCode::FORBIDDEN);
            }
            Some(credential_header(&name).await?)
        }
    };
    let session = if let Some(asset_origins) = request.asset_origins {
        if !asset_origins.iter().all(origin) {
            return Err(StatusCode::FORBIDDEN);
        }
        let private_origins = state
            .private_origins
            .iter()
            .filter(|private| {
                let candidate = authority(&private.origin);
                candidate == authority(&target)
                    || asset_origins
                        .iter()
                        .any(|asset| authority(asset) == candidate)
            })
            .cloned()
            .collect();
        state.sessions.create_bridge(BridgeSessionSpec {
            repository: transport,
            authorization,
            lfs: repository.lfs_enabled(),
            asset_origins,
            private_origins,
            lifetime: SESSION_LIFETIME,
        })
    } else {
        let (tunnels, intercepts) = if let Some(authorization) = authorization {
            (
                Vec::new(),
                vec![InterceptRule {
                    origin: target,
                    path_prefix: transport.path().trim_end_matches('/').to_owned(),
                    authorization,
                }],
            )
        } else {
            (vec![target], Vec::new())
        };
        state.sessions.create(SessionSpec {
            tunnels,
            intercepts,
            private_origins: private.cloned().into_iter().collect(),
            lifetime: SESSION_LIFETIME,
        })
    }
    .map_err(|_| StatusCode::FORBIDDEN)?;
    let origin_ca = session
        .ca_pem
        .or_else(|| private.map(|private| private.ca_bundle.clone()));
    Ok((
        StatusCode::CREATED,
        Json(Grant {
            id: session.id,
            token: session.token,
            origin_ca,
        }),
    ))
}

async fn revoke(
    State(state): State<Arc<Control>>,
    headers: HeaderMap,
    RoutePath(id): RoutePath<String>,
) -> Result<StatusCode, StatusCode> {
    authorize(&state.token, &headers).await?;
    state.sessions.revoke(&id);
    Ok(StatusCode::NO_CONTENT)
}

async fn authorize(path: &Path, headers: &HeaderMap) -> Result<(), StatusCode> {
    let supplied = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .ok_or(StatusCode::FORBIDDEN)?;
    let expected = control_token(path)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let supplied = Sha256::digest(supplied);
    let expected = Sha256::digest(expected);
    if !bool::from(expected.as_slice().ct_eq(supplied.as_slice())) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

async fn control_token(path: &Path) -> Result<String> {
    let token = tokio::fs::read_to_string(path)
        .await
        .context("read proxy control token")?;
    let token = token.trim_end_matches(['\n', '\r']).to_owned();
    ensure!(
        (32..=512).contains(&token.len())
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'_' | b'.' | b'~')),
        "invalid proxy control token"
    );
    Ok(token)
}

async fn credential_header(name: &CredentialName) -> Result<String, StatusCode> {
    let dir = Path::new(CREDENTIAL_ROOT).join(name.as_str());
    let (username, password) = tokio::try_join!(
        tokio::fs::read(dir.join("username")),
        tokio::fs::read(dir.join("password"))
    )
    .map_err(|_| StatusCode::FORBIDDEN)?;
    if username.is_empty()
        || password.is_empty()
        || username.contains(&b':')
        || username.len().saturating_add(password.len()) > 4096
        || username.iter().chain(&password).any(u8::is_ascii_control)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let mut pair = username;
    pair.push(b':');
    pair.extend(password);
    Ok(format!("Basic {}", STANDARD.encode(pair)))
}

pub(crate) fn authority(url: &Url) -> Option<(&str, u16)> {
    Some((url.host_str()?, url.port_or_known_default()?))
}

pub(crate) fn origin(url: &Url) -> bool {
    url.scheme() == "https"
        && url.path() == "/"
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.domain().is_some()
        && url.port_or_known_default().is_some_and(|port| port != 0)
}

pub(crate) struct ControlClient {
    url: Url,
    http: reqwest::Client,
    token: PathBuf,
    pub(crate) ca_pem: String,
}

pub(crate) enum ControlError {
    Denied,
    Unavailable,
}

impl ControlClient {
    pub(crate) async fn new(url: Url, token: PathBuf, ca: &Path) -> Result<Self> {
        ensure!(origin(&url), "invalid proxy control origin");
        control_token(&token).await?;
        let ca_pem = tokio::fs::read_to_string(ca)
            .await
            .context("read proxy CA bundle")?;
        let roots = reqwest::Certificate::from_pem_bundle(ca_pem.as_bytes())
            .context("parse proxy CA bundle")?;
        ensure!(!roots.is_empty(), "proxy CA bundle is empty");
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .tls_certs_only(roots)
            .timeout(CONTROL_TIMEOUT)
            .build()
            .context("configure proxy control TLS client")?;
        Ok(Self {
            url: url.join("/v1/sessions")?,
            http,
            token,
            ca_pem,
        })
    }

    pub(crate) async fn create(&self, request: &SessionRequest<'_>) -> Result<Grant, ControlError> {
        let token = control_token(&self.token)
            .await
            .map_err(|_| ControlError::Unavailable)?;
        let response = self
            .http
            .post(self.url.clone())
            .bearer_auth(token)
            .json(request)
            .send()
            .await
            .map_err(|_| ControlError::Unavailable)?;
        match response.status() {
            StatusCode::CREATED => response.json().await.map_err(|_| ControlError::Unavailable),
            StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST => Err(ControlError::Denied),
            _ => Err(ControlError::Unavailable),
        }
    }

    pub(crate) async fn revoke(&self, grant: &Grant) {
        let Ok(token) = control_token(&self.token).await else {
            tracing::warn!("proxy session revocation unavailable");
            return;
        };
        let mut url = self.url.clone();
        if let Ok(mut path) = url.path_segments_mut() {
            path.push(&grant.id);
        }
        let response = self.http.delete(url).bearer_auth(token).send().await;
        if !response.is_ok_and(|response| response.status() == StatusCode::NO_CONTENT) {
            tracing::warn!("proxy session revocation unavailable");
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::serve::Listener as _;

    use super::*;

    #[tokio::test]
    async fn control_requires_the_projected_token_and_separate_origin_permission() {
        let dir = tempfile::tempdir().expect("control fixture");
        let key_path = dir.path().join("tls.key");
        let cert_path = dir.path().join("tls.crt");
        let token_path = dir.path().join("token");
        let wrong_path = dir.path().join("wrong-token");
        tokio::fs::write(&token_path, b"11111111111111111111111111111111\n")
            .await
            .expect("control token");
        tokio::fs::write(&wrong_path, b"22222222222222222222222222222222")
            .await
            .expect("wrong token");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("test certificate");
        tokio::fs::write(&cert_path, cert.cert.pem())
            .await
            .expect("cert file");
        tokio::fs::write(&key_path, cert.signing_key.serialize_pem())
            .await
            .expect("key file");
        let (listener, router) = bind(
            ControlConfig {
                bind: "127.0.0.1:0".parse().expect("control bind"),
                token: token_path.clone(),
                credentials: Vec::new(),
                private_origins: Vec::new(),
            },
            Sessions::default(),
            crate::tls::acceptor(&cert_path, &key_path).expect("control TLS"),
        )
        .await
        .expect("bind control");
        let url = Url::parse(&format!(
            "https://localhost:{}",
            listener.local_addr().expect("address").port(),
        ))
        .expect("control URL");
        let task = tokio::spawn(async { axum::serve(listener, router).await });
        let authorized = ControlClient::new(url.clone(), token_path, &cert_path)
            .await
            .expect("authorized client");
        let incorrect = ControlClient::new(url, wrong_path, &cert_path)
            .await
            .expect("unauthorized client");
        let mut request = SessionRequest {
            repository: "https://git.example.test/team/repository.git",
            credential: None,
            allow_public: false,
            asset_origins: None,
        };
        assert!(matches!(
            authorized.create(&request).await,
            Err(ControlError::Denied)
        ));
        request.allow_public = true;
        assert!(matches!(
            incorrect.create(&request).await,
            Err(ControlError::Denied)
        ));
        request.credential = Some("unconfigured".parse().expect("credential name"));
        assert!(matches!(
            authorized.create(&request).await,
            Err(ControlError::Denied)
        ));
        request.credential = None;
        let grant = authorized
            .create(&request)
            .await
            .ok()
            .expect("public tunnel");
        assert!(
            grant.origin_ca.is_none(),
            "public tunnel does not replace upstream trust"
        );
        authorized.revoke(&grant).await;

        request.asset_origins = Some(vec![
            Url::parse("https://assets.example.test").expect("allowlisted asset origin"),
        ]);
        let grant = authorized
            .create(&request)
            .await
            .ok()
            .expect("public bridge session");
        assert!(
            grant.origin_ca.is_some(),
            "even anonymous bridge fetches must go through the read-only interceptor"
        );
        authorized.revoke(&grant).await;

        request.asset_origins = Some(vec![
            Url::parse("https://assets.example.test/path").expect("not an origin"),
        ]);
        assert!(matches!(
            authorized.create(&request).await,
            Err(ControlError::Denied)
        ));
        task.abort();
    }
}
