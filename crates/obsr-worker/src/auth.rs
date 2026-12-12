//! OIDC client credentials and their in-memory refresh schedule.

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use reqwest::{
    Certificate, Client, Response,
    header::{AUTHORIZATION, HeaderValue},
    redirect::Policy,
};
use rustix::fs::OFlags;
use serde::{Deserialize, de::DeserializeOwned};
use tokio::{fs, io::AsyncReadExt as _, sync::Mutex, time::Instant};
use tonic::metadata::{Ascii, MetadataValue};
use url::{Url, form_urlencoded};

use crate::config::{Oidc, check_private_file};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_JSON_BYTES: usize = 1024 * 1024;
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
// Queued callers share a failed refresh as well as a successful one.
const REFRESH_RETRY_DELAY: Duration = Duration::from_secs(1);

pub(super) struct OidcClient {
    http: Client,
    issuer: String,
    discovery_url: Url,
    client_id: String,
    scope: String,
    secret_file: PathBuf,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    token_endpoint: Option<Url>,
    token: Option<AccessToken>,
    failed_refresh: Option<FailedRefresh>,
}

struct FailedRefresh {
    retry_at: Instant,
    reason: Arc<str>,
}

impl State {
    fn cached(&self, now: Instant) -> Option<Result<AccessToken>> {
        let valid = self.token.as_ref().filter(|token| now < token.expires_at);
        if let Some(token) = valid
            && now < token.refresh_at
        {
            return Some(Ok(token.clone()));
        }
        let failure = self.failed_refresh.as_ref().filter(|f| now < f.retry_at)?;
        Some(
            valid
                .cloned()
                .ok_or_else(|| anyhow::Error::msg(Arc::clone(&failure.reason))),
        )
    }
}

/// An opaque, sensitive bearer header with the access token's local deadlines.
#[derive(Clone)]
pub(super) struct AccessToken {
    pub(super) authorization: MetadataValue<Ascii>,
    pub(super) expires_at: Instant,
    refresh_at: Instant,
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessToken")
            .field("expires_at", &self.expires_at)
            .field("refresh_at", &self.refresh_at)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    token_endpoint: String,
}

impl Discovery {
    fn verify(self, issuer: &str) -> Result<Url> {
        // OIDC requires the discovered issuer to match the configured issuer exactly.
        ensure!(self.issuer == issuer, "OIDC discovery issuer mismatch");
        https_url(&self.token_endpoint).context("invalid OIDC token endpoint")
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    expires_in: u64,
}

impl TokenResponse {
    fn into_token(self, requested_at: Instant, received_at: Instant) -> Result<AccessToken> {
        ensure!(
            self.token_type.eq_ignore_ascii_case("Bearer"),
            "unsupported OIDC token type"
        );
        // RFC 6750 §2.1 permits '=' padding but no embedded whitespace or punctuation.
        let unpadded = self.access_token.trim_end_matches('=');
        ensure!(
            !unpadded.is_empty()
                && unpadded.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
                }),
            "malformed OIDC access token"
        );
        let lifetime = Duration::from_secs(self.expires_in);
        // Count from the start of the request so network time cannot extend token validity.
        let expires_at = requested_at
            .checked_add(lifetime)
            .context("invalid OIDC token lifetime")?;
        ensure!(expires_at > received_at, "OIDC token expired on receipt");
        let fraction = lifetime - lifetime / 5;
        let refresh_after = if lifetime <= REFRESH_MARGIN {
            // Refreshing a short-lived token a full minute early would preclude caching it.
            fraction
        } else {
            fraction.min(lifetime - REFRESH_MARGIN)
        };
        let mut authorization = MetadataValue::try_from(format!("Bearer {}", self.access_token))
            .map_err(|_| anyhow::anyhow!("malformed OIDC access token"))?;
        authorization.set_sensitive(true);
        Ok(AccessToken {
            authorization,
            expires_at,
            refresh_at: requested_at + refresh_after,
        })
    }
}

impl OidcClient {
    pub(super) async fn new(config: &Oidc) -> Result<Self> {
        let mut builder = Client::builder()
            .tls_backend_rustls()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT);
        if let Some(path) = &config.ca_file {
            let pem = fs::read(path).await.context("read OIDC CA file")?;
            let roots = Certificate::from_pem_bundle(&pem)
                .map_err(|_| anyhow::anyhow!("invalid OIDC CA bundle"))?;
            ensure!(!roots.is_empty(), "empty OIDC CA bundle");
            builder = builder.tls_certs_only(roots);
        }
        Ok(Self {
            http: builder
                .build()
                .map_err(|_| anyhow::anyhow!("configure OIDC HTTP client"))?,
            discovery_url: discovery_url(&config.issuer)?,
            issuer: config.issuer.clone(),
            client_id: config.client_id.clone(),
            scope: config.scope.clone(),
            secret_file: config.client_secret_file.clone(),
            state: Mutex::default(),
        })
    }

    pub(super) async fn token(&self) -> Result<AccessToken> {
        // Concurrent slots share a single refresh, not one HTTP exchange per slot.
        let mut state = self.state.lock().await;
        if let Some(result) = state.cached(Instant::now()) {
            return result;
        }
        match self.refresh(&mut state).await {
            Ok(token) => {
                state.failed_refresh = None;
                state.token = Some(token.clone());
                Ok(token)
            }
            Err(error) => {
                let reason: Arc<str> = format!("{error:#}").into();
                // A slow exchange may have outlasted the cached token.
                let now = Instant::now();
                let result = if let Some(token) = &state.token
                    && now < token.expires_at
                {
                    tracing::warn!(error = %reason, "OIDC refresh failed; using cached access token");
                    Ok(token.clone())
                } else {
                    state.token = None;
                    Err(error)
                };
                state.failed_refresh = Some(FailedRefresh {
                    retry_at: now + REFRESH_RETRY_DELAY,
                    reason,
                });
                result
            }
        }
    }

    async fn refresh(&self, state: &mut State) -> Result<AccessToken> {
        let endpoint = match &state.token_endpoint {
            Some(endpoint) => endpoint.clone(),
            None => {
                let endpoint = self.discover().await?;
                state.token_endpoint = Some(endpoint.clone());
                endpoint
            }
        };
        self.exchange(endpoint).await
    }

    async fn discover(&self) -> Result<Url> {
        let response = self
            .http
            .get(self.discovery_url.clone())
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("OIDC discovery request failed"))?;
        let discovery: Discovery = decode(response).await.context("OIDC discovery response")?;
        discovery.verify(&self.issuer)
    }

    async fn exchange(&self, endpoint: Url) -> Result<AccessToken> {
        let authorization = {
            let secret = read_secret(&self.secret_file).await?;
            client_secret_basic(&self.client_id, &secret)
        };
        let form = [
            ("grant_type", "client_credentials"),
            ("scope", self.scope.as_str()),
        ];
        let fields = if self.scope.is_empty() {
            &form[..1]
        } else {
            &form[..]
        };
        let requested_at = Instant::now();
        let response = self
            .http
            .post(endpoint)
            .header(AUTHORIZATION, authorization)
            .form(fields)
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("OIDC token request failed"))?;
        let response: TokenResponse = decode(response).await.context("OIDC token response")?;
        response.into_token(requested_at, Instant::now())
    }
}

pub(super) fn https_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|_| anyhow::anyhow!("invalid URL"))?;
    ensure!(
        url.scheme() == "https"
            && url.host().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "expected an HTTPS URL without user information or a fragment"
    );
    Ok(url)
}

fn discovery_url(issuer: &str) -> Result<Url> {
    let mut url = https_url(issuer).context("invalid OIDC issuer URL")?;
    ensure!(
        url.query().is_none(),
        "OIDC issuer URL must not contain a query"
    );
    url.path_segments_mut()
        .map_err(|()| anyhow::anyhow!("invalid OIDC issuer path"))?
        .pop_if_empty()
        .extend([".well-known", "openid-configuration"]);
    Ok(url)
}

pub(super) async fn open_private_file(path: &Path) -> Result<fs::File> {
    // A rotated file must still be private. Inspect the opened inode, not the
    // path, and avoid blocking on a FIFO before we can reject it.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits() as i32)
        .open(path)
        .await
        .context("open private credential file")?;
    let metadata = file
        .metadata()
        .await
        .context("inspect private credential file")?;
    check_private_file(&metadata)?;
    Ok(file)
}

async fn read_secret(path: &Path) -> Result<String> {
    let mut file = open_private_file(path)
        .await
        .context("OIDC client secret")?;
    let mut secret = String::new();
    file.read_to_string(&mut secret)
        .await
        .context("read OIDC client secret")?;
    ensure!(!secret.trim().is_empty(), "empty OIDC client secret");
    secret.truncate(secret.trim_end_matches(['\r', '\n']).len());
    Ok(secret)
}

fn client_secret_basic(client_id: &str, secret: &str) -> HeaderValue {
    // OAuth form-encodes each component before applying Basic (RFC 6749 §2.3.1).
    let mut credential: String = form_urlencoded::byte_serialize(client_id.as_bytes()).collect();
    credential.push(':');
    credential.extend(form_urlencoded::byte_serialize(secret.as_bytes()));
    let mut encoded = String::from("Basic ");
    BASE64_STANDARD.encode_string(credential, &mut encoded);
    let mut header = HeaderValue::from_str(&encoded).expect("base64 encodes to visible ASCII");
    header.set_sensitive(true);
    header
}

async fn decode<T: DeserializeOwned>(mut response: Response) -> Result<T> {
    let status = response.status();
    if !status.is_success() {
        bail!("HTTP status {}", status.as_u16());
    }
    let length = response.content_length().unwrap_or_default();
    ensure!(length <= MAX_JSON_BYTES as u64, "response body too large");
    let mut body = Vec::with_capacity(length as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| anyhow::anyhow!("read response body"))?
    {
        ensure!(
            chunk.len() <= MAX_JSON_BYTES - body.len(),
            "response body too large"
        );
        body.extend_from_slice(&chunk);
    }
    // Neither token response bodies nor upstream error details may reach logs.
    serde_json::from_slice(&body).map_err(|_| anyhow::anyhow!("invalid response body"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(access_token: &str, expires_in: u64) -> TokenResponse {
        TokenResponse {
            access_token: access_token.to_owned(),
            token_type: "bearer".to_owned(),
            expires_in,
        }
    }

    #[test]
    fn refresh_uses_the_earlier_margin_without_immediately_expiring_short_lived_tokens()
    -> Result<()> {
        let requested_at = Instant::now();
        for (lifetime, refresh) in [(30, 24), (90, 30), (600, 480)] {
            let token = response("header.payload.signature", lifetime)
                .into_token(requested_at, requested_at + Duration::from_secs(1))?;
            assert_eq!(
                token.refresh_at,
                requested_at + Duration::from_secs(refresh)
            );
            assert_eq!(
                token.expires_at,
                requested_at + Duration::from_secs(lifetime)
            );
        }
        let received_at = requested_at + Duration::from_secs(2);
        assert!(
            response("expired", 2)
                .into_token(requested_at, received_at)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn refresh_cooldown_never_extends_token_lifetime() -> Result<()> {
        let now = Instant::now();
        let token = response("fixture-original", 2).into_token(now, now)?;
        let expiry = token.expires_at;
        let retry_at = token.refresh_at + REFRESH_RETRY_DELAY;
        let state = State {
            failed_refresh: Some(FailedRefresh {
                retry_at,
                reason: "HTTP status 503".into(),
            }),
            token: Some(token),
            ..State::default()
        };
        let cached = state.cached(expiry - Duration::from_millis(1)).unwrap()?;
        assert_eq!(cached.expires_at, expiry);
        assert!(state.cached(expiry).unwrap().is_err());
        assert!(state.cached(retry_at).is_none());
        Ok(())
    }

    #[test]
    fn authorization_is_sensitive_and_malformed_token_errors_do_not_echo_the_value() -> Result<()> {
        let now = Instant::now();
        let accepted = response("not-for-logs=", 90).into_token(now, now)?;
        assert_eq!(accepted.authorization.to_str()?, "Bearer not-for-logs=");
        assert!(accepted.authorization.is_sensitive());
        assert!(!format!("{accepted:?}").contains("not-for-logs"));
        for invalid in ["", "not-for-logs\nX-Attack: true", "not-for=logs"] {
            let rejected = response(invalid, 90)
                .into_token(now, now)
                .expect_err("malformed bearer token");
            assert!(!format!("{rejected:?}").contains("not-for"));
        }
        Ok(())
    }

    #[test]
    fn basic_auth_form_encodes_both_components_before_base64() -> Result<()> {
        let header = client_secret_basic("worker:blue", "a +b%é");
        let encoded = header
            .to_str()?
            .strip_prefix("Basic ")
            .context("Basic header")?;
        assert_eq!(
            BASE64_STANDARD.decode(encoded)?,
            b"worker%3Ablue:a+%2Bb%25%C3%A9"
        );
        assert!(header.is_sensitive());
        Ok(())
    }

    #[test]
    fn discovery_preserves_realm_path_and_rejects_insecure_token_endpoints() -> Result<()> {
        let issuer = "https://idp.example/realms/build";
        assert_eq!(
            discovery_url(issuer)?.as_str(),
            "https://idp.example/realms/build/.well-known/openid-configuration"
        );
        for endpoint in [
            "http://idp.example/token",
            "https://embedded:credential@idp.example/token",
            "https://idp.example/token#fragment",
        ] {
            let discovery = Discovery {
                issuer: issuer.to_owned(),
                token_endpoint: endpoint.to_owned(),
            };
            assert!(discovery.verify(issuer).is_err(), "accepted {endpoint}");
        }
        let discovery = Discovery {
            issuer: format!("{issuer}/other"),
            token_endpoint: "https://idp.example/token".to_owned(),
        };
        assert!(discovery.verify(issuer).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn reading_a_secret_observes_rotation_and_refuses_a_public_replacement() -> Result<()> {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("secret");
        let replacement = dir.path().join("replacement");
        for (path, secret) in [(&path, "first\n"), (&replacement, "second\n")] {
            use std::io::Write as _;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?
                .write_all(secret.as_bytes())?;
            fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).await?;
        }
        assert_eq!(read_secret(&path).await?, "first");
        fs::rename(replacement, &path).await?;
        assert_eq!(read_secret(&path).await?, "second");
        fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).await?;
        assert!(read_secret(&path).await.is_err());
        Ok(())
    }
}
