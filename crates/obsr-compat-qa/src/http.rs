//! Executes scenario steps against one HTTP target without persisting credentials.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use md5::{Digest, Md5};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Client, RequestBuilder, Url, redirect, retry};
use serde::{Deserialize, Serialize};

use crate::checksum::lowercase_hex;
use crate::rewrite::{self, Rewrites};
use crate::scenario::{self, Step};
use crate::token::{self, Session, Wire};

const RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
const TOKEN_RESPONSE_LIMIT: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    base_url: String,
    identities: BTreeMap<String, IdentityConfig>,
}

#[derive(Deserialize)]
#[serde(tag = "auth", rename_all = "kebab-case", deny_unknown_fields)]
enum IdentityConfig {
    Anonymous {},
    Basic {
        login: String,
        password: Option<String>,
        password_env: Option<String>,
    },
    Bearer {
        login: Option<String>,
        token_env: Option<String>,
        token_file: Option<PathBuf>,
    },
    ClientCredentials {
        login: Option<String>,
        token_url: String,
        client_id: String,
        client_secret_file: PathBuf,
    },
}

enum Secret {
    Literal(String),
    Environment(String),
    File(PathBuf),
}

impl Secret {
    fn read(&self) -> Result<Cow<'_, str>> {
        let value = match self {
            Self::Literal(value) => Cow::Borrowed(value.as_str()),
            Self::Environment(name) => Cow::Owned(read_env(name)?),
            Self::File(path) => {
                let mut value = fs::read_to_string(path).context("reading credential file")?;
                value.truncate(value.trim_end_matches(['\n', '\r']).len());
                Cow::Owned(value)
            }
        };
        ensure!(!value.is_empty(), "credential is empty");
        Ok(value)
    }
}

enum Identity {
    Anonymous,
    Basic {
        login: String,
        password: Secret,
    },
    Bearer {
        login: Option<String>,
        token: Secret,
    },
    ClientCredentials {
        login: Option<String>,
        token_url: Url,
        client_id: String,
        client_secret: Secret,
        cached: Option<CachedToken>,
    },
}

struct CachedToken {
    header: HeaderValue,
    refresh_at: Instant,
}

#[derive(Deserialize)]
pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    token_type: String,
    pub(crate) expires_in: Option<u64>,
}

/// Configured destination and isolated credentials for each scenario identity.
pub(crate) struct Target {
    base_url: Url,
    identities: BTreeMap<String, Identity>,
    client: Client,
    stock_kind: bool,
}

/// Raw response metadata and, when under the recording limit, its payload.
#[derive(Serialize)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) media_type: Option<String>,
    pub(crate) headers: BTreeMap<String, Vec<String>>,
    pub(crate) md5: String,
    pub(crate) size: u64,
    #[serde(skip)]
    pub(crate) body: Option<Vec<u8>>,
}

impl Target {
    pub(crate) fn load(path: &Path) -> Result<Self> {
        let directory = path.parent().context("target file has no directory")?;
        let source = fs::read_to_string(path)
            .with_context(|| format!("reading target config {}", path.display()))?;
        let config: Config = toml::from_str(&source).map_err(|error: toml::de::Error| {
            // A TOML diagnostic may include the original line or the invalid value.
            let line = error.span().map_or(1, |span| {
                source.as_bytes()[..span.start]
                    .iter()
                    .filter(|&&byte| byte == b'\n')
                    .count()
                    + 1
            });
            anyhow!("invalid target config {} at line {line}", path.display())
        })?;
        let base = match config
            .base_url
            .strip_prefix("${")
            .and_then(|value| value.strip_suffix('}'))
        {
            Some(name) => Cow::Owned(read_env(name)?),
            None => Cow::Borrowed(config.base_url.as_str()),
        };
        let base_url = parse_url(&base).context("invalid target base_url")?;
        ensure!(
            base_url.query().is_none(),
            "target base_url cannot contain a query"
        );
        drop(source);

        ensure!(!config.identities.is_empty(), "target has no identities");
        let identities = config
            .identities
            .into_iter()
            .map(|(name, config)| {
                ensure!(
                    scenario::valid_component(&name),
                    "invalid target identity name"
                );
                let identity = Identity::from_config(config, directory, &base_url)
                    .with_context(|| format!("configuring identity {name:?}"))?;
                Ok((name, identity))
            })
            .collect::<Result<_>>()?;

        let loopback = [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
        ];
        let client = Client::builder()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            // Do not rely on DNS to keep credentials for localhost on loopback.
            .resolve_to_addrs("localhost", &loopback)
            .timeout(TIMEOUT)
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            base_url,
            identities,
            client,
            stock_kind: false,
        })
    }

    pub(crate) fn enable_stock_kind(&mut self) -> Result<()> {
        ensure!(
            is_loopback(&self.base_url),
            "obsr-stock-kind replay requires a loopback port forward"
        );
        self.stock_kind = true;
        Ok(())
    }

    pub(crate) fn is_stock_kind(&self) -> bool {
        self.stock_kind
    }

    /// Returns the public base URL and known logins keyed by scenario identity.
    pub(crate) fn rewrites(&self) -> Rewrites {
        Rewrites {
            base_url: Some(self.base_literal().to_owned()),
            logins: self
                .identities
                .iter()
                .filter_map(|(name, identity)| Some((name.clone(), identity.login()?.to_owned())))
                .collect(),
        }
    }

    pub(crate) async fn execute(
        &mut self,
        step: &Step,
        directory: &Path,
        variables: &BTreeMap<String, String>,
    ) -> Result<Response> {
        let path = scenario::render(&step.request.path, variables)?;
        let url = self.request_url(&path)?;
        let relative = url
            .path()
            .strip_prefix(self.base_url.path().trim_end_matches('/'))
            .context("request left the target base path")?;
        ensure!(
            !token::is_endpoint(&path) && !token::is_endpoint(relative),
            "token endpoints require an in-memory token step"
        );
        let method = step.request.method.parse().context("invalid HTTP method")?;
        let mut request = self.client.request(method, url);
        for (name, value) in &step.request.headers {
            let header = scenario::request_header(name)?;
            let value = scenario::render(value, variables)?;
            let value = HeaderValue::from_str(&value)
                .with_context(|| format!("invalid request header {name}"))?;
            request = request.header(header, value);
        }
        if let Some(body) = &step.request.body {
            request = request.body(scenario::render(body, variables)?);
        } else if let Some(file) = &step.request.body_file {
            let path = scenario::resolve_body_file(directory, file)?;
            request = request.body(fs::read(&path).context("reading request body_file")?);
        }
        let auth = self
            .identities
            .get_mut(&step.identity)
            .with_context(|| format!("target has no identity {:?}", step.identity))?;
        let request = auth
            .apply(&self.client, request)
            .await
            .with_context(|| format!("authenticating identity {:?}", step.identity))?;
        let response = send(request).await?;
        read_response(response, &step.headers).await
    }

    /// Sends token operations through the bounded, assertion-only response path.
    pub(crate) async fn execute_token(
        &mut self,
        step: &Step,
        operation: &token::Step,
        session: &mut Session<'_>,
    ) -> Result<Response> {
        session.check_disposable_target(is_loopback(&self.base_url))?;
        let url = self.request_url(&step.request.path)?;
        if matches!(operation, token::Step::Cleanup) {
            return self.cleanup_tokens(step, session, url).await;
        }
        let url = session.request_url(operation, url)?;
        let request = self.client.request(
            step.request.method.parse().context("invalid HTTP method")?,
            url.clone(),
        );
        let request = match operation {
            token::Step::Trigger { header } => session.authenticate_trigger(request, *header)?,
            token::Step::Update { enabled } => {
                let request = request
                    .header(CONTENT_TYPE, "application/xml")
                    .body(format!("<token enabled=\"{enabled}\"/>"));
                self.authenticate_token_owner(step, request).await?
            }
            _ => self.authenticate_token_owner(step, request).await?,
        };
        let wire = read_token_response(request).await?;
        session.assert_response(operation, &url, wire)
    }

    async fn authenticate_token_owner(
        &mut self,
        step: &Step,
        request: RequestBuilder,
    ) -> Result<RequestBuilder> {
        let identity = self
            .identities
            .get_mut(&step.identity)
            .context("target has no token owner identity")?;
        identity
            .apply(&self.client, request)
            .await
            .context("authenticating token owner")
    }

    async fn cleanup_tokens(
        &mut self,
        step: &Step,
        session: &mut Session<'_>,
        url: Url,
    ) -> Result<Response> {
        let list = self.client.get(url.clone());
        let list = self.authenticate_token_owner(step, list).await?;
        let ids = read_token_response(list)
            .await
            .and_then(|wire| session.cleanup_ids(wire));
        // A broken list must not prevent revocation of an ID we already know.
        let (mut ids_to_delete, list_error) = match ids {
            Ok(ids) => (ids, None),
            Err(error) => (Default::default(), Some(error)),
        };
        if let Some(id) = session.created_id() {
            ids_to_delete.insert(id);
        }
        let mut failed = false;
        for id in ids_to_delete {
            let request = self.client.delete(token::id_url(url.clone(), id)?);
            let request = self.authenticate_token_owner(step, request).await?;
            failed |= match read_token_response(request).await {
                Ok(wire) => !session.cleanup_deleted(wire),
                Err(_) => true,
            };
        }
        session.clear();
        if let Some(error) = list_error {
            return Err(error);
        }
        ensure!(!failed, "could not revoke all scenario tokens");
        Ok(token::cleanup_response())
    }

    fn request_url(&self, path: &str) -> Result<Url> {
        scenario::validate_request_path(path)?;
        let url = Url::parse(&format!("{}{path}", self.base_literal()))
            .context("invalid rendered request URL")?;
        ensure!(
            url.origin() == self.base_url.origin(),
            "request left the target origin"
        );
        Ok(url)
    }

    fn base_literal(&self) -> &str {
        self.base_url.as_str().trim_end_matches('/')
    }
}

impl Identity {
    fn from_config(config: IdentityConfig, directory: &Path, base_url: &Url) -> Result<Self> {
        if !matches!(&config, IdentityConfig::Anonymous {}) {
            require_secure_transport(base_url)?;
        }
        match config {
            IdentityConfig::Anonymous {} => Ok(Self::Anonymous),
            IdentityConfig::Basic {
                login,
                password,
                password_env,
            } => {
                rewrite::validate_login(&login).context("invalid Basic login")?;
                let password = match (password, password_env) {
                    (Some(password), None) => Secret::Literal(password),
                    (None, Some(name)) => Secret::Environment(name),
                    _ => {
                        anyhow::bail!("Basic auth requires exactly one of password or password_env")
                    }
                };
                Ok(Self::Basic { login, password })
            }
            IdentityConfig::Bearer {
                login,
                token_env,
                token_file,
            } => {
                if let Some(login) = &login {
                    rewrite::validate_login(login).context("invalid Bearer login")?;
                }
                let token = match (token_env, token_file) {
                    (Some(name), None) => Secret::Environment(name),
                    (None, Some(path)) => Secret::File(directory.join(path)),
                    _ => {
                        anyhow::bail!("Bearer auth requires exactly one of token_env or token_file")
                    }
                };
                Ok(Self::Bearer { login, token })
            }
            IdentityConfig::ClientCredentials {
                login,
                token_url,
                client_id,
                client_secret_file,
            } => {
                if let Some(login) = &login {
                    rewrite::validate_login(login).context("invalid client credentials login")?;
                }
                let token_url = parse_url(&token_url).context("invalid token_url")?;
                require_secure_transport(&token_url).context("invalid token_url")?;
                ensure!(!client_id.is_empty(), "client_id is empty");
                Ok(Self::ClientCredentials {
                    login,
                    token_url,
                    client_id,
                    client_secret: Secret::File(directory.join(client_secret_file)),
                    cached: None,
                })
            }
        }
    }

    fn login(&self) -> Option<&str> {
        match self {
            Self::Anonymous => None,
            Self::Basic { login, .. } => Some(login),
            Self::Bearer { login, .. } | Self::ClientCredentials { login, .. } => login.as_deref(),
        }
    }

    async fn apply(&mut self, client: &Client, request: RequestBuilder) -> Result<RequestBuilder> {
        match self {
            Self::Anonymous => Ok(request),
            Self::Basic { login, password } => {
                let password = password.read()?;
                ensure!(
                    !password.chars().any(char::is_control),
                    "invalid Basic password"
                );
                Ok(request.basic_auth(login, Some(password)))
            }
            Self::Bearer { token, .. } => {
                let token = token.read()?;
                Ok(request.header(AUTHORIZATION, bearer_header(token.trim())?))
            }
            Self::ClientCredentials {
                token_url,
                client_id,
                client_secret,
                cached,
                ..
            } => {
                if let Some(token) = cached
                    && Instant::now() < token.refresh_at
                {
                    return Ok(request.header(AUTHORIZATION, token.header.clone()));
                }
                let secret = client_secret.read()?;
                let token = exchange_token(client, token_url, client_id, &secret).await?;
                let header = bearer_header(&token.access_token)?;
                *cached = token.expires_in.and_then(|seconds| {
                    // Refresh 30 seconds early, or halfway through a very short lifetime.
                    let lifetime = Duration::from_secs(seconds);
                    let refresh = lifetime
                        .saturating_sub(Duration::from_secs(30))
                        .max(lifetime / 2);
                    Some(CachedToken {
                        refresh_at: Instant::now().checked_add(refresh)?,
                        header: header.clone(),
                    })
                });
                Ok(request.header(AUTHORIZATION, header))
            }
        }
    }
}

fn read_env(name: &str) -> Result<String> {
    let mut bytes = name.bytes();
    ensure!(
        bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
        "invalid environment variable name"
    );
    env::var(name).map_err(|_| anyhow!("environment variable {name} is missing or not UTF-8"))
}

pub(crate) fn credential_url(value: &str) -> Result<Url> {
    let url = parse_url(value)?;
    require_secure_transport(&url)?;
    ensure!(url.query().is_none(), "unexpected query in endpoint");
    Ok(url)
}

fn parse_url(value: &str) -> Result<Url> {
    let url = Url::parse(value)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "URL must be HTTP(S) with no embedded credentials or fragment"
    );
    Ok(url)
}

fn require_secure_transport(url: &Url) -> Result<()> {
    if url.scheme() == "https" {
        return Ok(());
    }
    ensure!(
        is_loopback(url),
        "credentials require HTTPS or a loopback address"
    );
    Ok(())
}

fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|host| {
        host == "localhost"
            || host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback())
    })
}

fn bearer_header(token: &str) -> Result<HeaderValue> {
    let unpadded = token.trim_end_matches('=');
    ensure!(
        !unpadded.is_empty()
            && unpadded.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
            }),
        "invalid bearer token"
    );
    let mut header = HeaderValue::from_str(&format!("Bearer {token}"))?;
    header.set_sensitive(true);
    Ok(header)
}

pub(crate) async fn exchange_token(
    client: &Client,
    url: &Url,
    id: &str,
    secret: &str,
) -> Result<TokenResponse> {
    let request = client.post(url.clone()).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", id),
        ("client_secret", secret),
    ]);
    let mut response = send(request)
        .await
        .context("requesting OAuth access token")?;
    ensure!(
        response.status().is_success(),
        "token endpoint returned HTTP {}",
        response.status().as_u16()
    );
    let mut body = BoundedBody::new(TOKEN_RESPONSE_LIMIT, response.content_length());
    ensure!(body.bytes.is_some(), "token endpoint response too large");
    while let Some(chunk) = read_chunk(&mut response).await? {
        body.push(chunk.as_ref());
        ensure!(body.bytes.is_some(), "token endpoint response too large");
    }
    let body = body.bytes.context("token endpoint response too large")?;
    let token: TokenResponse =
        serde_json::from_slice(&body).map_err(|_| anyhow!("invalid token endpoint response"))?;
    ensure!(
        token.token_type.eq_ignore_ascii_case("bearer"),
        "token endpoint did not return a bearer token"
    );
    ensure!(
        token.expires_in != Some(0),
        "token endpoint returned an expired token"
    );
    Ok(token)
}

async fn send(request: RequestBuilder) -> Result<reqwest::Response> {
    request
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .context("sending HTTP request")
}

async fn read_chunk(response: &mut reqwest::Response) -> Result<Option<impl AsRef<[u8]> + use<>>> {
    response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)
        .context("reading HTTP response body")
}

async fn read_response(mut response: reqwest::Response, selected: &[String]) -> Result<Response> {
    let status = response.status().as_u16();
    let media_type = response
        .headers()
        .get(CONTENT_TYPE)
        .map(|header| {
            let value = header
                .to_str()
                .context("invalid Content-Type response header")?;
            let media_type = value.split(';').next().unwrap_or_default().trim();
            Ok::<_, anyhow::Error>(media_type.to_ascii_lowercase())
        })
        .transpose()?;
    let headers = selected_headers(response.headers(), selected)?;
    let mut body = BoundedBody::new(RESPONSE_LIMIT, response.content_length());
    let mut digest = Md5::new();
    let mut size = 0;
    while let Some(chunk) = read_chunk(&mut response).await? {
        let chunk = chunk.as_ref();
        size += chunk.len() as u64;
        digest.update(chunk);
        body.push(chunk);
    }
    Ok(Response {
        status,
        media_type,
        headers,
        md5: lowercase_hex(&digest.finalize()),
        size,
        body: body.bytes,
    })
}

async fn read_token_response(request: RequestBuilder) -> Result<Wire> {
    let mut response = send(request)
        .await
        .map_err(|_| anyhow!("sending token request failed"))?;
    let mut body = BoundedBody::new(TOKEN_RESPONSE_LIMIT, response.content_length());
    ensure!(
        body.bytes.is_some(),
        "token response exceeded retention limit"
    );
    while let Some(chunk) = read_chunk(&mut response)
        .await
        .map_err(|_| anyhow!("reading token response failed"))?
    {
        body.push(chunk.as_ref());
        ensure!(
            body.bytes.is_some(),
            "token response exceeded retention limit"
        );
    }
    let bytes = body
        .bytes
        .context("token response exceeded retention limit")?;
    Wire::new(response.status().as_u16(), response.headers(), bytes)
}

fn selected_headers(
    headers: &HeaderMap,
    selected: &[String],
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut retained = BTreeMap::new();
    for name in selected {
        let header = scenario::comparable_header(name)?;
        let values = headers
            .get_all(&header)
            .iter()
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_owned)
                    .with_context(|| format!("invalid selected response header {name}"))
            })
            .collect::<Result<Vec<_>>>()?;
        if !values.is_empty() {
            retained.insert(header.as_str().to_owned(), values);
        }
    }
    Ok(retained)
}

struct BoundedBody {
    limit: usize,
    bytes: Option<Vec<u8>>,
}

impl BoundedBody {
    fn new(limit: usize, content_length: Option<u64>) -> Self {
        Self {
            limit,
            bytes: (content_length.is_none_or(|length| length <= limit as u64)).then(Vec::new),
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        let Some(bytes) = &mut self.bytes else {
            return;
        };
        let len = bytes.len() + chunk.len();
        if len > self.limit {
            self.bytes = None;
        } else {
            if len > bytes.capacity() {
                let capacity = (bytes.capacity() * 2).max(len).min(self.limit);
                bytes.reserve_exact(capacity - bytes.len());
            }
            bytes.extend_from_slice(chunk);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml;

    fn write_admin_target(path: &Path, identity: &str) -> std::io::Result<()> {
        fs::write(
            path,
            format!("base_url = 'https://example.org/api/'\n[identities.admin]\n{identity}"),
        )
    }

    #[test]
    fn normalizes_public_logins_consistently_across_auth_methods() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.toml");
        let options = xml::Options::default();
        for (config, login) in [
            ("auth = 'basic'\npassword = 'not-used'", "Admin"),
            ("auth = 'bearer'\ntoken_file = 'not-used'", "Admin"),
            (
                "auth = 'client-credentials'\ntoken_url = 'https://example.org/token'\n\
                 client_id = 'not-the-login'\nclient_secret_file = 'not-used'",
                "obsr-admin",
            ),
        ] {
            write_admin_target(&path, &format!("{config}\nlogin = '{login}'"))?;
            let target = Target::load(&path)?;
            let input = format!(
                "<project name='home:{login}'><person userid='{login}'/>\
                 <url>https://example.org/api/docs</url><title>Administrator</title></project>"
            );
            let normalized = xml::normalize(input.as_bytes(), &options, &target.rewrites())?;
            assert_eq!(
                normalized.canonical,
                "<project name=\"home:{{login:admin}}\"><person userid=\"{{login:admin}}\">\
                 </person><url>{{base_url}}/docs</url><title>Administrator</title></project>",
                "{config}"
            );
        }
        Ok(())
    }

    #[test]
    fn bearer_without_a_public_login_leaves_user_ids_unchanged() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.toml");
        write_admin_target(&path, "auth = 'bearer'\ntoken_file = 'not-used'")?;
        let target = Target::load(&path)?;
        let rewrites = target.rewrites();
        assert!(rewrites.logins.is_empty());
        let normalized = xml::normalize(
            b"<person userid='Admin'/>",
            &xml::Options::default(),
            &rewrites,
        )?;
        assert_eq!(normalized.canonical, "<person userid=\"Admin\"></person>");
        Ok(())
    }

    #[test]
    fn rejects_anonymous_and_invalid_bearer_logins() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.toml");
        write_admin_target(&path, "auth = 'anonymous'\nlogin = 'Admin'")?;
        let error = Target::load(&path)
            .err()
            .context("expected anonymous login to be rejected")?;
        assert!(error.to_string().contains("invalid target config"));

        for login in ["''", "'ad:min'", r#""ad\u0009min""#] {
            write_admin_target(
                &path,
                &format!("auth = 'bearer'\ntoken_file = 'not-used'\nlogin = {login}"),
            )?;
            let error = Target::load(&path)
                .err()
                .with_context(|| format!("expected invalid Bearer login {login} to be rejected"))?;
            assert!(
                format!("{error:#}").contains("invalid Bearer login"),
                "{login}: {error:#}"
            );
        }
        Ok(())
    }

    #[test]
    fn refuses_plaintext_credentials_except_on_loopback() -> Result<()> {
        for url in [
            "http://localhost:3000",
            "http://127.0.0.1",
            "http://[::1]",
            "https://example.org",
        ] {
            require_secure_transport(&parse_url(url)?)?;
        }
        for url in ["http://localhost.example.org", "http://192.0.2.1"] {
            assert!(require_secure_transport(&parse_url(url)?).is_err(), "{url}");
        }
        assert!(parse_url("https://id:secret@example.org/").is_err());
        assert!(parse_url("https://example.org/#secret").is_err());
        Ok(())
    }

    #[test]
    fn strips_unselected_response_headers_and_preserves_repeated_values() -> Result<()> {
        let mut headers = HeaderMap::new();
        headers.append("vary", HeaderValue::from_static("Accept"));
        headers.append("vary", HeaderValue::from_static("Origin"));
        headers.insert("set-cookie", HeaderValue::from_static("session=secret"));
        headers.insert("etag", HeaderValue::from_static("\"123\""));
        let selected = selected_headers(&headers, &["VaRy".into(), "last-modified".into()])?;
        assert_eq!(
            selected,
            BTreeMap::from([("vary".into(), vec!["Accept".into(), "Origin".into()])])
        );
        assert!(selected_headers(&headers, &["SET-COOKIE".into()]).is_err());
        Ok(())
    }

    #[test]
    fn rejects_cross_origin_request_forms_after_substitution() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.toml");
        fs::write(
            &path,
            "base_url = 'http://localhost:3000/api/'\n[identities.anonymous]\nauth = 'anonymous'",
        )?;
        let target = Target::load(&path)?;
        for rendered in [
            "//example.org",
            "/\\example.org",
            "https://example.org",
            "/#ignored",
        ] {
            assert!(target.request_url(rendered).is_err(), "{rendered}");
        }
        assert_eq!(
            target.request_url("/about?details=1")?.as_str(),
            "http://localhost:3000/api/about?details=1"
        );
        Ok(())
    }

    #[test]
    fn never_includes_inline_secrets_in_target_parse_errors() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("target.toml");
        fs::write(
            &path,
            "base_url = 'https://example.org'\n[identities.admin]\nauth = 'basic'\npassword = 'sentinel' extra",
        )?;
        let error = Target::load(&path)
            .err()
            .context("expected target parse error")?;
        assert!(!format!("{error:#}").contains("sentinel"));
        Ok(())
    }

    #[test]
    fn discards_an_overflowing_chunked_body_without_exposing_its_prefix() {
        let mut body = BoundedBody::new(8, None);
        body.push(b"1234");
        body.push(b"5678");
        assert_eq!(body.bytes.as_deref(), Some(b"12345678".as_slice()));
        body.push(b"9");
        body.push(b"trailer");
        assert_eq!(body.bytes, None);
        assert!(BoundedBody::new(8, Some(9)).bytes.is_none());
    }

    #[tokio::test]
    async fn sensitive_http_body_never_returns_overflow_or_partial_bytes() -> Result<()> {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::thread;

        const SECRET: &str = "SentinelHttpCredential7Z8X9";
        let chunks = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nTransfer-Encoding: chunked\r\n\r\n\
             {:x}\r\n{SECRET}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            SECRET.len(),
            TOKEN_RESPONSE_LIMIT,
            "x".repeat(TOKEN_RESPONSE_LIMIT)
        );
        let truncated = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 128\r\n\r\n{SECRET}"
        );
        for (wire, expected) in [
            (chunks, "token response exceeded retention limit"),
            (truncated, "reading token response failed"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            let server = thread::spawn(move || {
                let (mut socket, _) = listener.accept()?;
                socket.set_read_timeout(Some(Duration::from_secs(2)))?;
                socket.set_write_timeout(Some(Duration::from_secs(2)))?;
                let mut connection = BufReader::new(&mut socket);
                let mut line = String::new();
                while connection.read_line(&mut line)? != 0 && line != "\r\n" {
                    line.clear();
                }
                socket.write_all(wire.as_bytes())
            });
            let client = Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()?;
            let error = read_token_response(client.get(format!("http://{address}/token")))
                .await
                .err()
                .context("bad network body was accepted")?;
            assert_eq!(error.to_string(), expected);
            assert!(!format!("{error:#}").contains(SECRET));
            server
                .join()
                .map_err(|_| anyhow!("loopback server panicked"))??;
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_cleanup_list_still_revokes_the_created_token() -> Result<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use axum::routing::{delete, get};
        use tokio::net::TcpListener;

        const SECRET: &str = "SentinelHttpCredential7Z8X9";
        let deletions = Arc::new(AtomicUsize::new(0));
        let observe_delete = Arc::clone(&deletions);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let app = Router::new()
            .route(
                "/person/alice/token",
                get(|| async { ([(CONTENT_TYPE, "text/xml")], format!("<directory {SECRET}")) }),
            )
            .route(
                "/person/alice/token/17",
                delete(move || async move {
                    observe_delete.fetch_add(1, Ordering::SeqCst);
                    ([(CONTENT_TYPE, "text/xml")], "<status code=\"ok\"/>")
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let directory = tempfile::tempdir()?;
        let config = directory.path().join("target.toml");
        fs::write(
            &config,
            format!("base_url = 'http://{address}'\n[identities.alice]\nauth = 'anonymous'"),
        )?;
        let mut target = Target::load(&config)?;
        let validator = crate::schema::Validator::load(Path::new(env!("CARGO_MANIFEST_DIR")))?;
        let mut session = Session::new(Some("p2-source-token-test"), true, &validator);
        let step: Step = toml::from_str(
            r#"
            kind = "http"
            name = "cleanup"
            identity = "alice"
            request = { method = "GET", path = "/person/alice/token" }
            body = { kind = "xml" }
            token = { action = "cleanup" }
            "#,
        )?;
        let url = target.request_url(&step.request.path)?;
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        let created = Wire::new(
            200,
            &headers,
            format!(
                "<status code=\"ok\"><data name=\"token\">{SECRET}</data>\
                 <data name=\"id\">17</data></status>"
            )
            .into_bytes(),
        )?;
        session.assert_response(&token::Step::Create, &url, created)?;
        let result = target.cleanup_tokens(&step, &mut session, url).await;
        server.abort();
        let error = result.err().context("malformed token list was accepted")?;
        assert!(!format!("{error:#}").contains(SECRET));
        assert_eq!(deletions.load(Ordering::SeqCst), 1);
        assert!(session.created_id().is_none());
        Ok(())
    }
}
