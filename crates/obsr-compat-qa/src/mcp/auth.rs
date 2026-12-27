//! Kind fixture authentication. Credentials stay in memory and are never evidence.

use std::{
    env, fs,
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use reqwest::{Certificate, Client, Response, Url, header, redirect::Policy};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::OnceCell;
use uuid::Uuid;

const MCP_CALLBACK: &str = "http://127.0.0.1:8765/callback";
const BFF_CALLBACK: &str = "/ui-api/v1/auth/callback";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    Bob,
    Alice,
    Admin,
}

impl Role {
    fn login(self) -> &'static str {
        match self {
            Self::Bob => "bob",
            Self::Alice => "alice",
            Self::Admin => "admin",
        }
    }

    fn password(self) -> Result<String> {
        secret(match self {
            Self::Bob => "OBSR_BOB_PASSWORD",
            Self::Alice => "OBSR_ALICE_PASSWORD",
            Self::Admin => "OBSR_ADMIN_PASSWORD",
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Audience {
    Api,
    ReadWrite,
    ReadOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CredentialClass {
    Human(Role, Audience),
    Machine(Audience),
    IdToken,
    RefreshToken,
}

pub(super) struct Identity {
    token: String,
    class: CredentialClass,
    expires_at: Option<u64>,
}

impl Identity {
    pub(super) fn token(&self) -> &str {
        &self.token
    }

    pub(super) fn class(&self) -> CredentialClass {
        self.class
    }

    /// Await the unmodified access token's actual expiry, including clock tolerance.
    pub(super) async fn wait_expired(&self) -> Result<()> {
        let deadline = self
            .expires_at
            .context("credential is not an access token with an expiry")?
            .checked_add(2)
            .context("invalid access token expiry")?;
        let remaining = deadline.saturating_sub(unix_now()?);
        ensure!(
            remaining <= 600,
            "Kind access token expiry exceeds the QA time budget"
        );
        tokio::time::sleep(Duration::from_secs(remaining)).await;
        ensure!(
            unix_now()? >= deadline,
            "wall clock moved during token expiry wait"
        );
        Ok(())
    }
}

pub(super) struct BffSession {
    http: Client,
    origin: Url,
    csrf: String,
}

impl BffSession {
    pub(super) fn http(&self) -> &Client {
        &self.http
    }

    pub(super) fn url(&self, path: &str) -> Result<Url> {
        let url = self
            .origin
            .join(path)
            .map_err(|_| anyhow!("invalid BFF path"))?;
        ensure!(
            url.origin() == self.origin.origin(),
            "BFF path changes origin"
        );
        Ok(url)
    }

    pub(super) fn csrf(&self) -> &str {
        &self.csrf
    }
}

struct Discovery {
    authorization_endpoint: Url,
    token_endpoint: Url,
}

#[derive(Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

#[derive(Deserialize)]
struct TokenSet {
    access_token: String,
    id_token: Option<String>,
    refresh_token: Option<String>,
}

pub(super) struct Authority {
    issuer: Url,
    api: Url,
    mcp: Url,
    bff: Url,
    roots: Vec<Certificate>,
    resolve: Option<SocketAddr>,
    discovery: OnceCell<Discovery>,
}

impl Authority {
    pub(super) fn from_env() -> Result<Self> {
        let roots = match env::var_os("OBSR_MCP_CA") {
            None => Vec::new(),
            Some(path) => {
                let pem = fs::read(path).context("read OBSR_MCP_CA")?;
                let roots = Certificate::from_pem_bundle(&pem).context("parse OBSR_MCP_CA")?;
                ensure!(!roots.is_empty(), "OBSR_MCP_CA contains no certificates");
                roots
            }
        };
        let resolve = env::var("OBSR_MCP_RESOLVE")
            .ok()
            .map(|ip| ip.parse().context("OBSR_MCP_RESOLVE is not an IP address"))
            .transpose()?
            .map(|ip| SocketAddr::new(ip, 0));
        Ok(Self {
            issuer: env_url("OBSR_MCP_ISSUER", true)?,
            api: env_url("OBSR_MCP_API_URL", false)?,
            mcp: env_url("OBSR_MCP_URL", false)?,
            bff: env_url("OBSR_MCP_BFF_URL", false)?,
            roots,
            resolve,
            discovery: OnceCell::new(),
        })
    }

    pub(super) fn api_url(&self, path: &str) -> Result<Url> {
        let url = self
            .api
            .join(path)
            .map_err(|_| anyhow!("invalid API path"))?;
        ensure!(url.origin() == self.api.origin(), "API path changes origin");
        Ok(url)
    }

    pub(super) async fn human(&self, role: Role, audience: Audience) -> Result<Identity> {
        let (client, tokens) = self.human_tokens(role, audience).await?;
        self.access(
            tokens.access_token,
            client,
            CredentialClass::Human(role, audience),
        )
    }

    pub(super) async fn non_access(
        &self,
        role: Role,
        audience: Audience,
    ) -> Result<(Identity, Identity)> {
        let (_, tokens) = self.human_tokens(role, audience).await?;
        let id = Identity {
            token: tokens
                .id_token
                .context("OIDC response did not issue an ID token")?,
            class: CredentialClass::IdToken,
            expires_at: None,
        };
        let refresh = Identity {
            token: tokens
                .refresh_token
                .context("OIDC response did not issue a refresh token")?,
            class: CredentialClass::RefreshToken,
            expires_at: None,
        };
        ensure!(
            !id.token.is_empty() && !refresh.token.is_empty(),
            "OIDC issued an empty non-access credential"
        );
        ensure!(
            id.token != tokens.access_token
                && refresh.token != tokens.access_token
                && id.token != refresh.token,
            "OIDC did not issue distinct access, ID and refresh credentials"
        );
        Ok((id, refresh))
    }

    pub(super) async fn machine(&self, audience: Audience) -> Result<Identity> {
        let (client_id, var) = match audience {
            Audience::Api => ("obsr-ci", "OBSR_CI_SECRET"),
            Audience::ReadWrite => ("obsr-mcp-ci", "OBSR_MCP_CI_SECRET"),
            Audience::ReadOnly => ("obsr-mcp-ci-readonly", "OBSR_MCP_CI_READONLY_SECRET"),
        };
        let secret = secret(var)?;
        let http = self.http()?;
        let tokens = self
            .exchange(
                &http,
                &[
                    ("client_id", client_id),
                    ("client_secret", &secret),
                    ("grant_type", "client_credentials"),
                ],
            )
            .await?;
        self.access(
            tokens.access_token,
            client_id,
            CredentialClass::Machine(audience),
        )
    }

    pub(super) async fn bff(&self, role: Role) -> Result<BffSession> {
        let http = self.http()?;
        let discovery = self.discover(&http).await?;
        let login = self.bff.join("/ui-api/v1/auth/login")?;
        let callback = self.bff.join(BFF_CALLBACK)?;
        let start = http
            .get(login)
            .send()
            .await
            .map_err(|_| anyhow!("BFF login request failed"))?;
        let authorization = redirect(&start, &discovery.authorization_endpoint, "BFF login")?;
        ensure!(
            authorization
                .query_pairs()
                .any(|(key, value)| key == "code_challenge_method" && value == "S256"),
            "BFF did not request PKCE S256"
        );
        let completion = self
            .login_form(&http, authorization, &callback, role)
            .await?;
        let done = http
            .get(completion)
            .send()
            .await
            .map_err(|_| anyhow!("BFF callback request failed"))?;
        let landing = redirect_location(&done, "BFF callback")?;
        ensure!(
            landing.origin() == self.bff.origin()
                && !landing.query_pairs().any(|(key, _)| key == "login_error"),
            "BFF did not complete the fixture login"
        );
        let session: Value = checked_json(
            http.get(self.bff.join("/ui-api/v1/session")?).send().await,
            "BFF session",
        )
        .await?;
        let roles = session["user"]["global_roles"]
            .as_array()
            .context("BFF session omitted roles")?;
        ensure!(
            session["user"]["login"].as_str() == Some(role.login())
                && roles.iter().any(|name| name.as_str() == Some("Admin")) == (role == Role::Admin),
            "BFF session principal or Admin role does not match the fixture"
        );
        let csrf = session["csrf_token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .context("BFF session omitted its CSRF token")?
            .to_owned();
        Ok(BffSession {
            http,
            origin: self.bff.clone(),
            csrf,
        })
    }

    fn http(&self) -> Result<Client> {
        let mut builder = Client::builder()
            .no_proxy()
            .retry(reqwest::retry::never())
            .redirect(Policy::none())
            .referer(false)
            .cookie_store(true)
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30));
        if let Some(ip) = self.resolve {
            for url in [&self.issuer, &self.api, &self.mcp, &self.bff] {
                builder =
                    builder.resolve(url.host_str().context("fixture URL has no hostname")?, ip);
            }
        }
        if !self.roots.is_empty() {
            builder = builder.tls_certs_merge(self.roots.clone());
        }
        builder
            .build()
            .context("construct fixture authentication HTTP client")
    }

    async fn discover(&self, http: &Client) -> Result<&Discovery> {
        self.discovery
            .get_or_try_init(|| async {
                let mut metadata = self.issuer.clone();
                metadata.set_path(&format!(
                    "{}/.well-known/openid-configuration",
                    self.issuer.path()
                ));
                let discovery: DiscoveryDocument =
                    checked_json(http.get(metadata).send().await, "OIDC discovery").await?;
                let authorization_endpoint = self.issuer_endpoint("protocol/openid-connect/auth");
                let token_endpoint = self.issuer_endpoint("protocol/openid-connect/token");
                ensure!(
                    discovery.issuer == self.issuer.as_str()
                        && discovery.authorization_endpoint == authorization_endpoint.as_str()
                        && discovery.token_endpoint == token_endpoint.as_str(),
                    "OIDC discovery does not match the configured Keycloak issuer and endpoints"
                );
                Ok(Discovery {
                    authorization_endpoint,
                    token_endpoint,
                })
            })
            .await
    }

    fn issuer_endpoint(&self, path: &str) -> Url {
        let mut url = self.issuer.clone();
        url.set_path(&format!("{}/{path}", self.issuer.path()));
        url
    }

    async fn human_tokens(
        &self,
        role: Role,
        audience: Audience,
    ) -> Result<(&'static str, TokenSet)> {
        let (client, callback, scopes) = match audience {
            Audience::Api => (
                "obsr-webui",
                self.bff.join(BFF_CALLBACK)?,
                "openid profile email",
            ),
            Audience::ReadWrite => ("obsr-mcp-agent", Url::parse(MCP_CALLBACK)?, "openid"),
            Audience::ReadOnly => (
                "obsr-mcp-agent-readonly",
                Url::parse(MCP_CALLBACK)?,
                "openid",
            ),
        };
        let http = self.http()?;
        let verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let state = Uuid::new_v4().to_string();
        let nonce = Uuid::new_v4().to_string();
        let mut authorization = self.discover(&http).await?.authorization_endpoint.clone();
        authorization.query_pairs_mut().extend_pairs([
            ("client_id", client),
            ("response_type", "code"),
            ("scope", scopes),
            ("redirect_uri", callback.as_str()),
            ("code_challenge_method", "S256"),
            ("code_challenge", &challenge),
            ("state", &state),
            ("nonce", &nonce),
        ]);
        let completion = self
            .login_form(&http, authorization, &callback, role)
            .await?;
        let value = |key: &str| -> Result<String> {
            let mut matches = completion.query_pairs().filter(|(name, _)| name == key);
            let (_, value) = matches
                .next()
                .context("missing parameter in OIDC response")?;
            ensure!(
                !value.is_empty() && matches.next().is_none(),
                "ambiguous OIDC response"
            );
            Ok(value.into_owned())
        };
        ensure!(
            value("state")? == state && value("iss")? == self.issuer.as_str(),
            "OIDC response state or issuer did not match the request"
        );
        let code = value("code")?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("redirect_uri", callback.as_str()),
            ("code_verifier", &verifier),
            ("code", &code),
        ];
        let client_secret;
        if audience == Audience::Api {
            client_secret = secret("OBSR_WEBUI_SECRET")?;
            form.push(("client_secret", &client_secret));
        }
        let tokens = self.exchange(&http, &form).await?;
        if let Some(id_token) = &tokens.id_token {
            ensure!(
                claims(id_token)?["nonce"].as_str() == Some(&nonce),
                "OIDC ID token nonce did not match"
            );
        }
        Ok((client, tokens))
    }

    async fn login_form(
        &self,
        http: &Client,
        authorization: Url,
        callback: &Url,
        role: Role,
    ) -> Result<Url> {
        let page = http
            .get(authorization)
            .send()
            .await
            .map_err(|_| anyhow!("Keycloak login page request failed"))?;
        ensure!(
            page.status().is_success(),
            "Keycloak login page returned HTTP {}",
            page.status()
        );
        let page = page
            .text()
            .await
            .map_err(|_| anyhow!("could not read Keycloak login page"))?;
        let action = login_action(&page)?;
        let action =
            Url::parse(&action).map_err(|_| anyhow!("invalid Keycloak login form action"))?;
        let expected_action = self.issuer_endpoint("login-actions/authenticate");
        ensure!(
            same_target(&action, &expected_action) && action.query().is_some(),
            "Keycloak login form action is outside the configured issuer"
        );
        let password = role.password()?;
        let response = http
            .post(action)
            .form(&[("username", role.login()), ("password", password.as_str())])
            .send()
            .await
            .map_err(|_| anyhow!("Keycloak login submission failed"))?;
        let completion = redirect(&response, callback, "Keycloak login")?;
        ensure!(
            !completion.query_pairs().any(|(key, _)| key == "error"),
            "Keycloak rejected fixture login"
        );
        Ok(completion)
    }

    async fn exchange(&self, http: &Client, form: &[(&str, &str)]) -> Result<TokenSet> {
        let endpoint = &self.discover(http).await?.token_endpoint;
        checked_json(
            http.post(endpoint.clone()).form(form).send().await,
            "Keycloak token exchange",
        )
        .await
    }

    fn access(&self, token: String, client: &str, class: CredentialClass) -> Result<Identity> {
        let claims = claims(&token)?;
        ensure!(
            claims["iss"].as_str() == Some(self.issuer.as_str())
                && claims["azp"].as_str() == Some(client)
                && claims["sub"].as_str().is_some_and(|sub| !sub.is_empty())
                && claims["typ"].as_str() == Some("Bearer"),
            "Keycloak did not issue the expected fixture access token"
        );
        let audience = match class {
            CredentialClass::Human(_, audience) | CredentialClass::Machine(audience) => audience,
            CredentialClass::IdToken | CredentialClass::RefreshToken => {
                anyhow::bail!("expected access credential class")
            }
        };
        let resource = self.mcp.origin().ascii_serialization();
        let expected = match audience {
            Audience::Api => "obsr-api".to_owned(),
            Audience::ReadWrite => resource,
            Audience::ReadOnly => format!("{resource}/readonly"),
        };
        let aud = &claims["aud"];
        let audience_matches = aud.as_str() == Some(&expected)
            || aud.as_array().is_some_and(|items| {
                (audience == Audience::Api || items.len() == 1)
                    && items.iter().any(|value| value.as_str() == Some(&expected))
            });
        ensure!(
            audience_matches,
            "fixture access token audience is incorrect"
        );
        let expires_at = claims["exp"]
            .as_u64()
            .context("fixture access token has no exp claim")?;
        ensure!(
            expires_at > unix_now()?,
            "Keycloak issued an already expired fixture access token"
        );
        Ok(Identity {
            token,
            class,
            expires_at: Some(expires_at),
        })
    }
}

fn login_action(page: &str) -> Result<String> {
    // The Kind realm uses the stock Keycloak form; do not send a fixture
    // password to an action unless the named form and its issuer are verified.
    let mut forms = page
        .split("<form")
        .skip(1)
        .filter_map(|part| part.split_once('>'));
    let (form, _) = forms
        .find(|(tag, _)| tag.contains(" id=\"kc-form-login\""))
        .context("Keycloak page did not contain its login form")?;
    let action = form
        .split_once(" action=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value)
        .context("Keycloak login form omitted its action")?;
    Ok(action.replace("&amp;", "&"))
}

fn claims(token: &str) -> Result<Value> {
    // Only use claims to validate that the fixture has the requested class
    // and schedule expiry; acceptance is always observed at the MCP endpoint.
    let mut segments = token.split('.');
    let (Some(_), Some(payload), Some(_), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        anyhow::bail!("Keycloak did not issue a compact access or ID token");
    };
    let payload = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| anyhow!("invalid fixture token encoding"))?;
    serde_json::from_slice(&payload).map_err(|_| anyhow!("invalid fixture token claims"))
}

fn secret(name: &str) -> Result<String> {
    let value = env::var(name).with_context(|| format!("missing fixture credential {name}"))?;
    ensure!(!value.is_empty(), "empty fixture credential {name}");
    Ok(value)
}

fn env_url(name: &str, has_path: bool) -> Result<Url> {
    let raw = env::var(name).with_context(|| format!("missing {name}"))?;
    let url =
        Url::parse(raw.trim_end_matches('/')).map_err(|_| anyhow!("invalid URL in {name}"))?;
    ensure!(
        (url.scheme() == "https" || url.scheme() == "http" && url.host_str() == Some("127.0.0.1"))
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && (url.path() != "/") == has_path,
        "{name} is not a fixture origin or issuer URL"
    );
    Ok(url)
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// Schedule reauthentication before long-running fixture reads, not after a
/// rejected write. The service still decides if the credential is accepted.
pub(super) fn access_near_expiry(token: &str) -> Result<bool> {
    let claims = claims(token)?;
    ensure!(
        claims["typ"].as_str() == Some("Bearer"),
        "expected a fixture access token"
    );
    let expiration = claims["exp"]
        .as_u64()
        .context("fixture access token has no exp claim")?;
    Ok(expiration <= unix_now()? + 10)
}

fn same_target(actual: &Url, expected: &Url) -> bool {
    actual.origin() == expected.origin()
        && actual.path() == expected.path()
        && actual.username().is_empty()
        && actual.password().is_none()
        && actual.fragment().is_none()
}

fn redirect_location(response: &Response, step: &str) -> Result<Url> {
    ensure!(
        response.status().is_redirection(),
        "{step} returned HTTP {}, not a redirect",
        response.status()
    );
    let location = response
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .with_context(|| format!("{step} omitted its redirect location"))?;
    response
        .url()
        .join(location)
        .map_err(|_| anyhow!("{step} returned an invalid redirect location"))
}

fn redirect(response: &Response, expected: &Url, step: &str) -> Result<Url> {
    let actual = redirect_location(response, step)?;
    ensure!(
        same_target(&actual, expected),
        "{step} returned an unexpected redirect target"
    );
    Ok(actual)
}

async fn checked_json<T: serde::de::DeserializeOwned>(
    response: reqwest::Result<Response>,
    step: &str,
) -> Result<T> {
    let response = response.map_err(|_| anyhow!("{step} request failed"))?;
    ensure!(
        response.status().is_success(),
        "{step} returned HTTP {}",
        response.status()
    );
    response
        .json()
        .await
        .map_err(|_| anyhow!("{step} returned invalid JSON"))
}
