use std::{
    collections::{HashMap, hash_map::Entry},
    fmt,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::header::HeaderValue;
use ipnet::IpNet;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;
use uuid::Uuid;

use crate::{
    Authority, Error,
    bridge::{BridgeRoute, Repository},
    intercept::{RequestPolicy, Scope},
};

const TOKEN_BYTES: usize = 32;
const MAX_SESSIONS: usize = 1024;
const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// An authenticated lease on a set of exact HTTPS origins.
pub struct SessionSpec {
    /// Origins reached by opaque TLS tunnels.
    pub tunnels: Vec<Url>,
    /// Hosts at which the proxy terminates TLS and applies credential scopes.
    pub intercepts: Vec<InterceptRule>,
    /// Overrides for the address policy and trust roots of specific origins.
    pub private_origins: Vec<PrivateOrigin>,
    /// Time until the session is closed, including active connections.
    pub lifetime: Duration,
}

/// Authorization for one HTTPS Git repository and explicitly approved asset origins.
pub struct BridgeSessionSpec {
    /// Exact HTTPS clone URL, without user information, query, or fragment.
    pub repository: Url,
    /// Upstream Authorization value for recognized repository operations, if needed.
    pub authorization: Option<String>,
    /// Permit downloads through the repository's Git LFS endpoint.
    pub lfs: bool,
    /// Exact HTTPS origins permitting unauthenticated GET and HEAD asset requests.
    pub asset_origins: Vec<Url>,
    /// Overrides for the address policy and trust roots of approved origins.
    pub private_origins: Vec<PrivateOrigin>,
    /// Time until the session is closed, including active connections.
    pub lifetime: Duration,
}

/// Authorization for read-only Git HTTP requests inside one path scope.
pub struct InterceptRule {
    /// Exact HTTPS origin, without a repository path.
    pub origin: Url,
    /// Absolute path prefix, matched on segment boundaries.
    pub path_prefix: String,
    /// Complete upstream Authorization header value.
    pub authorization: String,
}

/// An exact origin with administrator-approved address ranges and trust roots.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrivateOrigin {
    /// Exact HTTPS origin, without a repository path.
    pub origin: Url,
    /// Every resolved address must be in these networks and pass proxy address policy.
    pub cidrs: Vec<IpNet>,
    /// PEM-encoded certificates to trust for this origin, instead of public roots.
    pub ca_bundle: String,
}

/// One-time client material returned when a session is created.
pub struct SessionGrant {
    /// Identifier used to revoke the session.
    pub id: String,
    /// Password for CONNECT Basic authentication with username `obsr`.
    pub token: String,
    /// Session-only CA certificate, present when TLS interception is configured.
    pub ca_pem: Option<String>,
}

/// An origin authorized on CONNECT during this session.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct ObservedOrigin {
    /// Canonical DNS hostname.
    pub host: String,
    /// Effective HTTPS port.
    pub port: u16,
    /// Whether the proxy injected authorization in an upstream request.
    pub credentialed: bool,
}

/// Shared registry of independently authorized and revocable proxy sessions.
#[derive(Clone, Default)]
pub struct Sessions {
    entries: Arc<Mutex<HashMap<[u8; TOKEN_BYTES], Arc<Session>>>>,
}

macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty)).finish_non_exhaustive()
            }
        }
    )+};
}

redacted_debug!(
    SessionSpec,
    BridgeSessionSpec,
    InterceptRule,
    PrivateOrigin,
    SessionGrant,
    Sessions
);

impl Sessions {
    /// Create a session that fails closed on ambiguous policy or invalid trust material.
    ///
    /// # Errors
    ///
    /// Returns an error if the policy is invalid, there is insufficient capacity, or
    /// the session's token or TLS configuration cannot be generated.
    pub fn create(&self, spec: SessionSpec) -> Result<SessionGrant, Error> {
        self.create_with(spec.lifetime, |provider, id| {
            scoped_routes(spec, None, provider, id)
        })
    }

    /// Create a read-only fetch session. Interception takes precedence over
    /// opaque tunnels for all scoped or explicitly intercepted origins.
    ///
    /// # Errors
    ///
    /// Returns an error if the policy is invalid, there is insufficient capacity, or
    /// the session's token or TLS configuration cannot be generated.
    pub fn create_fetch(
        &self,
        spec: SessionSpec,
        anonymous_intercepts: Vec<Url>,
    ) -> Result<SessionGrant, Error> {
        self.create_with(spec.lifetime, |provider, id| {
            scoped_routes(spec, Some(anonymous_intercepts), provider, id)
        })
    }

    /// Create a session that intercepts every bridge request, including asset downloads.
    ///
    /// # Errors
    ///
    /// Returns an error if the policy is invalid, there is insufficient capacity, or
    /// the session's token or TLS configuration cannot be generated.
    pub fn create_bridge(&self, spec: BridgeSessionSpec) -> Result<SessionGrant, Error> {
        self.create_with(spec.lifetime, |provider, id| {
            bridge_routes(spec, provider, id)
        })
    }

    fn create_with(
        &self,
        lifetime: Duration,
        routes: impl FnOnce(&Arc<CryptoProvider>, &str) -> Result<SessionRoutes, Error>,
    ) -> Result<SessionGrant, Error> {
        let deadline = Instant::now()
            .checked_add(lifetime)
            .filter(|_| !lifetime.is_zero())
            .ok_or(Error::InvalidSession)?;
        let provider = provider();
        let mut random = [0; TOKEN_BYTES];
        provider
            .secure_random
            .fill(&mut random)
            .map_err(|_| Error::SessionTls)?;
        let token = hex::encode(random);
        let token_hash = Sha256::digest(token.as_bytes()).into();
        let id = Uuid::new_v4().to_string();
        let (routes, ca_pem) = routes(&provider, &id)?;
        let mut entries = self.entries.lock().expect("session registry lock poisoned");
        Self::expire(&mut entries);
        if entries.len() >= MAX_SESSIONS || deadline <= Instant::now() {
            return Err(Error::InvalidSession);
        }
        let Entry::Vacant(entry) = entries.entry(token_hash) else {
            return Err(Error::SessionTls);
        };
        entry.insert(Arc::new(Session {
            id: id.clone(),
            deadline,
            revoked: CancellationToken::new(),
            observations: Mutex::new(vec![None; routes.len()]),
            routes: routes.into_iter().collect(),
        }));
        Ok(SessionGrant { id, token, ca_pem })
    }

    /// End a session immediately, returning its observations and closing its connections.
    pub fn revoke(&self, id: &str) -> Vec<ObservedOrigin> {
        let session = self
            .entries
            .lock()
            .expect("session registry lock poisoned")
            .extract_if(|_, session| session.id == id)
            .next();
        let Some((_, session)) = session else {
            return Vec::new();
        };
        session.revoked.cancel();
        let observations = std::mem::take(
            &mut *session
                .observations
                .lock()
                .expect("session observations lock poisoned"),
        );
        let mut origins: Vec<_> = session
            .routes
            .iter()
            .zip(observations)
            .filter_map(|((origin, _), observed)| {
                observed.map(|credentialed| ObservedOrigin {
                    host: origin.host.clone(),
                    port: origin.port,
                    credentialed,
                })
            })
            .collect();
        origins.sort_unstable_by(|a, b| (&a.host, a.port).cmp(&(&b.host, b.port)));
        origins
    }

    pub(crate) fn lookup(&self, header: &str) -> Option<Arc<Session>> {
        let (scheme, encoded) = header.split_once(' ')?;
        // "obsr:" followed by a lowercase hex-encoded 256-bit token.
        let mut decoded = [0; 5 + TOKEN_BYTES * 2];
        if !scheme.eq_ignore_ascii_case("basic")
            || STANDARD.decode_slice(encoded, &mut decoded).ok()? != decoded.len()
        {
            return None;
        }
        let token = decoded.strip_prefix(b"obsr:")?;
        let token_hash: [u8; TOKEN_BYTES] = Sha256::digest(token).into();
        let entries = self.entries.lock().expect("session registry lock poisoned");
        entries
            .get(&token_hash)
            .filter(|session| session.deadline > Instant::now())
            .cloned()
    }

    pub(crate) fn reap(&self) {
        Self::expire(&mut self.entries.lock().expect("session registry lock poisoned"));
    }

    fn expire(entries: &mut HashMap<[u8; TOKEN_BYTES], Arc<Session>>) {
        let now = Instant::now();
        entries.retain(|_, session| session.deadline > now);
    }
}

pub(crate) struct Session {
    id: String,
    deadline: Instant,
    revoked: CancellationToken,
    observations: Mutex<Vec<Option<bool>>>,
    routes: Vec<(Origin, Route)>,
}

impl Session {
    pub(crate) fn route(&self, authority: Authority<'_>) -> Option<(usize, &Route)> {
        self.routes
            .iter()
            .enumerate()
            .find_map(|(index, (origin, route))| {
                authority
                    .matches(&origin.host, origin.port)
                    .then_some((index, route))
            })
    }

    pub(crate) fn observe(&self, index: usize, credentialed: bool) -> bool {
        let mut observations = self
            .observations
            .lock()
            .expect("session observations lock poisoned");
        if self.revoked.is_cancelled() || Instant::now() >= self.deadline {
            return false;
        }
        let observed = &mut observations[index];
        *observed = Some(observed.unwrap_or_default() || credentialed);
        true
    }

    pub(crate) async fn ended(&self) {
        tokio::select! {
            _ = self.revoked.cancelled() => (),
            _ = tokio::time::sleep_until(self.deadline) => (),
        }
    }
}

#[derive(Hash, Eq, PartialEq)]
struct Origin {
    host: String,
    port: u16,
}

impl Origin {
    fn new(url: &Url) -> Result<Self, Error> {
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(Error::InvalidSession);
        }
        Self::from_authority(url)
    }

    fn from_authority(url: &Url) -> Result<Self, Error> {
        let authority = Authority::from_url(url)?;
        Ok(Self {
            host: authority.host.to_owned(),
            port: authority.port,
        })
    }
}

#[derive(Default)]
pub(crate) struct Route {
    pub(crate) cidrs: Option<Vec<IpNet>>,
    pub(crate) intercept: Option<Interception>,
}

pub(crate) struct Interception {
    pub(crate) requests: RequestPolicy,
    pub(crate) server: Arc<ServerConfig>,
    pub(crate) upstream: Arc<ClientConfig>,
}

type SessionRoutes = (HashMap<Origin, Route>, Option<String>);

fn scoped_routes(
    spec: SessionSpec,
    fetch: Option<Vec<Url>>,
    provider: &Arc<CryptoProvider>,
    id: &str,
) -> Result<SessionRoutes, Error> {
    let mut routes = HashMap::new();
    for url in spec.tunnels {
        routes.insert(Origin::new(&url)?, Route::default());
    }

    let mut intercepts = HashMap::<Origin, Vec<Scope>>::new();
    for rule in spec.intercepts {
        let origin = Origin::new(&rule.origin)?;
        if fetch.is_some() {
            routes.remove(&origin);
        } else if routes.contains_key(&origin) {
            return Err(Error::InvalidSession);
        }
        let mut authorization =
            HeaderValue::try_from(rule.authorization).map_err(|_| Error::InvalidSession)?;
        authorization.set_sensitive(true);
        let scope = Scope::new(&rule.path_prefix, authorization)?;
        let scopes = intercepts.entry(origin).or_default();
        if scopes.iter().any(|other| other.prefix == scope.prefix) {
            return Err(Error::InvalidSession);
        }
        scopes.push(scope);
    }
    let is_fetch = fetch.is_some();
    for url in fetch.into_iter().flatten() {
        let origin = Origin::new(&url)?;
        routes.remove(&origin);
        intercepts.entry(origin).or_default();
    }
    // Resolve can determine that a context has no moving revisions without
    // connecting anywhere. A fetch lease with no routes denies every CONNECT.
    if is_fetch && routes.is_empty() && intercepts.is_empty() && spec.private_origins.is_empty() {
        return Ok((routes, None));
    }
    let intercepts = intercepts
        .into_iter()
        .map(|(origin, mut scopes)| {
            scopes.sort_unstable_by_key(|scope| std::cmp::Reverse(scope.prefix.len()));
            let policy = if is_fetch {
                RequestPolicy::Fetch(scopes)
            } else {
                RequestPolicy::Layer(scopes)
            };
            (origin, policy)
        })
        .collect();
    finish_routes(
        routes,
        intercepts,
        spec.private_origins,
        spec.lifetime,
        provider,
        id,
    )
}

fn bridge_routes(
    spec: BridgeSessionSpec,
    provider: &Arc<CryptoProvider>,
    id: &str,
) -> Result<SessionRoutes, Error> {
    let repository = Repository::new(&spec.repository, spec.authorization, spec.lfs)?;
    let origin = Origin::from_authority(&spec.repository)?;
    let mut bridge = HashMap::<Origin, BridgeRoute>::new();
    for url in spec.asset_origins {
        bridge.entry(Origin::new(&url)?).or_default().assets = true;
    }
    bridge.entry(origin).or_default().repository = Some(repository);
    let intercepts = bridge
        .into_iter()
        .map(|(origin, route)| (origin, RequestPolicy::Bridge(route)))
        .collect();
    finish_routes(
        HashMap::new(),
        intercepts,
        spec.private_origins,
        spec.lifetime,
        provider,
        id,
    )
}

fn finish_routes(
    mut routes: HashMap<Origin, Route>,
    intercepts: HashMap<Origin, RequestPolicy>,
    private_origins: Vec<PrivateOrigin>,
    lifetime: Duration,
    provider: &Arc<CryptoProvider>,
    id: &str,
) -> Result<SessionRoutes, Error> {
    if routes.is_empty() && intercepts.is_empty() {
        return Err(Error::EmptyAllowlist);
    }
    let mut private = HashMap::new();
    for entry in private_origins {
        let origin = Origin::new(&entry.origin)?;
        if entry.cidrs.is_empty()
            || !(routes.contains_key(&origin) || intercepts.contains_key(&origin))
        {
            return Err(Error::InvalidSession);
        }
        let roots = private_roots(&entry.ca_bundle)?;
        if private.insert(origin, (entry.cidrs, roots)).is_some() {
            return Err(Error::InvalidSession);
        }
    }
    for (origin, route) in &mut routes {
        route.cidrs = private.remove(origin).map(|(cidrs, _)| cidrs);
    }
    if intercepts.is_empty() {
        return Ok((routes, None));
    }

    let issuer_key = KeyPair::generate().map_err(|_| Error::SessionTls)?;
    let now = OffsetDateTime::now_utc();
    let not_before = now - CLOCK_SKEW;
    let not_after = now
        .checked_add(lifetime.try_into().map_err(|_| Error::InvalidSession)?)
        .ok_or(Error::InvalidSession)?;
    let mut ca = CertificateParams::default();
    ca.not_before = not_before;
    ca.not_after = not_after;
    ca.distinguished_name = DistinguishedName::new();
    ca.distinguished_name
        .push(DnType::CommonName, format!("OBSR {id}"));
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.name_constraints = Some(NameConstraints {
        permitted_subtrees: intercepts
            .keys()
            .map(|origin| GeneralSubtree::DnsName(origin.host.clone()))
            .collect(),
        // A DNS constraint on a host also permits its subdomains. Exclude
        // those unless a separate requested host is in that same subtree.
        excluded_subtrees: intercepts
            .keys()
            .filter(|origin| {
                !intercepts.keys().any(|other| {
                    other
                        .host
                        .strip_suffix(&origin.host)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                })
            })
            .map(|origin| GeneralSubtree::DnsName(format!(".{}", origin.host)))
            .collect(),
    });
    let ca_pem = ca
        .self_signed(&issuer_key)
        .map_err(|_| Error::SessionTls)?
        .pem();
    let issuer = Issuer::new(ca, issuer_key);
    let mut public_upstream = None;
    for (origin, requests) in intercepts {
        let mut leaf =
            CertificateParams::new(vec![origin.host.clone()]).map_err(|_| Error::SessionTls)?;
        leaf.not_before = not_before;
        leaf.not_after = not_after;
        leaf.distinguished_name = DistinguishedName::new();
        leaf.distinguished_name
            .push(DnType::CommonName, origin.host.as_str());
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate().map_err(|_| Error::SessionTls)?;
        let cert = leaf
            .signed_by(&key, &issuer)
            .map_err(|_| Error::SessionTls)?;
        let mut server = ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_safe_default_protocol_versions()
            .map_err(|_| Error::SessionTls)?
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .map_err(|_| Error::SessionTls)?;
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let (cidrs, upstream) = match private.remove(&origin) {
            Some((cidrs, roots)) => (Some(cidrs), tls_client(provider, roots)?),
            None => {
                let upstream = match &public_upstream {
                    Some(upstream) => Arc::clone(upstream),
                    None => {
                        let upstream = tls_client(
                            provider,
                            RootCertStore {
                                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
                            },
                        )?;
                        public_upstream = Some(Arc::clone(&upstream));
                        upstream
                    }
                };
                (None, upstream)
            }
        };
        routes.insert(
            origin,
            Route {
                cidrs,
                intercept: Some(Interception {
                    requests,
                    server: Arc::new(server),
                    upstream,
                }),
            },
        );
    }
    // Discard the CA signing key after issuing the exact-host leaves.
    Ok((routes, Some(ca_pem)))
}

fn private_roots(pem: &str) -> Result<RootCertStore, Error> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        roots
            .add(cert.map_err(|_| Error::InvalidSession)?)
            .map_err(|_| Error::InvalidSession)?;
    }
    if roots.is_empty() {
        return Err(Error::InvalidSession);
    }
    Ok(roots)
}

fn tls_client(
    provider: &Arc<CryptoProvider>,
    roots: RootCertStore,
) -> Result<Arc<ClientConfig>, Error> {
    let mut config = ClientConfig::builder_with_provider(Arc::clone(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::SessionTls)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub(crate) fn provider() -> Arc<CryptoProvider> {
    #[expect(deprecated, reason = "Explicitly select the workspace's ring provider")]
    Arc::new(rustls::crypto::ring::default_provider())
}
