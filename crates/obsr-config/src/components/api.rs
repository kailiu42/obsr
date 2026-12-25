use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;

use ipnet::IpNet;
use obsr_model::types::Arch;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
use url::{Host, Url};

use crate::{
    Component, ComponentConfig, PrivateFileSecret, SecretFiles, Validate, ValidationIssues,
    sections::{
        ApiOidcConfig, DatabaseConfig, LogConfig, ProbesConfig, PublicConfig, RedisConfig,
        TriggerTokenMaterials, TriggerTokensConfig,
        key_ring::{KEY_LEN, KeyRing, KeyRingError, decode_ring, session_key_materials},
        validate_http_endpoint,
    },
};

/// Configuration for the API server and its background tasks.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiConfig {
    /// Process-wide logging settings.
    #[serde(default)]
    pub log: LogConfig,
    /// Health and metrics listener.
    #[serde(default)]
    pub probes: ProbesConfig,
    /// PostgreSQL settings.
    pub database: DatabaseConfig,
    /// Redis-compatible service settings.
    pub redis: RedisConfig,
    /// Public API and Web UI addresses.
    pub public: PublicConfig,
    /// API listener and request settings.
    #[serde(default)]
    pub api: ApiSettings,
    /// Authentication and identity settings.
    pub oidc: ApiOidcConfig,
    /// Workload MCP listener. Omit to leave it disabled.
    pub mcp: Option<McpConfig>,
    /// Operation token encryption keys. Omit to leave token issuance and triggering disabled.
    pub trigger_tokens: Option<TriggerTokensConfig>,
    /// Signer client settings for project key administration. If omitted,
    /// `createkey` and `extendkey` return 503 on this replica, while `_pubkey`
    /// and `_keyinfo` continue to read from PostgreSQL.
    pub signer: Option<SignerClientConfig>,
    /// On-demand build information. If omitted, `_buildinfo` GET and POST return HTTP 503.
    pub buildinfo: Option<BuildInfoClientConfig>,
}

/// Connection to the signer for project key administration.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct SignerClientConfig {
    /// HTTP(S) signer address without credentials. The API authenticates with
    /// the projected token at `/var/run/secrets/obsr/signer/token`. Its
    /// ServiceAccount must be listed in the signer's `key_admin_service_accounts`.
    pub endpoint: Url,
}

impl ComponentConfig for ApiConfig {
    const COMPONENT: Component = Component::Api;
}

impl Validate for ApiConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.database.validate(issues);
        self.redis.validate(issues);
        self.public.validate(issues);
        self.api.validate(issues);
        self.oidc.validate(issues);
        if let Some(mcp) = &self.mcp {
            mcp.validate(issues);
            if self
                .oidc
                .audiences
                .iter()
                .any(|audience| audience == mcp.rw_audience() || audience == mcp.ro_audience())
            {
                issues.add("oidc.audiences", "must not include either MCP audience");
            }
        }
        self.validate_key_separation(issues);
        if let Some(signer) = &self.signer {
            validate_http_endpoint(&signer.endpoint, "signer.endpoint", issues);
        }
        if let Some(client) = &self.buildinfo {
            client.validate(issues);
        }
    }
}

impl ApiConfig {
    fn validate_key_separation(&self, issues: &mut ValidationIssues) {
        let mut trigger_keys = self
            .trigger_tokens
            .as_ref()
            .map(|tokens| tokens.validate(issues));
        if issues.secret_files != SecretFiles::Read {
            return;
        }
        let mut cursor_keys = self
            .mcp
            .as_ref()
            .and_then(|mcp| mcp.validate_cursor_keys(trigger_keys.as_ref(), issues));
        if cursor_keys.is_none()
            && trigger_keys
                .as_ref()
                .is_none_or(TriggerTokenMaterials::is_empty)
        {
            return;
        }
        let Some(session_keys) = self
            .oidc
            .web_client
            .as_ref()
            .and_then(|client| client.session_keys.as_ref())
        else {
            return;
        };
        for session_key in session_key_materials(session_keys) {
            if let Some(trigger_keys) = &mut trigger_keys {
                trigger_keys.validate_session_key(&session_key, issues);
            }
            if cursor_keys.is_some_and(|keys| keys.all().contains(session_key.bytes())) {
                issues.add(
                    CURSOR_KEYS_PATH,
                    "key material must not be reused from web session keys",
                );
                cursor_keys = None;
            }
        }
    }
}

/// Separate mTLS listener for workloads, using the issuer in `oidc.issuer`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct McpConfig {
    /// Bind address for the MCP listener.
    pub listen: SocketAddr,
    /// PEM server certificate chain.
    #[schemars(length(min = 1))]
    pub cert_file: PathBuf,
    /// PEM private key for the server certificate.
    #[schemars(length(min = 1))]
    pub key_file: PathBuf,
    /// PEM CA bundle dedicated to authenticating workload client certificates.
    #[schemars(length(min = 1))]
    pub client_ca_file: PathBuf,
    /// HTTPS origin for MCP audiences, with an optional port and root slash.
    #[serde(rename = "resource", deserialize_with = "deserialize_mcp_audience")]
    #[schemars(
        with = "Url",
        regex(pattern = r"^[Hh][Tt][Tt][Pp][Ss]://[^/?#@\\%\s]+/?$")
    )]
    read_only_audience: String,
    /// Private key ring file shared by API replicas for MCP cursors and download handles.
    /// Must not reuse Web UI session or operation token keys.
    #[serde(rename = "cursor_keys_file", alias = "cursor_keys")]
    #[schemars(with = "Option<PrivateFileSecret>")]
    cursor_keys: Option<CursorKeyFile>,
}

const READ_ONLY_PATH: &str = "/readonly";
const CURSOR_KEYS_PATH: &str = "mcp.cursor_keys_file";

/// Loaded MCP cursor keys, in file order. Treat the key bytes as confidential.
/// The decoded keys are cleared when the last owner drops them.
pub struct CursorKeys(Arc<KeyRing>);

impl CursorKeys {
    /// Key used to issue new cursors and download handles.
    #[must_use]
    pub fn issuing(&self) -> &[u8; KEY_LEN] {
        &self.all()[0]
    }

    /// Keys used to open cursors and download handles, with the issuing key first.
    #[must_use]
    pub fn all(&self) -> &[[u8; KEY_LEN]] {
        self.0.all()
    }
}

impl fmt::Debug for CursorKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CursorKeys(***)")
    }
}

#[derive(Debug)]
struct CursorKeyFile(Result<CursorKeys, KeyRingError>);

impl<'de> Deserialize<'de> for CursorKeyFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let file = PrivateFileSecret::deserialize_owner_only(deserializer)?;
        // Keep only the decoded keys. Report format errors in semantic validation
        // so path-only checks don't look at the loader's empty file placeholder.
        Ok(Self(
            decode_ring(file.expose()).map(|keys| CursorKeys(Arc::new(keys))),
        ))
    }
}

impl McpConfig {
    /// JWT audience for read-write access: the canonical origin without a trailing slash.
    #[must_use]
    pub fn rw_audience(&self) -> &str {
        &self.read_only_audience[..self.read_only_audience.len() - READ_ONLY_PATH.len()]
    }

    /// JWT audience for read-only access: the canonical origin followed by `/readonly`.
    #[must_use]
    pub fn ro_audience(&self) -> &str {
        &self.read_only_audience
    }

    /// Returns the loaded cursor keys, or `None` if no key file was configured.
    #[must_use]
    pub fn cursor_keys(&self) -> Option<CursorKeys> {
        let keys = self.cursor_keys.as_ref()?.0.as_ref().ok()?;
        Some(CursorKeys(Arc::clone(&keys.0)))
    }

    fn validate_cursor_keys(
        &self,
        trigger_keys: Option<&TriggerTokenMaterials>,
        issues: &mut ValidationIssues,
    ) -> Option<&CursorKeys> {
        let keys = match &self.cursor_keys.as_ref()?.0 {
            Ok(keys) => keys,
            Err(error) => {
                issues.add(CURSOR_KEYS_PATH, error.reason());
                return None;
            }
        };
        if trigger_keys.is_some_and(|trigger| keys.all().iter().any(|key| trigger.contains(key))) {
            issues.add(
                CURSOR_KEYS_PATH,
                "key material must not be reused from operation token keys",
            );
        }
        Some(keys)
    }
}

impl Validate for McpConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        for (path, file) in [
            ("mcp.cert_file", &self.cert_file),
            ("mcp.key_file", &self.key_file),
            ("mcp.client_ca_file", &self.client_ca_file),
        ] {
            if file
                .as_os_str()
                .to_str()
                .is_some_and(|name| name.trim().is_empty())
            {
                issues.add(path, "must not be blank");
            }
        }
    }
}

fn deserialize_mcp_audience<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    struct ResourceVisitor;

    impl de::Visitor<'_> for ResourceVisitor {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("an HTTPS origin")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
            let mut origin =
                parse_mcp_origin(value).ok_or_else(|| E::custom("invalid HTTPS origin"))?;
            origin.set_path(READ_ONLY_PATH);
            Ok(origin.into())
        }
    }

    deserializer.deserialize_str(ResourceVisitor)
}

fn parse_mcp_origin(value: &str) -> Option<Url> {
    let (scheme, authority) = value.strip_suffix('/').unwrap_or(value).split_once("://")?;
    // Check the raw authority before URL parsing can remove credentials, recover
    // malformed syntax, or resolve path segments back to the root.
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.ends_with(':')
        || authority.chars().any(|ch| {
            if ch.is_ascii() {
                !ch.is_ascii_alphanumeric() && !"-._~!$&'()*+,;=:[]".contains(ch)
            } else {
                ch.is_control() || ch.is_whitespace()
            }
        })
    {
        return None;
    }
    let origin = Url::parse(value).ok()?;
    if let Host::Ipv4(ip) = origin.host()? {
        // A special-scheme URL parser also accepts legacy octal, hex and shortened IPv4.
        let host = authority
            .split_once(':')
            .map_or(authority, |(host, _)| host);
        if host.parse::<Ipv4Addr>().ok() != Some(ip) {
            return None;
        }
    }
    Some(origin)
}

/// Scheduler RPC destinations. The API uses the projected token at
/// `/var/run/secrets/obsr/buildinfo/token` (`DEFAULT_BUILDINFO_TOKEN_PATH`).
/// Each scheduler must include the API service account in `allowed_service_accounts`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct BuildInfoClientConfig {
    /// OBS architecture names (at most 200 UTF-8 bytes) mapped to credential-free HTTP(S) URLs.
    #[schemars(extend(
        "minProperties" = 1,
        "propertyNames" = {
            "pattern": r"^(?:[A-Za-z0-9_+=,%{}@#~^-]|[^\u0000-\u007f])+$",
            "maxLength": 200,
            "not": {"const": "0"}
        }
    ))]
    pub endpoints: BTreeMap<String, Url>,
}

impl Validate for BuildInfoClientConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if self.endpoints.is_empty() {
            issues.add(
                "buildinfo.endpoints",
                "must not be empty; omit the buildinfo section instead",
            );
        }
        for (arch, url) in &self.endpoints {
            if Arch::try_from(arch.as_str()).is_err() {
                issues.add(
                    "buildinfo.endpoints",
                    "keys must be valid OBS architecture names",
                );
                continue;
            }
            validate_http_endpoint(url, &format!("buildinfo.endpoints.{arch}"), issues);
        }
    }
}

/// API listener and request settings.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiSettings {
    /// Address for the API listener.
    pub listen: SocketAddr,
    /// Default request body limit for XML API routes, in bytes.
    pub max_body_size: NonZeroUsize,
    /// CIDRs of peers allowed to supply forwarded client addresses.
    ///
    /// When empty, use only the peer address. Canonicalize peer addresses with
    /// `IpAddr::to_canonical` before matching so IPv4-mapped IPv6 addresses
    /// match IPv4 networks on dual-stack listeners.
    pub trusted_proxies: Vec<IpNet>,
    /// Per-replica token bucket settings.
    pub rate_limit: RateLimitConfig,
    /// Per-request limits for owner searches.
    pub owner_search: OwnerSearchLimits,
}

impl Default for ApiSettings {
    fn default() -> Self {
        Self {
            listen: (Ipv4Addr::UNSPECIFIED, 8080).into(),
            max_body_size: NonZeroUsize::new(16 * 1024 * 1024).expect("16 MiB is nonzero"),
            trusted_proxies: Vec::new(),
            rate_limit: RateLimitConfig::default(),
            owner_search: OwnerSearchLimits::default(),
        }
    }
}

impl Validate for ApiSettings {
    fn validate(&self, issues: &mut ValidationIssues) {
        for (i, network) in self.trusted_proxies.iter().enumerate() {
            if network.prefix_len() == 0 {
                issues.add(
                    format!("api.trusted_proxies[{i}]"),
                    "must not trust every address in an IP family",
                );
            } else if network.addr() != network.network() {
                issues.add(
                    format!("api.trusted_proxies[{i}]"),
                    "must have all host bits set to zero",
                );
            }
        }
    }
}

/// Request quotas for authenticated and anonymous clients.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct RateLimitConfig {
    /// Enable request rate limiting.
    pub enabled: bool,
    /// Quota for authenticated clients, keyed by login.
    pub authenticated: RateLimitQuota,
    /// Quota for anonymous clients, keyed by client IP address.
    pub anonymous: RateLimitQuota,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            authenticated: RateLimitQuota {
                per_second: NonZeroU32::new(50).expect("authenticated rate is nonzero"),
                burst: NonZeroU32::new(200).expect("authenticated burst is nonzero"),
            },
            anonymous: RateLimitQuota {
                per_second: NonZeroU32::new(10).expect("anonymous rate is nonzero"),
                burst: NonZeroU32::new(50).expect("anonymous burst is nonzero"),
            },
        }
    }
}

/// Refill rate and burst capacity of one client's token bucket.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RateLimitQuota {
    /// Tokens replenished per second.
    pub per_second: NonZeroU32,
    /// Maximum tokens held in the bucket.
    pub burst: NonZeroU32,
}

/// Work limits for a single owner or missing-owner search request.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
#[non_exhaustive]
pub struct OwnerSearchLimits {
    /// Maximum owner, missing-owner, binary candidate and role rows, and live package names read.
    pub max_fact_rows: NonZeroU32,
    /// Maximum project expansion results, counting repeats and cached results.
    pub max_projects: NonZeroU32,
    /// Maximum package existence and source-read checks, and package or project metadata
    /// lookups during linked development traversal.
    pub max_package_lookups: NonZeroU32,
}

impl Default for OwnerSearchLimits {
    fn default() -> Self {
        Self {
            max_fact_rows: NonZeroU32::new(50_000).expect("fact row limit is nonzero"),
            max_projects: NonZeroU32::new(1_000).expect("project limit is nonzero"),
            max_package_lookups: NonZeroU32::new(2_000).expect("package lookup limit is nonzero"),
        }
    }
}
