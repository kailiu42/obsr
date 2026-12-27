use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;

use ipnet::IpNet;
use obsr_model::types::{Arch, Login};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
use url::{Host, Url};

use super::storage::RepostorePlanCacheConfig;
use crate::{
    Component, ComponentConfig, PrivateFileSecret, SecretFiles, Validate, ValidationIssues,
    sections::{
        ApiOidcConfig, DatabaseConfig, LogConfig, ProbesConfig, PublicConfig, RedisConfig,
        TriggerTokenMaterials, TriggerTokensConfig,
        key_ring::{KEY_LEN, KeyRing, KeyRingError, decode_ring, session_key_materials},
        names::{DNS_LABEL_PATTERN, is_dns_label},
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
    /// Read installed Yocto artifacts from cachestore. Omit to disable these reads.
    pub yocto: Option<ApiYoctoConfig>,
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
        if let Some(yocto) = &self.yocto {
            yocto.validate(issues);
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

const MAX_GRAPH_DEPTH: usize = 16;
const MAX_GRAPH_NODES: usize = 10_000;
const MAX_DIFF_ARCHIVE_BYTES: usize = 256 * 1024 * 1024;

/// Cachestore connection and resource limits for reading Yocto artifacts.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct ApiYoctoConfig {
    /// Cachestore HTTPS origin and trust roots for artifact reads.
    pub cache: RepostorePlanCacheConfig,
    /// Maximum depth of a bounded plan graph query.
    #[serde(default = "default_graph_max_depth")]
    #[schemars(range(min = 1, max = MAX_GRAPH_DEPTH))]
    pub graph_max_depth: usize,
    /// Maximum number of nodes in a bounded plan graph query.
    #[serde(default = "default_graph_max_nodes")]
    #[schemars(range(min = 1, max = MAX_GRAPH_NODES))]
    pub graph_max_nodes: usize,
    /// Maximum bytes retained per signature diff, at most `diff_file_max_bytes`.
    #[serde(default = "default_sigdiff_max_bytes")]
    pub sigdiff_max_bytes: usize,
    /// Combined in-memory artifact cache budget in bytes; 0 disables caching.
    #[serde(default = "default_artifact_cache_bytes")]
    pub artifact_cache_bytes: usize,
    /// Maximum decompressed plan size in bytes.
    #[serde(default = "default_plan_max_bytes")]
    pub plan_max_bytes: usize,
    /// Maximum decompressed diff archive size in bytes, at most 256 MiB.
    #[serde(default = "default_diff_archive_max_bytes")]
    #[schemars(range(max = MAX_DIFF_ARCHIVE_BYTES))]
    pub diff_archive_max_bytes: usize,
    /// Maximum size in bytes of a single file in a diff archive.
    #[serde(default = "default_diff_file_max_bytes")]
    pub diff_file_max_bytes: usize,
    /// Maximum number of files in a diff archive.
    #[serde(default = "default_diff_max_entries")]
    pub diff_max_entries: usize,
}

impl Validate for ApiYoctoConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        self.cache
            .validate_connection("yocto.cache.endpoint", "yocto.cache.ca_file", issues);
        if !(1..=MAX_GRAPH_DEPTH).contains(&self.graph_max_depth) {
            issues.add("yocto.graph_max_depth", "must be between 1 and 16");
        }
        if !(1..=MAX_GRAPH_NODES).contains(&self.graph_max_nodes) {
            issues.add("yocto.graph_max_nodes", "must be between 1 and 10000");
        }
        if self.sigdiff_max_bytes > self.diff_file_max_bytes {
            issues.add(
                "yocto.sigdiff_max_bytes",
                "must not exceed yocto.diff_file_max_bytes",
            );
        }
        if self.diff_archive_max_bytes > MAX_DIFF_ARCHIVE_BYTES {
            issues.add("yocto.diff_archive_max_bytes", "must be at most 256 MiB");
        }
    }
}

const fn default_graph_max_depth() -> usize {
    3
}

const fn default_graph_max_nodes() -> usize {
    200
}

const fn default_sigdiff_max_bytes() -> usize {
    256 * 1024
}

const fn default_artifact_cache_bytes() -> usize {
    64 * 1024 * 1024
}

const fn default_plan_max_bytes() -> usize {
    16 * 1024 * 1024
}

const fn default_diff_archive_max_bytes() -> usize {
    64 * 1024 * 1024
}

const fn default_diff_file_max_bytes() -> usize {
    1024 * 1024
}

const fn default_diff_max_entries() -> usize {
    16_384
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
    #[schemars(with = "Url", regex(pattern = HTTPS_ORIGIN_PATTERN))]
    read_only_audience: String,
    /// Private key ring file shared by API replicas for MCP cursors and download handles.
    /// Must not reuse Web UI session or operation token keys.
    #[serde(rename = "cursor_keys_file", alias = "cursor_keys")]
    #[schemars(with = "Option<PrivateFileSecret>")]
    cursor_keys: Option<CursorKeyFile>,
    /// Read-only diagnostics for explicitly opted-in development and test deployments.
    pub dev_debug: Option<McpDevDebugConfig>,
}

/// Sources and grants for development diagnostics.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct McpDevDebugConfig {
    /// OBS logins eligible for diagnostics when they also have native Admin privileges.
    #[schemars(
        with = "Vec<String>",
        length(min = 1),
        extend(
            "uniqueItems" = true,
            "items" = {
                "type": "string",
                "minLength": 2,
                "maxLength": 100,
                "pattern": r#"^[A-Za-z0-9_ $^.#*+&'"-]+$"#,
                "not": {"pattern": "^ +$"}
            }
        )
    )]
    pub grants: Vec<Login>,
    /// Scope and projected credentials for Kubernetes reads.
    pub kubernetes: McpDevKubernetesConfig,
    /// Credentials for the dedicated diagnostic PostgreSQL role.
    pub database: McpDevDatabaseConfig,
}

/// Kubernetes settings for development diagnostics.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct McpDevKubernetesConfig {
    /// Namespaces in which diagnostic reads are allowed.
    #[schemars(
        length(min = 1),
        extend(
            "uniqueItems" = true,
            "items" = {"type": "string", "pattern": DNS_LABEL_PATTERN}
        )
    )]
    pub namespaces: Vec<String>,
    /// Release label identifying source-service Jobs.
    #[schemars(regex(pattern = KUBE_LABEL_VALUE_PATTERN))]
    pub release: String,
    /// Owner label identifying build Jobs. Omit when build diagnostics are not needed.
    #[schemars(regex(pattern = DNS_LABEL_PATTERN))]
    pub build_owner: Option<String>,
    /// File containing the projected Kubernetes API token.
    #[schemars(length(min = 1))]
    pub token_file: PathBuf,
    /// File containing the projected Kubernetes API CA.
    #[schemars(length(min = 1))]
    pub ca_file: PathBuf,
    /// HTTPS Kubernetes API origin override for testing.
    #[schemars(regex(pattern = HTTPS_ORIGIN_PATTERN))]
    pub api_url: Option<Url>,
}

/// Credentials for an isolated PostgreSQL role limited to diagnostic views.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct McpDevDatabaseConfig {
    /// Database role name; must differ from the main API role.
    #[schemars(length(min = 1))]
    pub username: String,
    /// File containing the diagnostic role's password.
    #[schemars(length(min = 1))]
    pub password_file: PathBuf,
}

const READ_ONLY_PATH: &str = "/readonly";
const CURSOR_KEYS_PATH: &str = "mcp.cursor_keys_file";
const HTTPS_ORIGIN_PATTERN: &str = r"^[Hh][Tt][Tt][Pp][Ss]://[^/?#@\\%\s]+/?$";
const KUBE_LABEL_VALUE_PATTERN: &str = "^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$";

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
        let file = PrivateFileSecret::deserialize(deserializer)?;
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
        if let Some(dev_debug) = &self.dev_debug {
            dev_debug.validate(issues);
        }
    }
}

impl Validate for McpDevDebugConfig {
    fn validate(&self, issues: &mut ValidationIssues) {
        if self.grants.is_empty() {
            issues.add("mcp.dev_debug.grants", "must contain at least one login");
        } else {
            let mut seen = BTreeSet::new();
            if self.grants.iter().any(|grant| !seen.insert(grant)) {
                issues.add("mcp.dev_debug.grants", "must not contain duplicate logins");
            }
        }

        let kube = &self.kubernetes;
        if kube.namespaces.is_empty() {
            issues.add(
                "mcp.dev_debug.kubernetes.namespaces",
                "must contain at least one namespace",
            );
        } else {
            let mut seen = BTreeSet::new();
            for namespace in &kube.namespaces {
                if !is_dns_label(namespace) {
                    issues.add(
                        "mcp.dev_debug.kubernetes.namespaces",
                        "namespaces must be DNS-1123 labels",
                    );
                    break;
                }
                if !seen.insert(namespace) {
                    issues.add(
                        "mcp.dev_debug.kubernetes.namespaces",
                        "must not contain duplicate namespaces",
                    );
                    break;
                }
            }
        }
        let release = kube.release.as_bytes();
        if !(1..=63).contains(&release.len())
            || !release[0].is_ascii_alphanumeric()
            || !release[release.len() - 1].is_ascii_alphanumeric()
            || !release
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
        {
            issues.add(
                "mcp.dev_debug.kubernetes.release",
                "must be a nonempty Kubernetes label value",
            );
        }
        if kube
            .build_owner
            .as_deref()
            .is_some_and(|owner| !is_dns_label(owner))
        {
            issues.add(
                "mcp.dev_debug.kubernetes.build_owner",
                "must be a DNS-1123 label",
            );
        }
        if kube.api_url.as_ref().is_some_and(|url| {
            url.scheme() != "https"
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
        }) {
            issues.add(
                "mcp.dev_debug.kubernetes.api_url",
                "must be an HTTPS origin without credentials",
            );
        }
        let database = &self.database;
        if database.username.trim().is_empty() || database.username.contains('\0') {
            issues.add(
                "mcp.dev_debug.database.username",
                "must not be blank or contain a null byte",
            );
        }
        let files = [
            ("mcp.dev_debug.kubernetes.token_file", &kube.token_file),
            ("mcp.dev_debug.kubernetes.ca_file", &kube.ca_file),
            (
                "mcp.dev_debug.database.password_file",
                &database.password_file,
            ),
        ];
        for (index, &(path, file)) in files.iter().enumerate() {
            if file.as_os_str().as_encoded_bytes().trim_ascii().is_empty() {
                issues.add(path, "must not be blank");
            } else if files[..index].iter().any(|&(_, prior)| prior == file) {
                issues.add(path, "must use a separate diagnostic credential file");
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

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn dev_debug() -> Value {
        json!({
            "grants": ["Developers Admin", "test-admin"],
            "kubernetes": {
                "namespaces": ["builds", "source-jobs"],
                "release": "test.release",
                "build_owner": "test-worker",
                "token_file": "/projected/kube/token",
                "ca_file": "/projected/kube/ca.crt",
                "api_url": "https://kube.test:8443",
            },
            "database": {
                "username": "obsr_dev_diagnostics",
                "password_file": "/projected/database/password",
            }
        })
    }

    #[test]
    fn dev_debug_validates_without_reading_projected_credentials() {
        let config: McpDevDebugConfig = serde_json::from_value(dev_debug()).expect("dev config");
        let mut issues = ValidationIssues::default();
        config.validate(&mut issues);
        assert!(issues.entries.is_empty(), "{issues:?}");

        let mut invalid = dev_debug();
        invalid["grants"] = json!(["not/a/login"]);
        assert!(serde_json::from_value::<McpDevDebugConfig>(invalid).is_err());
    }

    #[test]
    fn dev_debug_rejects_invalid_scope_and_credential_paths() {
        for (pointer, replacement) in [
            ("/grants", json!([])),
            ("/grants", json!(["test-admin", "test-admin"])),
            ("/kubernetes/namespaces", json!([])),
            ("/kubernetes/namespaces", json!(["builds", "builds"])),
            ("/kubernetes/namespaces", json!(["kube.system"])),
            ("/kubernetes/release", json!("release/other")),
            ("/kubernetes/build_owner", json!("")),
            ("/kubernetes/token_file", json!(" ")),
            ("/kubernetes/ca_file", json!("/projected/kube/token")),
            ("/kubernetes/api_url", json!("http://kube.test")),
            ("/kubernetes/api_url", json!("https://user@kube.test")),
            ("/database/username", json!(" ")),
            ("/database/password_file", json!("/projected/kube/token")),
        ] {
            let mut value = dev_debug();
            *value.pointer_mut(pointer).expect("fixture field") = replacement;
            let config: McpDevDebugConfig = serde_json::from_value(value).expect("shape is valid");
            let mut issues = ValidationIssues::default();
            config.validate(&mut issues);
            let expected = format!("mcp.dev_debug{}", pointer.replace('/', "."));
            assert!(
                matches!(&issues.entries[..], [(path, _)] if *path == expected),
                "{pointer}: {issues:?}"
            );
        }
    }
}
