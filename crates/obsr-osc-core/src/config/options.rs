use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use url::Url;

use super::ini::{self, Options};
use super::{ConfigError, paths};

pub(super) const LEGACY_KEYS: &[&str] =
    &["user", "pass", "passx", "sshkey", "credentials_mgr_class"];

/// Where to store OIDC tokens.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TokenMode {
    /// Prefer the keyring, falling back to a private file when unavailable.
    #[default]
    Auto,
    /// Require the system keyring.
    Keyring,
    /// Use a private file.
    File,
}

/// Effective OIDC and HTTP settings for one API URL.
#[derive(Clone)]
pub struct Host {
    /// Base API URL, including any configured path prefix.
    pub apiurl: Url,
    /// OAuth client identifier.
    pub client_id: String,
    /// OAuth scopes requested by this host.
    pub scopes: Vec<String>,
    /// Whether discovery or fallback may narrow the default scopes.
    pub default_scopes: bool,
    /// Issuer override, if any; otherwise use resource metadata discovery.
    pub issuer: Option<Url>,
    /// Persistence mode for tokens.
    pub token_store: TokenMode,
    /// Whether to display a device verification QR code.
    pub device_qr: bool,
    /// JWT claim used to display the logged-in user.
    pub login_claim: String,
    /// Optional file containing the client credentials grant secret.
    pub client_secret_file: Option<PathBuf>,
    /// Whether plain HTTP is explicitly allowed.
    pub allow_http: bool,
    /// Whether to verify the server TLS certificate.
    pub sslcertck: bool,
    /// Additional CA certificate bundle.
    pub cafile: Option<PathBuf>,
    /// Directory containing additional CA certificates.
    pub capath: Option<PathBuf>,
    /// Number of HTTP retries.
    pub http_retries: u32,
    /// Additional request headers, which may include credentials.
    pub headers: HeaderMap,
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host")
            .field("apiurl", &self.apiurl)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Values<'a> {
    pub(super) section: Option<&'a Options<'a>>,
    pub(super) defaults: Option<&'a Options<'a>>,
}

impl<'a> Values<'a> {
    pub(super) fn get(self, key: &str) -> Option<&'a str> {
        self.section
            .and_then(|values| values.get(key))
            .or_else(|| self.defaults.and_then(|values| values.get(key)))
            .map(Cow::as_ref)
    }
}

pub(super) struct Overrides<'a>(BTreeMap<String, &'a str>);

impl<'a> Overrides<'a> {
    pub(super) fn get(&self, key: &str) -> Option<&'a str> {
        self.0.get(key).copied()
    }
}

pub(super) fn overrides(setopts: &[String]) -> Result<Overrides<'_>, ConfigError> {
    let mut values = BTreeMap::new();
    for setopt in setopts {
        let (key, value) = setopt.split_once('=').ok_or(ConfigError::Setopt)?;
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() || !key.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            return Err(ConfigError::Setopt);
        }
        if (!is_known(&key) && !super::general::is_known(&key)) || key == "aliases" {
            return Err(ConfigError::UnknownOption(key));
        }
        values.insert(key, ini::empty_quotes(value.trim()));
    }
    Ok(Overrides(values))
}

pub(super) fn is_known(key: &str) -> bool {
    matches!(
        key,
        "apiurl"
            | "aliases"
            | "oidc_client_id"
            | "oidc_scopes"
            | "oidc_issuer"
            | "oidc_token_store"
            | "oidc_device_qr"
            | "oidc_login_claim"
            | "oidc_client_secret_file"
            | "allow_http"
            | "sslcertck"
            | "cafile"
            | "capath"
            | "http_retries"
            | "http_headers"
    ) || LEGACY_KEYS.contains(&key)
}

pub(super) fn api_url(value: &str) -> Result<Url, ConfigError> {
    let value = value.trim();
    let authority_and_path = value.split_once("://").map_or(value, |(_, rest)| rest);
    let authority = authority_and_path
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty()
        || authority.ends_with(':')
        || authority.contains('@')
        || value.contains('\\')
        || value.contains(char::is_whitespace)
    {
        return Err(ConfigError::InvalidApiUrl);
    }
    let mut url = if value.contains("://") {
        Url::parse(value)
    } else {
        Url::parse(&format!("https://{value}"))
    }
    .map_err(|_| ConfigError::InvalidApiUrl)?;
    if !is_http_base(&url) {
        return Err(ConfigError::InvalidApiUrl);
    }
    let trimmed_path = url.path().trim_end_matches('/');
    if url.path() != "/" && trimmed_path.len() < url.path().len() {
        let path = if trimmed_path.is_empty() {
            "/".to_owned()
        } else {
            trimmed_path.to_owned()
        };
        url.set_path(&path);
    }
    Ok(url)
}

fn is_http_base(url: &Url) -> bool {
    matches!(url.scheme(), "https" | "http")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

pub(super) fn words(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|word| !word.is_empty())
}

pub(super) fn alias_env_prefix(alias: &str) -> String {
    format!("OSC_HOST_{}_", alias.replace('-', "_").to_uppercase())
}

pub(super) struct HostValues<'a, F> {
    pub(super) cli: Option<&'a Overrides<'a>>,
    pub(super) active: bool,
    pub(super) aliases: &'a [String],
    pub(super) values: Values<'a>,
    pub(super) general_retries: Option<&'a str>,
    pub(super) env_retries: Option<&'a str>,
    pub(super) get_env: &'a F,
}

impl<F: Fn(&str) -> Option<OsString>> HostValues<'_, F> {
    fn get(&self, key: &str) -> Option<Cow<'_, str>> {
        if let Some(value) = self.cli.and_then(|cli| cli.get(key)) {
            return Some(Cow::Borrowed(value));
        }
        if self.active
            && key == "oidc_client_id"
            && let Some(value) = paths::env_text(self.get_env, "OSC_OIDC_CLIENT_ID")
        {
            return Some(Cow::Owned(value));
        }
        if !self.aliases.is_empty() {
            let suffix = key.to_ascii_uppercase();
            for prefix in self.aliases {
                let name = format!("{prefix}{suffix}");
                if let Some(value) = paths::env_text(self.get_env, &name) {
                    return Some(Cow::Owned(value));
                }
            }
        }
        let value = if key == "http_retries" {
            self.env_retries
                .or_else(|| self.values.get(key))
                .or(self.general_retries)
        } else {
            self.values.get(key)
        };
        value.map(Cow::Borrowed)
    }
}

pub(super) fn parse_host(
    url: Url,
    values: HostValues<'_, impl Fn(&str) -> Option<OsString>>,
) -> Result<Host, ConfigError> {
    let invalid = |option, expected| ConfigError::InvalidOption {
        host: url.as_str().to_owned(),
        option,
        expected,
    };
    let text = |key| {
        values.get(key).map(|mut value| {
            if value.trim().len() != value.len() {
                value = Cow::Owned(value.trim().to_owned());
            }
            if value == "\"\"" {
                value = Cow::Borrowed("");
            }
            value
        })
    };
    let required = |key, default: &'static str| match text(key) {
        None => Ok(default.to_owned()),
        Some(value) if !value.is_empty() => Ok(value.into_owned()),
        Some(_) => Err(invalid(key, "a nonempty value")),
    };
    let flag = |key, default| match text(key) {
        None => Ok(default),
        Some(value) => match value.to_ascii_lowercase().as_str() {
            "1" | "yes" | "true" | "on" => Ok(true),
            "0" | "no" | "false" | "off" => Ok(false),
            _ => Err(invalid(key, "1/0, yes/no, true/false or on/off")),
        },
    };
    let path = |key| {
        text(key)
            .filter(|value| !value.is_empty())
            .map(|value| paths::expand_home(Path::new(value.as_ref()), values.get_env))
    };
    let client_id = required("oidc_client_id", "obsr-osc")?;
    let scopes = text("oidc_scopes");
    let default_scopes = scopes.is_none();
    let scopes = words(scopes.as_deref().unwrap_or("openid offline_access"))
        .map(str::to_owned)
        .collect();
    let issuer = text("oidc_issuer")
        .filter(|value| !value.is_empty())
        .map(|value| {
            Url::parse(&value)
                .ok()
                .filter(is_http_base)
                .ok_or_else(|| invalid("oidc_issuer", "an absolute HTTP(S) issuer URL"))
        })
        .transpose()?;
    let token_store = match text("oidc_token_store").as_deref().unwrap_or("auto") {
        "auto" => TokenMode::Auto,
        "keyring" => TokenMode::Keyring,
        "file" => TokenMode::File,
        _ => return Err(invalid("oidc_token_store", "auto, keyring or file")),
    };
    let device_qr = flag("oidc_device_qr", false)?;
    let login_claim = required("oidc_login_claim", "preferred_username")?;
    let client_secret_file = path("oidc_client_secret_file");
    let allow_http = flag("allow_http", false)?;
    let sslcertck = flag("sslcertck", true)?;
    let cafile = path("cafile");
    let capath = path("capath");
    let http_retries = text("http_retries")
        .map(|value| {
            value
                .parse()
                .map_err(|_| invalid("http_retries", "an unsigned integer"))
        })
        .transpose()?
        .unwrap_or(3);
    let headers = match text("http_headers") {
        Some(value) => parse_headers(&value)
            .ok_or_else(|| invalid("http_headers", "one valid Name: Value header per line"))?,
        None => HeaderMap::new(),
    };
    Ok(Host {
        apiurl: url,
        client_id,
        scopes,
        default_scopes,
        issuer,
        token_store,
        device_qr,
        login_claim,
        client_secret_file,
        allow_http,
        sslcertck,
        cafile,
        capath,
        http_retries,
        headers,
    })
}

fn parse_headers(value: &str) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in value.lines().filter(|line| !line.trim().is_empty()) {
        let (name, value) = line.split_once(':')?;
        if name.len() > 32_768 {
            return None;
        }
        let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        let mut value = HeaderValue::from_bytes(value.trim().as_bytes()).ok()?;
        // An arbitrary custom header can carry credentials, not just Authorization.
        value.set_sensitive(true);
        headers.try_append(name, value).ok()?;
    }
    Some(headers)
}
