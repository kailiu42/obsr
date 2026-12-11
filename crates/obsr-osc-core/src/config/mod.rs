//! Read-only `oscrc` configuration and effective host selection.

mod general;
mod ini;
mod options;
mod paths;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;
use url::Url;

pub use general::GeneralOptions;
pub use options::{Host, TokenMode};

/// A configuration file or override could not be used.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// Neither the working copy nor any other source specified an API URL.
    #[error("Could not determine apiurl, use -A/--apiurl to specify one")]
    MissingApiUrl,
    /// The requested configuration file could not be read.
    #[error("cannot read oscrc at {path:?}: {source}")]
    Read {
        /// Path of the unreadable file.
        path: PathBuf,
        /// Underlying file error.
        source: io::Error,
    },
    /// The INI file does not follow the `oscrc` grammar.
    #[error("invalid oscrc at {path:?}:{line}: {reason}")]
    Ini {
        /// File containing the invalid line.
        path: PathBuf,
        /// One-based line number.
        line: usize,
        /// The kind of syntax error, without the original line.
        reason: &'static str,
    },
    /// The override does not have the form `KEY=VALUE`.
    #[error("invalid --setopt; expected KEY=VALUE")]
    Setopt,
    /// The override does not name a supported option.
    #[error("unknown --setopt option {0:?}")]
    UnknownOption(String),
    /// A recognized option has an invalid value.
    #[error("invalid {option} for {host}: expected {expected}")]
    InvalidOption {
        /// API URL of the affected host.
        host: String,
        /// Name of the option.
        option: &'static str,
        /// Expected format.
        expected: &'static str,
    },
    /// An API URL is not an HTTP(S) base URL.
    #[error("invalid apiurl; expected an HTTP(S) URL without credentials, query or fragment")]
    InvalidApiUrl,
    /// Multiple sections normalize to the same API URL.
    #[error("multiple oscrc sections for {0}")]
    DuplicateHost(Url),
    /// A configured alias points to multiple API URLs.
    #[error("oscrc alias {0:?} points to multiple API URLs")]
    DuplicateAlias(String),
    /// The selected host uses plain HTTP without an explicit opt-in.
    #[error("apiurl {0} uses plain HTTP; set allow_http=1 to permit it")]
    PlainHttp(Url),
}

/// Effective configuration for one invocation of osc.
#[derive(Clone)]
pub struct Config {
    /// Host selected for this invocation.
    pub active: Host,
    /// Hosts from `oscrc` sections and any synthesized default or selected host.
    pub hosts: Vec<Host>,
    /// User-facing diagnostics that do not prevent using the configuration.
    pub warnings: Vec<String>,
    /// Effective settings shared by all hosts.
    pub general: GeneralOptions,
    origins: Vec<HostOrigin>,
    aliases: BTreeMap<String, usize>,
    extra: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HostOrigin {
    Section,
    Explicit,
    Default,
    WorkingCopy,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("active", &self.active)
            .field("hosts", &self.hosts)
            .field("warnings", &self.warnings)
            .field("general", &self.general)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Load configuration using the supplied overrides and the process environment.
    ///
    /// URL precedence is `-A`, `--setopt apiurl`, working copy, `OSC_APIURL`, then
    /// `[general] apiurl`. Host-specific `--setopt` entries apply only to the selected host.
    ///
    /// # Errors
    ///
    /// Returns an error for an unreadable requested file, invalid INI or typed
    /// setting, a missing API URL, or a selected HTTP host without `allow_http`.
    pub fn load(
        config_path: Option<&Path>,
        apiurl: Option<&str>,
        setopts: &[String],
        wc_apiurl: Option<&str>,
    ) -> Result<Self, ConfigError> {
        Self::load_with_env(config_path, apiurl, setopts, wc_apiurl, paths::process_env)
    }

    /// Load configuration with an injected lookup instead of the process environment.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::load`].
    pub fn load_with_env(
        config_path: Option<&Path>,
        apiurl: Option<&str>,
        setopts: &[String],
        wc_apiurl: Option<&str>,
        get_env: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, ConfigError> {
        let overrides = options::overrides(setopts)?;
        let mut warnings = Vec::new();
        let config_file = paths::read_config(config_path, &get_env, &mut warnings)?;
        let sections = match &config_file {
            Some((path, content)) => ini::parse(path, content)?,
            None => Vec::new(),
        };
        let get_section = |name| sections.iter().find(|section| section.name == name);
        let defaults = get_section("DEFAULT").map(|section| &section.options);
        let general = options::Values {
            section: get_section("general").map(|section| &section.options),
            defaults,
        };

        let env_apiurl = paths::env_text(&get_env, "OSC_APIURL");
        let default_apiurl = env_apiurl
            .as_deref()
            .or(general.get("apiurl"))
            .map(str::trim);
        let (raw_apiurl, active_origin) = if let Some(selector) = apiurl.or(overrides.get("apiurl"))
        {
            (selector.trim(), HostOrigin::Explicit)
        } else if let Some(selector) = wc_apiurl {
            (selector.trim(), HostOrigin::WorkingCopy)
        } else if let Some(selector) = default_apiurl {
            (selector, HostOrigin::Default)
        } else {
            return Err(ConfigError::MissingApiUrl);
        };
        if raw_apiurl.is_empty() {
            return Err(ConfigError::MissingApiUrl);
        }

        let mut aliases = BTreeMap::new();
        let mut urls = BTreeMap::new();
        let mut hosts = Vec::new();
        for section in sections
            .iter()
            .filter(|section| !matches!(section.name, "general" | "DEFAULT"))
        {
            let url = options::api_url(section.name)?;
            let index = hosts.len();
            if urls.insert(url.clone(), index).is_some() {
                return Err(ConfigError::DuplicateHost(url));
            }
            let values = options::Values {
                section: Some(&section.options),
                defaults,
            };
            let mut host_aliases = Vec::new();
            for alias in options::words(values.get("aliases").unwrap_or_default()) {
                if aliases.insert(alias, index).is_some_and(|old| old != index) {
                    return Err(ConfigError::DuplicateAlias(alias.to_owned()));
                }
                host_aliases.push(options::alias_env_prefix(alias));
            }
            hosts.push((url, values, host_aliases, HostOrigin::Section));
        }

        // A dormant invalid default must not prevent using a valid explicit selector.
        let default_url = if active_origin == HostOrigin::Default {
            None
        } else {
            default_apiurl
                .filter(|selector| !aliases.contains_key(selector))
                .and_then(|selector| options::api_url(selector).ok())
        };
        let active_index = if let Some(&index) = aliases.get(raw_apiurl) {
            index
        } else {
            let active_url = options::api_url(raw_apiurl)?;
            if let Some(&index) = urls.get(&active_url) {
                index
            } else {
                let index = hosts.len();
                let origin = if default_url.as_ref() == Some(&active_url) {
                    HostOrigin::Default
                } else {
                    active_origin
                };
                hosts.push((active_url, options::Values::default(), Vec::new(), origin));
                index
            }
        };
        if let Some(url) = default_url
            && !urls.contains_key(&url)
            && hosts[active_index].0 != url
        {
            hosts.push((
                url,
                options::Values::default(),
                Vec::new(),
                HostOrigin::Default,
            ));
        }

        let env_retries = paths::env_text(&get_env, "OSC_HTTP_RETRIES");
        let mut origins = Vec::with_capacity(hosts.len());
        let hosts: Vec<Host> = hosts
            .into_iter()
            .enumerate()
            .map(|(index, (url, values, aliases, origin))| {
                origins.push(origin);
                let active = index == active_index;
                if active && let Some(section) = values.section {
                    let mut ignored = options::LEGACY_KEYS
                        .iter()
                        .copied()
                        .filter(|key| section.contains_key(*key))
                        .peekable();
                    if ignored.peek().is_some() {
                        warnings.push(format!(
                            "ignoring legacy credentials for {url}: {}",
                            ignored.collect::<Vec<_>>().join(", ")
                        ));
                    }
                }
                options::parse_host(
                    url,
                    options::HostValues {
                        cli: active.then_some(&overrides),
                        active,
                        aliases: &aliases,
                        values,
                        general_retries: general.get("http_retries"),
                        env_retries: env_retries.as_deref(),
                        get_env: &get_env,
                    },
                )
            })
            .collect::<Result<_, _>>()?;
        let active = &hosts[active_index];
        if active.apiurl.scheme() == "http" && !active.allow_http {
            return Err(ConfigError::PlainHttp(active.apiurl.clone()));
        }
        let general = GeneralOptions::load(general, &overrides, &get_env)?;
        let aliases = aliases
            .into_iter()
            .map(|(key, index)| (key.to_owned(), index))
            .collect();
        let extra = sections
            .into_iter()
            .filter_map(|section| {
                let options: BTreeMap<_, _> = section
                    .options
                    .into_iter()
                    .filter(|(key, _)| !options::is_known(key))
                    .map(|(key, value)| (key, value.into_owned()))
                    .collect();
                (!options.is_empty()).then(|| (section.name.to_owned(), options))
            })
            .collect();
        Ok(Self {
            active: active.clone(),
            hosts,
            warnings,
            general,
            origins,
            aliases,
            extra,
        })
    }

    /// Read an untyped INI option by its original section name and lowercase key.
    /// Legacy credential options are discarded and never returned here.
    #[must_use]
    pub fn extra(&self, section: &str, key: &str) -> Option<&str> {
        self.extra.get(section)?.get(key).map(String::as_str)
    }

    /// Resolve a host trusted by user configuration or an explicit API selector.
    ///
    /// # Errors
    ///
    /// Returns an error if `selector` is neither a configured alias nor a valid HTTP(S) base.
    pub fn trusted_host(&self, selector: &str) -> Result<Option<&Host>, ConfigError> {
        if let Some(&index) = self.aliases.get(selector.trim()) {
            return Ok(Some(&self.hosts[index]));
        }
        let url = options::api_url(selector)?;
        Ok(self
            .hosts
            .iter()
            .zip(&self.origins)
            .find_map(|(host, origin)| {
                (*origin != HostOrigin::WorkingCopy && host.apiurl == url).then_some(host)
            }))
    }

    /// Whether the API URL can be trusted without this invocation's explicit selector.
    #[must_use]
    pub fn is_persistent(&self, url: &Url) -> bool {
        self.hosts.iter().zip(&self.origins).any(|(host, origin)| {
            matches!(origin, HostOrigin::Section | HostOrigin::Default) && host.apiurl == *url
        })
    }
}

/// Resolve the state base directory (`$XDG_STATE_HOME` or `$HOME/.local/state`).
#[must_use]
pub fn state_dir() -> PathBuf {
    paths::state_dir(&paths::process_env)
}
