//! Validated SCM references and HTTPS credential scopes.

use std::borrow::Cow;
use std::fmt::{self, Debug, Display};
use std::str::FromStr;

use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize, Serializer};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::yocto::LayerPath;

const HTTPS_PORT: u16 = 443;
const SSH_PORT: u16 = 22;

/// A sanitized validation error; never includes SCM input or credentials.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum ScmError {
    /// The repository address is invalid or has a disallowed transport.
    #[error(
        "invalid SCM URL; expected https://, git+https://, ssh:// or git@host:path without a password"
    )]
    Url,
    /// The URL contains a malformed option or repeated singleton.
    #[error("invalid or repeated SCM URL option")]
    Option,
    /// The URL contains an unrecognized option.
    #[error("unknown SCM URL option")]
    UnknownOption,
    /// The legacy metadata retention option is unavailable.
    #[error("SCM URL option keepmeta is not supported")]
    KeepMeta,
    /// Only `subdir` is allowed for Yocto layer and BitBake sources.
    #[error("only the subdir SCM URL option is supported for Yocto sources")]
    LayerOptions,
    /// The reference cannot be passed to Git.
    #[error("invalid Git reference")]
    GitRef,
    /// A commit ID was not a full lowercase SHA.
    #[error("expected a 40- or 64-character lowercase Git commit SHA")]
    CommitSha,
    /// A credential name was not a lowercase DNS subdomain.
    #[error("invalid SCM credential name")]
    CredentialName,
    /// The scope does not unambiguously identify an HTTPS host, port and path prefix.
    #[error("invalid SCM credential scope")]
    CredentialScope,
}

macro_rules! string_type {
    ($(#[$attr:meta])* $name:ident, $valid:expr) => {
        $(#[$attr])*
        #[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            /// Returns the validated spelling.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl TryFrom<String> for $name {
            type Error = ScmError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                if ($valid)(&value) {
                    Ok(Self(value))
                } else {
                    Err(ScmError::$name)
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl FromStr for $name {
            type Err = ScmError;

            fn from_str(value: &str) -> Result<Self, Self::Err> {
                if ($valid)(value) {
                    Ok(Self(value.to_owned()))
                } else {
                    Err(ScmError::$name)
                }
            }
        }
    };
}

string_type!(
    /// A validated Git reference, including single-component refs and full commit IDs.
    GitRef,
    valid_git_ref
);
string_type!(
    /// A full Git SHA-1 or SHA-256 commit ID in lowercase hexadecimal.
    CommitSha,
    valid_commit_sha
);
string_type!(
    /// A name that can identify a Kubernetes Secret.
    CredentialName,
    valid_credential_name
);

fn valid_git_ref(value: &str) -> bool {
    !value.starts_with('-')
        && !value.ends_with('.')
        && value != "@"
        && !value.contains("..")
        && !value.contains("@{")
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, ' ' | '~' | '^' | ':' | '?' | '*' | '[' | '\\'))
        && value
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn valid_commit_sha(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn valid_credential_name(value: &str) -> bool {
    fn lower_alnum(byte: u8) -> bool {
        byte.is_ascii_lowercase() || byte.is_ascii_digit()
    }

    value.len() <= 253
        && value.split('.').all(|label| {
            label.bytes().next().is_some_and(lower_alnum)
                && label.bytes().next_back().is_some_and(lower_alnum)
                && label.bytes().all(|c| lower_alnum(c) || c == b'-')
        })
}

/// A source URL and its validated Git fragment and SCM options.
#[derive(Clone, Eq, PartialEq)]
pub struct ScmUrl {
    original: String,
    repository: Url,
    git_ref: Option<GitRef>,
    options: ScmOptions,
    scope_path_unambiguous: bool,
}

fn scp_style_ssh_url(address: &str) -> Result<String, ScmError> {
    let (host, suffix) = address.split_once(':').ok_or(ScmError::Url)?;
    if host.is_empty() || host.contains(['/', '?', '#', '[', ']']) {
        return Err(ScmError::Url);
    }
    let first_segment = suffix.split(['/', '?', '#']).next().unwrap_or_default();
    // Absolute and home-relative paths do not have a defined HTTPS equivalent.
    // A numeric first segment could be a mistakenly supplied SSH port.
    if first_segment.is_empty()
        || first_segment == "~"
        || first_segment.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(ScmError::Url);
    }
    Ok(format!("ssh://git@{host}/{suffix}"))
}

impl ScmUrl {
    /// Parses an SCM address without exposing untrusted input in diagnostics.
    ///
    /// `git@host:path` is parsed like `ssh://git@host/path` and fetched over HTTPS.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid address, fragment, or SCM option.
    pub fn parse(value: &str) -> Result<Self, ScmError> {
        if value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        {
            return Err(ScmError::Url);
        }

        let rewritten;
        let transport = if let Some(address) = value.strip_prefix("git@") {
            rewritten = scp_style_ssh_url(address)?;
            rewritten.as_str()
        } else {
            value
        };
        let (scheme, rest) = transport.split_once("://").ok_or(ScmError::Url)?;
        let end_authority = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, suffix) = rest.split_at(end_authority);
        if authority.is_empty()
            || authority.ends_with(':')
            || authority
                .rsplit('@')
                .next()
                .is_some_and(|host| host.contains('%'))
        {
            return Err(ScmError::Url);
        }
        let path = suffix.split(['?', '#']).next().unwrap_or_default();
        if !well_formed_escapes(path)
            || path.split('/').any(|part| {
                percent_decode_str(part).any(|c| matches!(c, b'/' | b'\\' | 0..=31 | 127))
            })
        {
            return Err(ScmError::Url);
        }

        let mut repository = if scheme.eq_ignore_ascii_case("https") {
            if authority.contains('@') {
                return Err(ScmError::Url);
            }
            Url::parse(transport)
        } else if scheme.eq_ignore_ascii_case("git+https") {
            if authority.contains('@') {
                return Err(ScmError::Url);
            }
            Url::parse(&format!("https://{rest}"))
        } else if scheme.eq_ignore_ascii_case("ssh") {
            let host = if let Some((user, host)) = authority.rsplit_once('@') {
                if user.is_empty() || user.contains(['@', ':']) || !well_formed_escapes(user) {
                    return Err(ScmError::Url);
                }
                host
            } else {
                authority
            };
            let ssh = Url::parse(transport).map_err(|_| ScmError::Url)?;
            if ssh.port().is_some_and(|port| port != SSH_PORT) || host.is_empty() {
                return Err(ScmError::Url);
            }
            let host = if ssh.port().is_some() {
                host.rsplit_once(':').ok_or(ScmError::Url)?.0
            } else {
                host
            };
            Url::parse(&format!("https://{host}{suffix}"))
        } else {
            return Err(ScmError::Url);
        }
        .map_err(|_| ScmError::Url)?;
        if repository.host_str().is_none() || repository.port() == Some(0) {
            return Err(ScmError::Url);
        }

        let git_ref = repository
            .fragment()
            .map(|fragment| decode(fragment, ScmError::GitRef)?.parse())
            .transpose()?;
        let options = ScmOptions::parse(repository.query())?;
        repository.set_query(None);
        repository.set_fragment(None);

        // Check the input path before matching the effective URL path: URL parsing can
        // remove encoded dot segments before we authorize credentials.
        let scope_path_unambiguous =
            credential_path(if path.is_empty() { "/" } else { path }).is_some();
        Ok(Self {
            original: value.to_owned(),
            repository,
            git_ref,
            options,
            scope_path_unambiguous,
        })
    }

    /// Returns the original address including its options and fragment.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.original
    }

    /// Returns the normalized HTTPS transport address without SCM options.
    #[must_use]
    pub fn repository_url(&self) -> &str {
        self.repository.as_str()
    }

    /// Returns the normalized HTTPS host.
    #[must_use]
    pub fn host(&self) -> &str {
        // `parse` only constructs a value for an HTTPS URL with a host.
        self.repository.host_str().unwrap_or_default()
    }

    /// Returns the effective HTTPS port, including the default port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.repository.port().unwrap_or(HTTPS_PORT)
    }

    /// Returns the Git reference supplied as the URL fragment.
    #[must_use]
    pub fn git_ref(&self) -> Option<&GitRef> {
        self.git_ref.as_ref()
    }

    /// Returns the decoded SCM query options.
    #[must_use]
    pub fn options(&self) -> &ScmOptions {
        &self.options
    }

    /// Returns the relative directory supplying sources, if present.
    #[must_use]
    pub fn subdir(&self) -> Option<&LayerPath> {
        self.options.subdir.as_ref()
    }

    /// Returns whether Git LFS is enabled (`lfs=0` disables it).
    #[must_use]
    pub fn lfs_enabled(&self) -> bool {
        self.options.lfs.unwrap_or(true)
    }

    /// Validates the option subset supported by Yocto layer and BitBake sources.
    ///
    /// # Errors
    ///
    /// Returns an error if any option other than `subdir` is present.
    pub fn for_layer(&self) -> Result<&Self, ScmError> {
        if self.options.layer_compatible() {
            Ok(self)
        } else {
            Err(ScmError::LayerOptions)
        }
    }
}

impl Debug for ScmUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Metadata fingerprints must distinguish inputs without writing the URL to logs.
        f.write_str("ScmUrl { sha256: ")?;
        for byte in Sha256::digest(self.original.as_bytes()) {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(" }")
    }
}

impl FromStr for ScmUrl {
    type Err = ScmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

/// Build recipe types selected by a legacy SCM URL's `buildtype` options.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum ScmBuildType {
    /// RPM spec file.
    Spec,
    /// Debian source package control file.
    Dsc,
    /// Fedora package recipe.
    Fedpkg,
    /// Go build.
    Golang,
}

impl FromStr for ScmBuildType {
    type Err = ScmError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "spec" => Ok(Self::Spec),
            "dsc" => Ok(Self::Dsc),
            "fedpkg" => Ok(Self::Fedpkg),
            "golang" => Ok(Self::Golang),
            _ => Err(ScmError::Option),
        }
    }
}

/// Decoded options of an SCM URL. Repeated values preserve input order.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct ScmOptions {
    subdir: Option<LayerPath>,
    lfs: Option<bool>,
    arch: Vec<String>,
    tracking_branch: Option<GitRef>,
    only_build: Vec<String>,
    build_types: Vec<ScmBuildType>,
    no_obs_info: bool,
}

impl Debug for ScmOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScmOptions").finish_non_exhaustive()
    }
}

impl ScmOptions {
    /// Returns architecture selectors, in URL order.
    #[must_use]
    pub fn arch(&self) -> &[String] {
        &self.arch
    }

    /// Returns the optional branch used for tracking.
    #[must_use]
    pub fn tracking_branch(&self) -> Option<&GitRef> {
        self.tracking_branch.as_ref()
    }

    /// Returns the package selectors provided as `onlybuild` options.
    #[must_use]
    pub fn only_build(&self) -> &[String] {
        &self.only_build
    }

    /// Returns build recipe types, in URL order.
    #[must_use]
    pub fn build_types(&self) -> &[ScmBuildType] {
        &self.build_types
    }

    /// Returns whether the `noobsinfo` flag was supplied.
    #[must_use]
    pub fn no_obs_info(&self) -> bool {
        self.no_obs_info
    }

    fn layer_compatible(&self) -> bool {
        self.lfs.is_none()
            && self.arch.is_empty()
            && self.tracking_branch.is_none()
            && self.only_build.is_empty()
            && self.build_types.is_empty()
            && !self.no_obs_info
    }

    fn parse(query: Option<&str>) -> Result<Self, ScmError> {
        let mut options = Self::default();
        if let Some(query) = query.filter(|query| !query.is_empty()) {
            for argument in query.split('&') {
                let (key, value) = argument.split_once('=').unwrap_or((argument, ""));
                let key = decode_query(key)?;
                let value = decode_query(value)?;
                match key.as_ref() {
                    "subdir" if options.subdir.is_none() => {
                        options.subdir = Some(value.parse().map_err(|_| ScmError::Option)?);
                    }
                    "lfs" if options.lfs.is_none() => options.lfs = Some(value != "0"),
                    "arch" if !value.is_empty() => options.arch.push(value.into_owned()),
                    "onlybuild" if !value.is_empty() => options.only_build.push(value.into_owned()),
                    "trackingbranch" if options.tracking_branch.is_none() => {
                        options.tracking_branch = Some(
                            match value {
                                Cow::Borrowed(value) => value.parse(),
                                Cow::Owned(value) => GitRef::try_from(value),
                            }
                            .map_err(|_| ScmError::Option)?,
                        );
                    }
                    "buildtype" => options.build_types.push(value.parse()?),
                    "noobsinfo" if !options.no_obs_info => options.no_obs_info = true,
                    "keepmeta" => return Err(ScmError::KeepMeta),
                    "subdir" | "lfs" | "arch" | "onlybuild" | "trackingbranch" | "noobsinfo" => {
                        return Err(ScmError::Option);
                    }
                    _ => return Err(ScmError::UnknownOption),
                }
            }
        }
        Ok(options)
    }
}

fn well_formed_escapes(value: &str) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%'
            && (!bytes.next().is_some_and(|c| c.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|c| c.is_ascii_hexdigit()))
        {
            return false;
        }
    }
    true
}

fn decode(value: &str, error: ScmError) -> Result<Cow<'_, str>, ScmError> {
    if !well_formed_escapes(value) {
        return Err(error);
    }
    percent_decode_str(value).decode_utf8().map_err(|_| error)
}

fn decode_query(value: &str) -> Result<Cow<'_, str>, ScmError> {
    let value = if value.contains('+') {
        Cow::Owned(decode(&value.replace('+', " "), ScmError::Option)?.into_owned())
    } else {
        decode(value, ScmError::Option)?
    };
    if value.chars().any(char::is_control) {
        return Err(ScmError::Option);
    }
    Ok(value)
}

/// A credential's exact HTTPS host and port, and directory boundary.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct CredentialScope {
    host: String,
    port: u16,
    path_prefix: String,
}

impl CredentialScope {
    /// Creates a scope for the given host, effective port, and absolute path prefix.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid inputs or ambiguous path spellings.
    pub fn new(host: &str, port: u16, path_prefix: &str) -> Result<Self, ScmError> {
        let invalid = ScmError::CredentialScope;
        if port == 0
            || host.is_empty()
            || host.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || matches!(c, '/' | '\\' | '@' | '?' | '#' | '%')
            })
            || (host.contains(':') && !(host.starts_with('[') && host.ends_with(']')))
        {
            return Err(invalid);
        }
        let url = Url::parse(&format!("https://{host}")).map_err(|_| invalid)?;
        if url.port().is_some() {
            return Err(invalid);
        }
        let host = url.host_str().ok_or(invalid)?.to_owned();
        let path_prefix = credential_path(path_prefix).ok_or(invalid)?.into_owned();
        Ok(Self {
            host,
            port,
            path_prefix,
        })
    }

    /// Returns the canonical HTTPS host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the effective HTTPS port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the canonical absolute path prefix.
    #[must_use]
    pub fn path_prefix(&self) -> &str {
        &self.path_prefix
    }

    /// Checks that the repository is unambiguously inside this scope.
    #[must_use]
    pub fn allows(&self, url: &ScmUrl) -> bool {
        self.host == url.host()
            && self.port == url.port()
            && url.scope_path_unambiguous
            && credential_path(url.repository.path()).is_some_and(|path| {
                self.path_prefix == "/"
                    || path == self.path_prefix
                    || path
                        .strip_prefix(&self.path_prefix)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
    }
}

fn credential_path(value: &str) -> Option<Cow<'_, str>> {
    fn unreserved(c: u8) -> bool {
        c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~')
    }

    if value == "/" {
        return Some(Cow::Borrowed("/"));
    }
    let path = value.strip_suffix('/').unwrap_or(value);
    let decoded = decode(path, ScmError::CredentialScope).ok()?;
    // An encoded slash must not become a real segment boundary.
    if matches!(&decoded, Cow::Owned(_))
        && decoded.bytes().filter(|&c| c == b'/').count()
            != path.bytes().filter(|&c| c == b'/').count()
    {
        return None;
    }
    decoded
        .strip_prefix('/')?
        .split('/')
        .all(|part| !part.is_empty() && !matches!(part, "." | "..") && part.bytes().all(unreserved))
        .then_some(decoded)
}
