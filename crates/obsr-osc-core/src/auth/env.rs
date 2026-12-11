use std::{
    env::{self, VarError},
    fmt,
    sync::LazyLock,
};

use super::{AuthError, token::valid_access_token};

const ACCESS_TOKEN: &str = "OSC_ACCESS_TOKEN";
const CLIENT_SECRET: &str = "OSC_OIDC_CLIENT_SECRET";

#[derive(Clone)]
pub(super) enum EnvCredential {
    Valid(String),
    Invalid(&'static str),
}

impl fmt::Debug for EnvCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid(_) => f.write_str("Valid([redacted])"),
            Self::Invalid(name) => f.debug_tuple("Invalid").field(name).finish(),
        }
    }
}

impl EnvCredential {
    pub(super) fn get(&self) -> Result<&str, AuthError> {
        match self {
            Self::Valid(value) => Ok(value),
            Self::Invalid(name) => Err(AuthError::InvalidEnvironmentCredential(name)),
        }
    }
}

pub(super) struct CiEnv {
    pub(super) access_token: Option<EnvCredential>,
    pub(super) client_secret: Option<EnvCredential>,
}

pub(super) fn ci_env() -> &'static CiEnv {
    static CI_ENV: LazyLock<CiEnv> = LazyLock::new(|| CiEnv {
        access_token: read(ACCESS_TOKEN, parse_access_token),
        client_secret: read(CLIENT_SECRET, parse_client_secret),
    });
    &CI_ENV
}

fn read(
    name: &'static str,
    parse: fn(Result<String, VarError>) -> Option<EnvCredential>,
) -> Option<EnvCredential> {
    let value = env::var(name);
    let is_set = !matches!(value, Err(VarError::NotPresent));
    let credential = parse(value);
    if is_set && credential.is_none() {
        tracing::warn!("ignoring empty {name}");
    }
    credential
}

pub(super) fn parse_access_token(value: Result<String, VarError>) -> Option<EnvCredential> {
    match value {
        Ok(mut value) => {
            value.truncate(value.trim_end().len());
            let trimmed = value.trim_start();
            if trimmed.is_empty() {
                return None;
            }
            if !valid_access_token(trimmed) {
                return Some(EnvCredential::Invalid(ACCESS_TOKEN));
            }
            let leading = value.len() - trimmed.len();
            value.drain(..leading);
            Some(EnvCredential::Valid(value))
        }
        Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => Some(EnvCredential::Invalid(ACCESS_TOKEN)),
    }
}

pub(super) fn parse_client_secret(value: Result<String, VarError>) -> Option<EnvCredential> {
    match value {
        Ok(mut value) if !value.trim().is_empty() => {
            value.truncate(value.trim_end_matches(['\r', '\n']).len());
            Some(EnvCredential::Valid(value))
        }
        Ok(_) | Err(VarError::NotPresent) => None,
        Err(VarError::NotUnicode(_)) => Some(EnvCredential::Invalid(CLIENT_SECRET)),
    }
}
