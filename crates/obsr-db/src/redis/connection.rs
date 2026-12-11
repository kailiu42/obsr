use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use ::redis::{Client, ConnectionAddr, ErrorKind, IntoConnectionInfo, TlsCertificates};
use obsr_config::sections::RedisConfig;
use rustls::crypto::{CryptoProvider, ring};
use rustls::pki_types::{CertificateDer, pem::PemObject};

use super::{RedisError, RedisResult};

/// Valkey endpoint, optional ACL credentials, and optional private TLS trust roots.
pub struct RedisConnection {
    url: String,
    username: Option<String>,
    password: Option<String>,
    tls_ca_cert: Option<PathBuf>,
}

impl RedisConnection {
    /// Set the endpoint. TLS endpoints verify the server against system roots by default.
    #[must_use]
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            username: None,
            password: None,
            tls_ca_cert: None,
        }
    }

    /// Override the ACL username in the endpoint, if present.
    #[must_use]
    pub fn username(mut self, username: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self
    }

    /// Override the password in the endpoint, if present.
    #[must_use]
    pub fn password(mut self, password: impl Into<String>) -> Self {
        self.password = Some(password.into());
        self
    }

    /// Replace system roots with the certificates from this PEM file for a TLS endpoint.
    #[must_use]
    pub fn tls_ca_cert(mut self, path: impl Into<PathBuf>) -> Self {
        self.tls_ca_cert = Some(path.into());
        self
    }

    pub(super) fn client(&self) -> RedisResult<Client> {
        let mut info = self.url.as_str().into_connection_info().map_err(|_| {
            RedisError::from((ErrorKind::InvalidClientConfig, "invalid Redis endpoint URL"))
        })?;
        if self.username.is_some() || self.password.is_some() {
            let mut settings = info.redis_settings().clone();
            if let Some(username) = &self.username {
                settings = settings.set_username(username);
            }
            if let Some(password) = &self.password {
                settings = settings.set_password(password);
            }
            info = info.set_redis_settings(settings);
        }
        let Some(path) = &self.tls_ca_cert else {
            return Client::open(info);
        };
        if !matches!(
            info.addr(),
            ConnectionAddr::TcpTls {
                insecure: false,
                ..
            }
        ) {
            return Err(ca_error(
                "Redis CA file requires a verified TLS endpoint",
                path,
            ));
        }
        let pem = fs::read(path).map_err(|_| ca_error("could not read Redis CA file", path))?;
        // redis-rs accepts an empty root store if the file has no certificate blocks.
        // Reject it here rather than reporting a misleading trust failure on first use.
        if !matches!(CertificateDer::pem_slice_iter(&pem).next(), Some(Ok(_))) {
            return Err(ca_error("invalid Redis CA certificate file", path));
        }
        Client::build_with_tls(
            info,
            TlsCertificates {
                client_tls: None,
                root_cert: Some(pem),
            },
        )
        .map_err(|_| ca_error("invalid Redis CA certificate file", path))
    }
}

impl From<&RedisConfig> for RedisConnection {
    fn from(config: &RedisConfig) -> Self {
        Self {
            url: config.url.as_str().to_owned(),
            username: config.username.clone(),
            password: config
                .password
                .as_ref()
                .map(|secret| secret.expose().to_owned()),
            tls_ca_cert: config.tls_ca_cert_file.clone(),
        }
    }
}

impl fmt::Debug for RedisConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RedisConnection")
            .finish_non_exhaustive()
    }
}

fn ca_error(message: &'static str, path: &Path) -> RedisError {
    (
        ErrorKind::InvalidClientConfig,
        message,
        path.display().to_string(),
    )
        .into()
}

pub(super) fn prepare_tls(addr: &ConnectionAddr) -> RedisResult<()> {
    if let ConnectionAddr::TcpTls { insecure, .. } = addr {
        if *insecure {
            return Err((
                ErrorKind::InvalidClientConfig,
                "Redis TLS requires certificate verification",
            )
                .into());
        }
        // Workspace feature unification can enable both rustls providers. Preserve
        // an application-installed provider; install_default resolves concurrent calls.
        if CryptoProvider::get_default().is_none() {
            #[expect(
                deprecated,
                reason = "OBSR uses ring for TLS; post-quantum algorithms are not required"
            )]
            let _ = ring::default_provider().install_default();
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redis::{Redis, RedisOptions};
    use obsr_config::{
        EnvSource, FileSource, LoadOptions, SecretFiles, components::SchedulerConfig, load,
    };

    #[test]
    fn connection_settings_use_file_credentials_without_leaking_them() {
        let dir = tempfile::tempdir().expect("create config directory");
        let password = dir.path().join("password");
        let ca = dir.path().join("ca.crt");
        let yaml = dir.path().join("scheduler.yaml");
        fs::write(&password, "file-secret\n").expect("write password file");
        fs::write(&yaml, format!(
            "database:\n  url: postgresql://obsr@localhost/obsr\nredis:\n  url: rediss://cache.test/2\n  username: worker\n  password_file: '{}'\n  tls_ca_cert_file: '{}'\nscheduler:\n  arch: x86_64\n  solv_cache_dir: /var/cache/obsr/solv\n",
            password.display(),
            ca.display(),
        )).expect("write scheduler config");
        let config = load::<SchedulerConfig>(&LoadOptions {
            file: FileSource::Path(yaml),
            env: EnvSource::None,
            secret_files: SecretFiles::Read,
        })
        .expect("load scheduler config");
        let mut connection = RedisConnection::from(&config.redis);
        let debug = format!("{connection:?}");
        assert!(!debug.contains("file-secret") && !debug.contains("cache.test"));
        assert_eq!(connection.tls_ca_cert.take().as_deref(), Some(ca.as_path()));
        let client = connection.client().expect("construct Redis client");
        let settings = client.get_connection_info().redis_settings();
        assert_eq!(settings.username(), Some("worker"));
        assert_eq!(settings.password(), Some("file-secret"));
        assert_eq!(settings.db(), 2);
    }

    #[test]
    fn explicit_credentials_override_endpoint_credentials() {
        let connection = RedisConnection::new("redis://url-user:url-secret@cache.test")
            .username("user")
            .password("secret");
        assert!(!format!("{connection:?}").contains("secret"));
        let client = connection.client().expect("construct Redis client");
        let settings = client.get_connection_info().redis_settings();
        assert_eq!(settings.username(), Some("user"));
        assert_eq!(settings.password(), Some("secret"));
    }

    #[test]
    fn invalid_ca_configuration_fails_before_connecting() {
        let dir = tempfile::tempdir().expect("create CA directory");
        let malformed = dir.path().join("malformed.crt");
        fs::write(&malformed, "not a certificate").expect("write malformed PEM");
        let invalid_der = dir.path().join("invalid-der.crt");
        fs::write(
            &invalid_der,
            "-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n",
        )
        .expect("write a PEM block without a valid certificate");
        let missing = dir.path().join("missing.crt");
        for (url, ca) in [
            ("rediss://:url-secret@cache.test", &missing),
            ("rediss://cache.test", &malformed),
            ("rediss://cache.test", &invalid_der),
            ("redis://cache.test", &malformed),
            ("rediss://cache.test#insecure", &malformed),
        ] {
            let connection = RedisConnection::new(url)
                .password("builder-secret")
                .tls_ca_cert(ca);
            let error = Redis::with_connection(&connection, RedisOptions::default())
                .expect_err("reject invalid CA settings before creating a connection manager");
            assert_eq!(error.kind(), ErrorKind::InvalidClientConfig);
            let message = error.to_string();
            assert!(message.contains(&ca.display().to_string()));
            assert!(!message.contains("secret") && !message.contains("cache.test"));
        }
    }

    #[test]
    fn insecure_tls_is_rejected_even_without_a_custom_ca() {
        let url = "rediss://cache.test#insecure";
        let result = Redis::new(url, RedisOptions::default());
        assert_eq!(
            result.expect_err("reject insecure TLS").kind(),
            ErrorKind::InvalidClientConfig
        );
        let result = Redis::with_connection(&RedisConnection::new(url), RedisOptions::default());
        assert_eq!(
            result.expect_err("reject insecure TLS").kind(),
            ErrorKind::InvalidClientConfig
        );
    }
}
