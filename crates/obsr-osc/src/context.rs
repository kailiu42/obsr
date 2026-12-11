use std::env;

use anyhow::Result;
use obsr_osc_core::api::{ApiClient, ApiUrl};
use obsr_osc_core::config::{self, Config, Host, TokenMode};
use obsr_osc_core::store::Store;
use url::Url;

use crate::cli::Cli;

pub(crate) struct Context {
    config: Config,
    no_keyring: bool,
}

impl Context {
    pub fn load(cli: &Cli) -> Result<Self> {
        // An explicit API selector must also work from a damaged working copy.
        let wc_apiurl = if cli.apiurl.is_some()
            || cli.setopt.iter().any(|value| {
                value
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("apiurl"))
            }) {
            None
        } else {
            Store::find_apiurl(&env::current_dir()?)?
        };
        let config = Config::load(
            cli.config.as_deref(),
            cli.apiurl.as_deref(),
            &cli.setopt,
            wc_apiurl.as_deref(),
        )?;
        for warning in &config.warnings {
            eprintln!("Warning: {warning}");
        }
        Ok(Self {
            config,
            no_keyring: cli.no_keyring,
        })
    }

    pub fn active(&self) -> &Host {
        &self.config.active
    }

    pub fn url(&self, input: &str) -> Result<Url> {
        Ok(ApiUrl::new(self.active().apiurl.clone())?.resolve(input)?)
    }

    pub fn host_for(&self, url: &Url) -> Option<&Host> {
        let origin = url.origin();
        if origin == self.active().apiurl.origin() {
            return Some(self.active());
        }
        self.config
            .hosts
            .iter()
            .filter(|host| host.apiurl.origin() == origin)
            .max_by_key(|host| {
                let prefix = host.apiurl.path().trim_end_matches('/');
                url.path()
                    .strip_prefix(prefix)
                    .filter(|tail| tail.is_empty() || tail.starts_with('/'))
                    .map(|_| prefix.len())
            })
    }

    pub fn client(&self, host: Option<&Host>) -> Result<ApiClient> {
        let Some(host) = host else {
            return Ok(ApiClient::anonymous()?);
        };
        if !host.sslcertck {
            eprintln!(
                "Warning: TLS certificate verification is disabled for {}",
                host.apiurl.origin().ascii_serialization()
            );
        }
        let active = host.apiurl == self.active().apiurl;
        let mut host = host.clone();
        if self.no_keyring {
            host.token_store = TokenMode::File;
        }
        let token_dir = config::state_dir().join("osc/tokens");
        Ok(if active {
            ApiClient::new(host, token_dir)?
        } else {
            ApiClient::secondary(host, token_dir)?
        })
    }
}
