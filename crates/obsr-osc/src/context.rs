#[cfg(target_os = "linux")]
use std::cell::Cell;
use std::env;
use std::io::{self, IsTerminal as _};
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use obsr_osc_core::api::{ApiClient, ApiUrl};
#[cfg(target_os = "linux")]
use obsr_osc_core::auth::{self, CacheScopeEnvironment};
use obsr_osc_core::config::{self, Config, GeneralOptions, Host, TokenMode};
use obsr_osc_core::store::{Store, StoreKind};
use obsr_osc_core::wc::commit::CommitCritical;
#[cfg(target_os = "linux")]
use tokio::sync::oneshot;
use url::Url;

use crate::cli::Cli;
use crate::output::Terminal;

pub(crate) struct Context {
    config: Config,
    no_keyring: bool,
    explicit_api: bool,
    commit_critical: CommitCritical,
    #[cfg(target_os = "linux")]
    local_interrupt: Cell<Option<oneshot::Sender<()>>>,
}

impl Context {
    pub fn load(cli: &Cli) -> Result<Self> {
        // An explicit API selector must also work from a damaged working copy.
        let explicit_api = cli.apiurl.is_some()
            || cli.setopt.iter().any(|value| {
                value
                    .split_once('=')
                    .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("apiurl"))
            });
        let wc_apiurl = if explicit_api {
            None
        } else {
            match cli.command.working_path() {
                Some(path) => Store::find_apiurl(path)?,
                None => Store::find_apiurl(&env::current_dir()?)?,
            }
        };
        let mut config = Config::load(
            cli.config.as_deref(),
            cli.apiurl.as_deref(),
            &cli.setopt,
            wc_apiurl.as_deref(),
        )?;
        if let Some(selector) = wc_apiurl {
            Self::require_trusted_host(&config, &selector)?;
        }
        config.general.verbose |= cli.verbose;
        config.general.quiet |= cli.quiet;
        for warning in &config.warnings {
            eprintln!("Warning: {warning}");
        }
        Ok(Self {
            config,
            no_keyring: cli.no_keyring,
            explicit_api,
            commit_critical: CommitCritical::default(),
            #[cfg(target_os = "linux")]
            local_interrupt: Cell::default(),
        })
    }

    pub fn active(&self) -> &Host {
        &self.config.active
    }

    pub fn general(&self) -> &GeneralOptions {
        &self.config.general
    }

    pub fn commit_critical(&self) -> &CommitCritical {
        &self.commit_critical
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn forward_local_interrupt(&self) -> bool {
        self.local_interrupt
            .take()
            .is_some_and(|sender| sender.send(()).is_ok())
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn with_local_interrupt<T>(
        &self,
        operation: impl AsyncFnOnce(oneshot::Receiver<()>) -> T,
    ) -> T {
        struct ClearInterrupt<'a>(&'a Cell<Option<oneshot::Sender<()>>>);

        impl Drop for ClearInterrupt<'_> {
            fn drop(&mut self) {
                self.0.take();
            }
        }

        let (sender, receiver) = oneshot::channel();
        self.local_interrupt.set(Some(sender));
        let _clear = ClearInterrupt(&self.local_interrupt);
        operation(receiver).await
    }

    pub fn for_working_copy(&self, path: &Path) -> Result<&Host> {
        let Some(selector) = Store::find_apiurl(path)? else {
            return Ok(self.active());
        };
        self.working_copy_host(&selector)
    }

    fn working_copy_host(&self, selector: &str) -> Result<&Host> {
        let host = Self::require_trusted_host(&self.config, selector)?;
        if self.explicit_api && host.apiurl != self.active().apiurl {
            return Err(anyhow!(
                "working-copy apiurl {} conflicts with -A/--apiurl {}",
                host.apiurl,
                self.active().apiurl
            ));
        }
        Ok(host)
    }

    /// Check the explicit selector before opening a store that may migrate its metadata.
    pub fn check_working_copy_conflict(&self, path: &Path, kind: StoreKind) -> Result<()> {
        if self.explicit_api && path.is_dir() {
            let store = Store::open_unchecked(path)?;
            if store.kind()? == Some(kind)
                && let Some(selector) = store.apiurl()?
            {
                self.working_copy_host(&selector)?;
            }
        }
        Ok(())
    }

    pub fn for_remote(&self, path: &Path) -> Result<&Host> {
        if self.explicit_api {
            return Ok(self.active());
        }
        self.for_working_copy(path)
    }

    /// Resolve a transfer target by full API base or alias, never by origin alone.
    pub fn configured_target(&self, selector: &str) -> Result<&Host> {
        let host = self.config.trusted_host(selector)?.ok_or_else(|| {
            anyhow!(
                "target apiurl {selector:?} has no configured oscrc host; add an [{selector}] section to oscrc"
            )
        })?;
        if host.apiurl == self.active().apiurl {
            Ok(self.active())
        } else {
            Ok(host)
        }
    }

    pub fn is_persistent(&self, url: &Url) -> bool {
        self.config.is_persistent(url)
    }

    fn require_trusted_host<'a>(config: &'a Config, selector: &str) -> Result<&'a Host> {
        config
            .trusted_host(selector)?
            .ok_or_else(|| anyhow!(
                "working-copy apiurl {selector:?} has no configured oscrc host; add an [{selector}] section to oscrc or pass -A"
            ))
    }

    pub fn terminal(&self, host: &Host) -> Option<Terminal> {
        (io::stdin().is_terminal() && io::stderr().is_terminal())
            .then_some(Terminal { qr: host.device_qr })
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
        let token_store = self.token_store(host);
        let mut host = host.clone();
        host.token_store = token_store;
        let token_dir = Self::token_dir();
        Ok(if active {
            ApiClient::new(host, token_dir)?
        } else {
            ApiClient::secondary(host, token_dir)?
        })
    }

    /// Resolves the native build cache namespace using only local credentials.
    #[cfg(target_os = "linux")]
    pub async fn build_cache_scope(&self, host: &Host) -> Result<String> {
        let environment = if host.apiurl == self.active().apiurl {
            CacheScopeEnvironment::ActiveHost
        } else {
            CacheScopeEnvironment::Ignore
        };
        Ok(
            auth::build_cache_scope(host, Self::token_dir(), self.token_store(host), environment)
                .await?,
        )
    }

    fn token_store(&self, host: &Host) -> TokenMode {
        if self.no_keyring {
            TokenMode::File
        } else {
            host.token_store
        }
    }

    fn token_dir() -> PathBuf {
        config::state_dir().join("osc/tokens")
    }
}
