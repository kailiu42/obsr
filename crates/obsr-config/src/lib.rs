//! Domain: `obsr-data-db`.
//!
//! Owns typed configuration, layered YAML loading, validation, and JSON Schema export.
//!
//! RFC-0001 §§4, 16; OBSR-4.

pub mod components;
pub mod sections;

mod duration;
mod env;
mod error;
mod loader;
mod schema;
mod secret;
mod tree;
mod validate;

use std::{fmt, str::FromStr};

use schemars::JsonSchema;
use serde::de::DeserializeOwned;

pub use error::{ConfigError, ConfigIssue, ConfigSource};
pub use loader::{EnvSource, FileSource, LoadOptions, SecretFiles, load};
pub use schema::schema;
pub use secret::{PrivateFileSecret, Secret};
pub use validate::{Validate, ValidationIssues, check};

/// Deployment role, also used as the basename of its configuration file.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Component {
    /// Web API and background tasks.
    Api,
    /// Build scheduler.
    Scheduler,
    /// Build dispatcher and worker gateway.
    Dispatcher,
    /// Signing service.
    Signer,
    /// Source storage service.
    Srcstore,
    /// Repository storage service.
    Repostore,
    /// Yocto cache storage service.
    Cachestore,
    /// Repository publisher.
    Publisher,
    /// Installation administration commands.
    Admin,
}

impl Component {
    /// All roles whose configuration is supported.
    pub const ALL: [Self; 9] = [
        Self::Api,
        Self::Scheduler,
        Self::Dispatcher,
        Self::Signer,
        Self::Srcstore,
        Self::Repostore,
        Self::Cachestore,
        Self::Publisher,
        Self::Admin,
    ];

    /// Name accepted by `obsr-admin config` and used in filenames.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Api => "api",
            Self::Scheduler => "scheduler",
            Self::Dispatcher => "dispatcher",
            Self::Signer => "signer",
            Self::Srcstore => "srcstore",
            Self::Repostore => "repostore",
            Self::Cachestore => "cachestore",
            Self::Publisher => "publisher",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for Component {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The requested name is not a supported deployment role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnknownComponent;

impl fmt::Display for UnknownComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unknown component; choose api, scheduler, dispatcher, signer, srcstore, repostore, cachestore, publisher, or admin")
    }
}

impl std::error::Error for UnknownComponent {}

impl FromStr for Component {
    type Err = UnknownComponent;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|component| component.as_str() == name)
            .ok_or(UnknownComponent)
    }
}

/// Configuration contract for a single deployment role.
pub trait ComponentConfig: DeserializeOwned + JsonSchema + Validate {
    /// Role that determines the default YAML file.
    const COMPONENT: Component;
}
