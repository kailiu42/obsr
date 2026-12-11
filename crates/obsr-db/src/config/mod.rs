//! Instance-wide OBS settings and advertised build architectures.

mod architectures;
mod configuration;

pub use architectures::{Architecture, ArchitectureAvailability};
pub use configuration::{ConfigError, Configuration, ConfigurationRepository, PgConfiguration};
