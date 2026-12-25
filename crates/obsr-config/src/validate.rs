use crate::{
    Component, ConfigError, LoadOptions, SecretFiles,
    components::{
        AdminConfig, ApiConfig, CachestoreConfig, DispatcherConfig, PublisherConfig,
        RepostoreConfig, SchedulerConfig, SignerConfig, SrcstoreConfig,
    },
    loader::load_for_check,
};

/// Checks semantics that cannot be expressed by field types alone.
pub trait Validate {
    /// Collects violations using dotted paths relative to the configuration root.
    fn validate(&self, issues: &mut ValidationIssues);
}

/// Accumulates field-level semantic diagnostics without holding input values.
#[derive(Debug, Default)]
pub struct ValidationIssues {
    pub(crate) entries: Vec<(String, &'static str)>,
    pub(crate) secret_files: SecretFiles,
}

impl ValidationIssues {
    /// Adds a field path and a static, non-secret explanation.
    pub fn add(&mut self, path: impl Into<String>, reason: &'static str) {
        self.entries.push((path.into(), reason));
    }
}

/// Validates the effective configuration for a named deployment role.
///
/// # Errors
///
/// Returns a [`ConfigError`] if a source cannot be loaded or the configuration is invalid.
pub fn check(component: Component, opts: &LoadOptions) -> Result<(), ConfigError> {
    match component {
        Component::Api => load_for_check::<ApiConfig>(opts).map(drop),
        Component::Scheduler => load_for_check::<SchedulerConfig>(opts).map(drop),
        Component::Dispatcher => load_for_check::<DispatcherConfig>(opts).map(drop),
        Component::Signer => load_for_check::<SignerConfig>(opts).map(drop),
        Component::Srcstore => load_for_check::<SrcstoreConfig>(opts).map(drop),
        Component::Repostore => load_for_check::<RepostoreConfig>(opts).map(drop),
        Component::Cachestore => load_for_check::<CachestoreConfig>(opts).map(drop),
        Component::Publisher => load_for_check::<PublisherConfig>(opts).map(drop),
        Component::Admin => load_for_check::<AdminConfig>(opts).map(drop),
    }
}
