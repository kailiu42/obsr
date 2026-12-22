//! Projects, packages, normalized metadata and source history.

pub mod attributes;
pub mod meta;
pub mod meta_revisions;
pub mod packages;
pub mod prjconf;
pub mod project_services;
pub mod projects;
pub mod references;
pub mod release_targets;
pub mod revisions;
pub mod scm;
pub mod services;

/// Selects whether listings also return soft-deleted records.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Return only live records.
    #[default]
    Live,
    /// Return all records, including past incarnations of reused names.
    IncludeDeleted,
}
