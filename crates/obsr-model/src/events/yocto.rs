use serde::{Deserialize, Serialize};

use crate::types::{Arch, ProjectName, RepoName};

use super::EventPayload;

/// Wakes the scheduler for Yocto targets whose plan requests were already
/// registered in the same transaction as this event.
///
/// Consumers must handle repeat deliveries idempotently. This event does not
/// register a request or advance its generation, clear plans or build results,
/// trigger a rebuild, or signal plan completion.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct YoctoPlanRequestedV1 {
    /// Project containing the requested targets.
    pub project: ProjectName,
    /// Repository filter. `None` leaves the repository unrestricted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepoName>,
    /// Architecture filter. `None` leaves the architecture unrestricted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
}

impl YoctoPlanRequestedV1 {
    /// Creates a project-wide wake-up with no repository or architecture filter.
    #[must_use]
    pub fn new(project: ProjectName) -> Self {
        Self {
            project,
            repository: None,
            arch: None,
        }
    }
}

impl EventPayload for YoctoPlanRequestedV1 {
    const TYPE: &'static str = "yocto.plan.requested";
    const VERSION: u16 = 1;
}
