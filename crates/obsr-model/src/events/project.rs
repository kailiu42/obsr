use serde::{Deserialize, Serialize};

use crate::types::ProjectName;

use super::EventPayload;

/// Kind of project change understood by `project.changed` v1.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectChange {
    /// A project was created.
    Created,
    /// Project metadata changed.
    Meta,
    /// Project configuration changed.
    Config,
    /// A project was deleted.
    Deleted,
}

/// Identifies a change that the scheduler must process for a project.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[non_exhaustive]
pub struct ProjectChangedV1 {
    /// Changed project.
    pub project: ProjectName,
    /// Kind of change.
    pub change: ProjectChange,
}

impl ProjectChangedV1 {
    /// Creates a notification for a project change.
    #[must_use]
    pub fn new(project: ProjectName, change: ProjectChange) -> Self {
        Self { project, change }
    }
}

impl EventPayload for ProjectChangedV1 {
    const TYPE: &'static str = "project.changed";
    const VERSION: u16 = 1;
}
