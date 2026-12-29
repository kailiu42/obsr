//! Prepare and supervise native builds.

pub(crate) mod args;
mod log;
pub(crate) mod meta;
pub(crate) mod native;
pub(crate) mod native_inputs;
pub(crate) mod pesign;
pub(crate) mod recipe;
pub(crate) mod result_metadata;
pub(crate) mod results;
pub(crate) mod vm;

use std::{collections::BTreeMap, path::PathBuf};

use obsr_proto::worker::v1::{BootFailure, JobOutcome, ResourceTelemetry};

use crate::slot::DrainCause;

pub(crate) use args::{BuildPlan, validate};
pub(crate) use log::note;
pub(crate) use result_metadata::BuildClock;
pub(crate) use vm::{VmType, clear_root};

#[derive(Debug)]
pub(crate) struct BuildResult {
    pub(crate) outcome: JobOutcome,
    pub(crate) files: BTreeMap<String, PathBuf>,
    pub(crate) drain: Option<BuildDrain>,
    pub(crate) telemetry: Option<ResourceTelemetry>,
    pub(crate) boot_failure: Option<BootFailure>,
}

#[derive(Debug)]
pub(crate) enum BuildDrain {
    ClearRoot(DrainCause),
    RetainRoot(DrainCause),
}

impl BuildResult {
    pub(crate) fn empty(outcome: JobOutcome) -> Self {
        Self {
            outcome,
            files: BTreeMap::new(),
            drain: None,
            telemetry: None,
            boot_failure: None,
        }
    }
}
