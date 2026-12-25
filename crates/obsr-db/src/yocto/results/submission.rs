//! Canonical result representation shared by the commit and import receipts.

use std::collections::BTreeMap;

use obsr_model::yocto::{
    YoctoBuildArtifact, YoctoBuildOutput, YoctoSchemaVersion, YoctoUnitResult, YoctoUnitStatus,
};

use super::YoctoJobUnit;
use crate::build::BuildError;

#[derive(serde::Serialize)]
pub(crate) struct Submission<'a> {
    schema_version: YoctoSchemaVersion,
    pub(crate) units: BTreeMap<&'a str, &'a YoctoUnitResult>,
    pub(crate) artifacts: BTreeMap<&'a str, &'a YoctoBuildArtifact>,
}

impl<'a> Submission<'a> {
    pub(crate) fn new(output: &'a YoctoBuildOutput) -> Result<Self, BuildError> {
        let mut units = BTreeMap::new();
        for result in &output.units {
            if units.insert(result.unit.as_str(), result).is_some() {
                return Err(BuildError::InvalidInput);
            }
        }
        let mut artifacts = BTreeMap::new();
        for artifact in &output.artifacts {
            if artifacts.insert(artifact.path.as_str(), artifact).is_some() {
                return Err(BuildError::InvalidInput);
            }
        }
        Ok(Self {
            schema_version: output.schema_version,
            units,
            artifacts,
        })
    }

    pub(crate) fn matches_members(&self, members: &[YoctoJobUnit]) -> bool {
        !members.is_empty()
            && members.len() == self.units.len()
            && members
                .iter()
                .all(|member| self.units.contains_key(member.unit.as_str()))
    }

    pub(crate) fn artifacts_have_successful_owners(&self) -> bool {
        self.artifacts.values().all(|artifact| {
            self.units
                .get(artifact.unit.as_str())
                .is_some_and(|result| matches!(result.status, YoctoUnitStatus::Succeeded { .. }))
        })
    }
}
