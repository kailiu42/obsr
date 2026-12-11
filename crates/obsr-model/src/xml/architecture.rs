//! Individual build architecture information from `/architectures/<arch>`.

use serde::{Deserialize, Serialize};

use crate::types::Arch;

/// An advertised OBS build architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "architecture")]
pub struct Architecture {
    /// Architecture name.
    #[serde(rename = "@name")]
    pub name: Arch,
}
