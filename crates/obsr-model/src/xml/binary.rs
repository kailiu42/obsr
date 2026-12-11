//! Binary file listings returned by the build API.

use serde::{Deserialize, Serialize};

use super::WireValue;
use crate::types::{FileName, Md5, MultibuildName};

/// Produced files for a package or repository.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename = "binarylist")]
pub struct BinaryList {
    /// Package identifier, present in listings nested inside a build result.
    #[serde(rename = "@package", skip_serializing_if = "Option::is_none")]
    pub package: Option<MultibuildName>,
    /// The files in server order.
    #[serde(rename = "binary", default, skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<Binary>,
}

/// Artifact metadata; checksums may be omitted unless explicitly requested.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binary {
    /// Artifact name.
    #[serde(rename = "@filename")]
    pub filename: FileName,
    /// MD5 of the artifact contents.
    #[serde(rename = "@md5", skip_serializing_if = "Option::is_none")]
    pub md5: Option<Md5>,
    /// Size in bytes. Download-on-demand listings may send an empty value.
    #[serde(rename = "@size", skip_serializing_if = "Option::is_none")]
    pub size: Option<WireValue<u64>>,
    /// Modification time in Unix seconds. Download-on-demand listings may send an empty value.
    #[serde(rename = "@mtime", skip_serializing_if = "Option::is_none")]
    pub mtime: Option<WireValue<u64>>,
}
